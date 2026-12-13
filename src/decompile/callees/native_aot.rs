//! NativeAOT ReadyToRun v16, ELF AMD64. The stack trace map carries
//! method signatures even when no symbol table survives. Follow the
//! module pointer and section directory, never a scan for magic bytes.
//! See dotnet/runtime StackTraceMethodMappingNode and NativeFormatReaderGen.

use crate::nav_format::{Details, Layout, Region, Source};

const METADATA: u32 = 313;
const STACK_TRACE: u32 = 327;
const TYPE_DEFINITION: u32 = 0x3a;
const TYPE_REFERENCE: u32 = 0x3d;
const MAX_ENTRIES: usize = 1 << 20;
const MAX_BLOB: u64 = 1 << 25; // NativeFormat handles have 25 offset bits.

fn unique<'a>(mut regions: impl Iterator<Item = &'a Region>) -> Option<&'a Region> {
    let first = regions.next()?;
    regions.next().is_none().then_some(first)
}

fn offset(region: &Region, address: u64, size: u64) -> Option<u64> {
    let delta = address.checked_sub(region.address?)?;
    (size <= region.file_size.checked_sub(delta)?).then_some(())?;
    region.file_offset.checked_add(delta)
}

// The two groups share one allocation. Earlier profiles only search the
// void prefix. Neither lookup needs the metadata snapshot after loading.
#[derive(Debug, Default)]
pub(super) struct Entries {
    pcs: Vec<u64>,
    void: usize,
}

impl Entries {
    pub(super) fn void(&self, pc: u64) -> bool {
        self.pcs[..self.void].binary_search(&pc).is_ok()
    }

    pub(super) fn no_inputs(&self, pc: u64) -> bool {
        self.void(pc) || self.pcs[self.void..].binary_search(&pc).is_ok()
    }
}

pub(super) fn entries(layout: &Layout, source: &mut Source) -> Option<Entries> {
    let Details::Elf(elf) = &layout.details else {
        return None;
    };
    if layout.architecture != "x86_64"
        || !elf.is_64
        || !elf.endian.little
        || elf.relocatable
        || elf.sections_incomplete
    {
        return None;
    }
    let section = |name| unique(layout.sections.iter().filter(|s| s.name == name));
    let modules = section("__modules")?;
    let code = section("__managedcode")?;
    let ro = section(".rodata")?;
    if modules.file_size != 8
        || modules.executable
        || !code.executable
        || code.writable
        || ro.writable
        || ro.executable
    {
        return None;
    }
    // A named section alone does not establish a load address.
    let mapping = |address, size| {
        unique(
            layout
                .segments
                .iter()
                .filter(|s| offset(s, address, size).is_some()),
        )
    };
    for (s, allow_write) in [(modules, true), (code, false), (ro, false)] {
        let start = s.address?;
        let load = mapping(start, s.file_size)?;
        if !s.loaded
            || offset(load, start, s.file_size)? != s.file_offset
            || load.executable != s.executable
            || (!allow_write && load.writable)
        {
            return None;
        }
    }
    // Borrow the existing layout. Only the two bounded blobs and the small
    // directory need file reads, once for the image, never per call.
    let header = u64::from_le_bytes(source.read(modules.file_offset, 8).ok()?.try_into().ok()?);
    let load = mapping(header, 16)?;
    if load.executable {
        return None;
    }
    let head = source.read(offset(load, header, 16)?, 16).ok()?;
    if head[..8] != *b"RTR\0\x10\0\0\0" || head[14..] != [24, 1] {
        return None;
    }
    let size = u64::from(elf.endian.u16(&head, 12)) * 24;
    let dir = source
        .read(
            offset(load, header.checked_add(16)?, size)?,
            usize::try_from(size).ok()?,
        )
        .ok()?;
    let blob = |kind| {
        let mut rows = dir
            .as_chunks::<24>()
            .0
            .iter()
            .filter(|&r| elf.endian.u32(r, 0) == kind);
        let row = rows.next()?;
        let start = elf.endian.u64(row, 8);
        let end = elf.endian.u64(row, 16);
        let len = end.checked_sub(start)?;
        if rows.next().is_some() || elf.endian.u32(row, 4) != 1 || !(4..=MAX_BLOB).contains(&len) {
            return None;
        }
        Some((
            start,
            end,
            offset(ro, start, len)?,
            usize::try_from(len).ok()?,
        ))
    };
    let (meta, meta_end, at, n) = blob(METADATA)?;
    let (map, map_end, pos, len) = blob(STACK_TRACE)?;
    if meta < map_end && map < meta_end {
        return None;
    }
    let data = source.read(at, n).ok()?;
    if !data.starts_with(&0xdead_dffd_u32.to_le_bytes()) {
        return None;
    }
    decode(&data, map, &source.read(pos, len).ok()?, code)
}

fn word(bytes: &mut &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.split_off(..4)?.try_into().ok()?))
}

// NativePrimitiveDecoder's low tag bits encode the number of extra bytes.
fn number(bytes: &mut &[u8]) -> Option<u32> {
    let first = *bytes.split_off_first()?;
    let extra = first.trailing_ones();
    if extra >= 4 {
        return (first == 15)
            .then(|| word(bytes))
            .flatten()
            .filter(|&v| v >= 1 << 28);
    }
    let mut value = u32::from(first);
    for i in 1..=extra {
        value |= u32::from(*bytes.split_off_first()?) << (8 * i);
    }
    value >>= extra + 1;
    (extra == 0 || value >= 1 << (7 * extra)).then_some(value)
}

fn record(data: &[u8], at: u32) -> Option<&[u8]> {
    (at >= 4).then_some(())?;
    data.get(usize::try_from(at).ok()?..)
}

fn string(data: &[u8], at: u32) -> Option<&[u8]> {
    let mut s = record(data, at)?;
    let len = usize::try_from(number(&mut s)?).ok()?;
    s.get(..len)
}

fn core_type(data: &[u8], handle: u32, name: &[u8]) -> Option<bool> {
    if handle & 127 != TYPE_DEFINITION {
        return Some(false);
    }
    let mut ty = record(data, handle >> 7)?;
    number(&mut ty)?; // flags
    let base = number(&mut ty)?;
    if name == b"Object" && base != 0 {
        return Some(false);
    }
    let mut ns = record(data, number(&mut ty)?)?;
    if string(data, number(&mut ty)?)? != name {
        return Some(false);
    }
    number(&mut ty)?; // size
    number(&mut ty)?; // packing
    let root = number(&mut ns)?;
    if number(&mut ty)? != 0 || root & 127 != 0x2f || string(data, number(&mut ns)?)? != b"System" {
        return Some(false);
    }
    let mut outer = record(data, root >> 7)?;
    let scope = number(&mut outer)?;
    if scope & 127 != 0x38 || number(&mut outer)? != 0 {
        return Some(false);
    }
    let mut assembly = record(data, scope >> 7)?;
    number(&mut assembly)?;
    Some(string(data, number(&mut assembly)?)? == b"System.Private.CoreLib")
}

// On AMD64 a managed reference or primitive integer fits one register.
// Follow only resolved definitions. In particular ValueType itself derives
// from Object, so walking an arbitrary chain to Object would admit structs.
fn register_result(data: &[u8], handle: u32) -> Option<bool> {
    if handle & 127 != TYPE_DEFINITION {
        return None;
    }
    let mut ty = record(data, handle >> 7)?;
    number(&mut ty)?;
    let base = number(&mut ty)?;
    number(&mut ty)?;
    let name = string(data, number(&mut ty)?)?;
    if name.is_empty() || base == handle {
        return None;
    }
    if core_type(data, base, b"Object")? {
        return Some(true);
    }
    Some(
        matches!(
            name,
            b"Boolean"
                | b"Char"
                | b"Byte"
                | b"SByte"
                | b"Int16"
                | b"UInt16"
                | b"Int32"
                | b"UInt32"
                | b"Int64"
                | b"UInt64"
                | b"IntPtr"
                | b"UIntPtr"
        ) && core_type(data, handle, name)?
            && core_type(data, base, b"ValueType")?,
    )
}

fn simple_owner(data: &[u8], owner: u32, budget: &mut usize) -> Option<bool> {
    let mut ty = record(data, owner & 0x01ff_ffff)?;
    match owner >> 25 {
        // The compiler represents instantiated reference owners using a
        // TypeSpecification. Exclude nested types and generic names too.
        TYPE_REFERENCE => {
            let parent = number(&mut ty)?;
            let name = string(data, number(&mut ty)?)?;
            Some(
                parent & 127 == 0x30
                    && record(data, parent >> 7).is_some()
                    && (1..=1024).contains(&name.len())
                    && !name.contains(&b'`'),
            )
        }
        TYPE_DEFINITION => {
            // Flags, base, namespace, name, size, packing and enclosing type.
            for _ in 0..6 {
                number(&mut ty)?;
            }
            if number(&mut ty)? != 0 {
                return Some(false);
            }
            // Five handle lists precede generic parameters. Bound the total
            // walk even when many records point at the same long list.
            for _ in 0..5 {
                let count = usize::try_from(number(&mut ty)?).ok()?;
                *budget = budget.checked_sub(count)?;
                for _ in 0..count {
                    number(&mut ty)?;
                }
            }
            Some(number(&mut ty)? == 0)
        }
        _ => Some(false),
    }
}

fn decode(data: &[u8], address: u64, map: &[u8], code: &Region) -> Option<Entries> {
    let mut bytes = map;
    let count = usize::try_from(word(&mut bytes)?).ok()?;
    if count > MAX_ENTRIES || count > bytes.len() / 5 {
        return None;
    }
    // Commands are ordered by owner, not PC. Sort once, including rejected
    // signatures so a conflicting or hidden alias cannot win by order.
    let mut rows = Vec::with_capacity(count);
    let mut budget = MAX_BLOB as usize;
    // New declarations cannot consume the old profile's owner walk budget.
    let mut register_budget = budget;
    let (mut owner, mut name, mut void, mut register) = (0, 0, false, false);
    for _ in 0..count {
        let flags = *bytes.split_off_first()?;
        if flags & !31 != 0 || flags & 12 == 12 {
            return None;
        }
        if flags & 1 != 0 {
            owner = word(&mut bytes)?;
        }
        if flags & 2 != 0 {
            name = number(&mut bytes)?;
        }
        if flags & 12 != 0 {
            let mut sig = record(data, number(&mut bytes)?)?;
            void = false;
            register = false;
            if flags & 8 != 0 {
                number(&mut bytes)?; // method instantiation
            } else if number(&mut sig)? == 0 && number(&mut sig)? == 0 {
                let result = number(&mut sig)?;
                if core_type(data, result, b"Void")? {
                    void = number(&mut sig)? == 0 && number(&mut sig)? == 0;
                } else {
                    // A malformed additional candidate cannot discard an
                    // existing void proof elsewhere in the module.
                    register = number(&mut sig) == Some(0)
                        && number(&mut sig) == Some(0)
                        && register_result(data, result) == Some(true);
                }
            }
        }
        let base = address.checked_add(u64::try_from(map.len() - bytes.len()).ok()?)?;
        let rel = word(&mut bytes)?.cast_signed();
        let pc = base.checked_add_signed(i64::from(rel))?;
        offset(code, pc, 1)?;
        // StackTraceHidden (bit 4) governs presentation only. A hidden
        // frame with no metadata carries no declaration to begin with.
        let empty =
            void && !string(data, name)?.is_empty() && simple_owner(data, owner, &mut budget)?;
        let scalar = register
            && string(data, name).is_some_and(|s| !s.is_empty())
            && simple_owner(data, owner, &mut register_budget) == Some(true);
        rows.push((pc, empty, scalar));
    }
    if !bytes.is_empty() {
        return None;
    }
    rows.sort_unstable();
    if rows.windows(2).any(|w| w[0].0 == w[1].0) {
        return None;
    }
    let count = rows.iter().filter(|r| r.1 || r.2).count();
    let mut pcs = Vec::with_capacity(count);
    pcs.extend(rows.iter().filter_map(|r| r.1.then_some(r.0)));
    let void = pcs.len();
    pcs.extend(rows.iter().filter_map(|r| r.2.then_some(r.0)));
    Some(Entries { pcs, void })
}
