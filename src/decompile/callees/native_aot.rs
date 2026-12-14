//! NativeAOT ReadyToRun v16, ELF AMD64. The stack trace map carries
//! method signatures even when no symbol table survives. Follow the
//! module pointer and section directory, never a scan for magic bytes.
//! See dotnet/runtime StackTraceMethodMappingNode and NativeFormatReaderGen.

use crate::decompile::calls::{ManagedReturn, ManagedSignature, managed::Class};
use crate::nav_format::{Details, Layout, Region, Source};

#[cfg(test)]
mod tests;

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

// A single PC index serves both historical budgets and the new ABI.
// Copy rows during the in-place sort and compaction.
#[derive(Debug, Clone, Copy)]
struct Row {
    pc: u64,
    signature: Option<ManagedSignature>,
    return_kind: Option<ManagedReturn>,
    legacy_void: bool,
    legacy_scalar: bool,
}

#[derive(Debug, Default)]
pub(super) struct Entries {
    rows: Vec<Row>,
}

impl Entries {
    pub(super) fn has_managed_code(&self) -> bool {
        !self.rows.is_empty()
    }

    fn lookup(&self, pc: u64) -> Option<&Row> {
        self.rows
            .binary_search_by_key(&pc, |r| r.pc)
            .ok()
            .map(|i| &self.rows[i])
    }

    pub(super) fn void(&self, pc: u64) -> bool {
        self.lookup(pc).is_some_and(|r| r.legacy_void)
    }

    pub(super) fn no_inputs(&self, pc: u64) -> bool {
        self.lookup(pc)
            .is_some_and(|r| r.legacy_void || r.legacy_scalar)
    }

    pub(super) fn signature(&self, pc: u64) -> Option<ManagedSignature> {
        self.lookup(pc)?.signature
    }

    pub(super) fn return_kind(&self, pc: u64) -> Option<ManagedReturn> {
        self.lookup(pc)?.return_kind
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

// The old readers charged the five lists one by one on every
// candidate. Replay the charges, including a failure between lists,
// without rereading their contents.
#[derive(Default)]
struct Owner {
    simple: Option<bool>,
    charges: [usize; 5],
    cost: usize,
}

impl Owner {
    fn charge(&self, left: &mut usize) -> Option<bool> {
        if let Some(after) = left.checked_sub(self.cost) {
            *left = after;
            return self.simple;
        }
        for &n in &self.charges {
            *left = left.checked_sub(n)?;
        }
        self.simple
    }
}

fn simple_owner(data: &[u8], owner: u32, limit: usize, state: &mut Owner) -> Option<bool> {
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
            for charge in &mut state.charges {
                let count = usize::try_from(number(&mut ty)?).ok()?;
                *charge = count;
                state.cost = state.cost.saturating_add(count);
                if state.cost > limit {
                    return None;
                }
                for _ in 0..count {
                    number(&mut ty)?;
                }
            }
            Some(number(&mut ty)? == 0)
        }
        _ => Some(false),
    }
}

// Only the outer reference crosses the ABI boundary. Still follow the
// element handles so a generic instantiation cannot hide behind a ByRef.
fn indirect(data: &[u8], mut handle: u32) -> Option<Class> {
    for _ in 0..16 {
        let mut ty = record(data, handle >> 7)?;
        match handle & 127 {
            TYPE_DEFINITION | TYPE_REFERENCE => return Some(Class::Integer),
            0x3e => {
                let sig = number(&mut ty)?;
                // Array, ByReference, Pointer, SZArray.
                if !matches!(sig & 127, 1 | 2 | 0x32 | 0x37) {
                    return None;
                }
                let mut spec = record(data, sig >> 7)?;
                handle = number(&mut spec)?;
                if sig & 127 == 1 && !(1..=32).contains(&number(&mut spec)?) {
                    return None;
                }
            }
            _ => return None,
        }
    }
    None
}

fn classify(data: &[u8], mut handle: u32) -> Option<Class> {
    if handle & 127 == 0x3e {
        return indirect(data, handle);
    }
    for depth in 0..32 {
        if handle & 127 != TYPE_DEFINITION {
            return None;
        }
        let mut ty = record(data, handle >> 7)?;
        let flags = number(&mut ty)?;
        let base = number(&mut ty)?;
        number(&mut ty)?;
        let name = string(data, number(&mut ty)?)?;
        if name.is_empty() || name.len() > 1024 || name.contains(&b'`') || handle == base {
            return None;
        }
        if name == b"ValueType" && core_type(data, handle, name)? {
            return None;
        }
        if depth == 0 && name == b"Void" && core_type(data, handle, name)? {
            return Some(Class::Void);
        }
        if base == 0 {
            // Interfaces have no base class (TypeAttributes.Interface).
            return (flags & 0x20 != 0 || core_type(data, handle, b"Object")?)
                .then_some(Class::Integer);
        }
        if core_type(data, base, b"Enum")? {
            return (depth == 0).then_some(Class::Integer);
        }
        if core_type(data, base, b"ValueType")? {
            if depth != 0 || !core_type(data, handle, name)? {
                return None;
            }
            return match name {
                b"Single" => Some(Class::Single),
                b"Double" => Some(Class::Double),
                b"Boolean" | b"Char" | b"Byte" | b"SByte" | b"Int16" | b"UInt16" | b"Int32"
                | b"UInt32" | b"Int64" | b"UInt64" | b"IntPtr" | b"UIntPtr" => Some(Class::Integer),
                _ => None,
            };
        }
        handle = base;
    }
    None
}

fn declaration(data: &[u8], mut sig: &[u8]) -> Option<ManagedSignature> {
    // Default or HasThis alone. The generic count is a separate field.
    let instance = match number(&mut sig)? {
        0 => false,
        0x20 => true,
        _ => return None,
    };
    if number(&mut sig)? != 0 {
        return None;
    }
    let result = classify(data, number(&mut sig)?)?;
    let count = usize::try_from(number(&mut sig)?).ok()?;
    let mut buffer = [Class::Void; 14];
    let params = buffer.get_mut(..count)?;
    for arg in &mut *params {
        *arg = classify(data, number(&mut sig)?)?;
    }
    if number(&mut sig)? != 0 {
        return None;
    }
    // Both an object reference and an unboxed value type's managed
    // receiver take the first integer register.
    ManagedSignature::new(result, instance, params)
}

/// Classify a NativeFormat return type handle for generation 5 return recovery,
/// handling generic owners, generic methods, and non-register parameters.
/// Only marks a type single-register when its ABI representation cannot spill
/// into RDX; structs, type variables, and external TypeReferences stay NonVoid.
fn classify_return(data: &[u8], handle: u32) -> Option<ManagedReturn> {
    classify_return_bounded(data, handle, 0)
}

fn classify_return_bounded(data: &[u8], handle: u32, depth: u8) -> Option<ManagedReturn> {
    if depth >= 8 {
        return None;
    }
    if core_type(data, handle, b"Void")? {
        return Some(ManagedReturn::Void);
    }
    if let Some(class) = classify(data, handle) {
        return Some(match class {
            Class::Void => ManagedReturn::Void,
            Class::Integer => ManagedReturn::Integer,
            Class::Single => ManagedReturn::Single,
            Class::Double => ManagedReturn::Double,
        });
    }
    match handle & 127 {
        TYPE_DEFINITION => {
            let mut ty = record(data, handle >> 7)?;
            let flags = number(&mut ty)?;
            let base = number(&mut ty)?;
            number(&mut ty)?;
            let name = string(data, number(&mut ty)?)?;
            if name.is_empty() || name.len() > 1024 || base == handle {
                return None;
            }
            if base == 0 {
                return Some(
                    if flags & 0x20 != 0 || core_type(data, handle, b"Object")? {
                        ManagedReturn::Integer
                    } else {
                        ManagedReturn::NonVoid
                    },
                );
            }
            if core_type(data, base, b"Enum")? {
                return Some(ManagedReturn::Integer);
            }
            if core_type(data, base, b"ValueType")? {
                return Some(ManagedReturn::NonVoid);
            }
            // A class inheriting from a generic class (TypeSpecification 0x3c) is
            // still a managed reference, unless its base chain leads to ValueType.
            let mut cur = base;
            for _ in 0..32 {
                match cur & 127 {
                    TYPE_DEFINITION => {
                        let mut bty = record(data, cur >> 7)?;
                        let bflags = number(&mut bty)?;
                        let next = number(&mut bty)?;
                        number(&mut bty)?;
                        let bname = string(data, number(&mut bty)?)?;
                        if bname.is_empty() || next == cur {
                            break;
                        }
                        if core_type(data, cur, b"ValueType")? {
                            return Some(ManagedReturn::NonVoid);
                        }
                        if next == 0 {
                            if bflags & 0x20 != 0 || core_type(data, cur, b"Object")? {
                                return Some(ManagedReturn::Integer);
                            }
                            break;
                        }
                        cur = next;
                    }
                    0x3e => {
                        let mut spec = record(data, cur >> 7)?;
                        let sig = number(&mut spec)?;
                        if sig & 127 != 0x3c {
                            break;
                        }
                        let mut inst = record(data, sig >> 7)?;
                        let generic_type = number(&mut inst)?;
                        if generic_type == cur {
                            break;
                        }
                        cur = generic_type;
                    }
                    _ => break,
                }
            }
            Some(ManagedReturn::NonVoid)
        }
        0x3e => {
            let mut ty = record(data, handle >> 7)?;
            let sig = number(&mut ty)?;
            match sig & 127 {
                // Array, ByReference, Pointer, SZArray: always a single pointer.
                1 | 2 | 0x32 | 0x37 => {
                    let mut spec = record(data, sig >> 7)?;
                    let inner = number(&mut spec)?;
                    record(data, inner >> 7)?;
                    if sig & 127 == 1 && !(1..=32).contains(&number(&mut spec)?) {
                        return None;
                    }
                    Some(ManagedReturn::Integer)
                }
                // Generic instantiation (TypeInstantiationSignature): reference type
                // if its generic definition derives from Object, else NonVoid struct.
                0x3c => {
                    let mut inst = record(data, sig >> 7)?;
                    let generic_type = number(&mut inst)?;
                    record(data, generic_type >> 7)?;
                    match classify_return_bounded(data, generic_type, depth + 1) {
                        Some(ManagedReturn::Void) => None,
                        Some(ManagedReturn::Integer) => Some(ManagedReturn::Integer),
                        Some(_) => Some(ManagedReturn::NonVoid),
                        None => None,
                    }
                }
                // TypeVariable (0x3f) and MethodTypeVariable (0x2c):
                // in .NET generics, T is never System.Void, but may be a multi-reg struct.
                0x2c | 0x3f => {
                    record(data, sig >> 7)?;
                    Some(ManagedReturn::NonVoid)
                }
                _ => None,
            }
        }
        TYPE_REFERENCE => {
            let mut ty = record(data, handle >> 7)?;
            let parent = number(&mut ty)?;
            record(data, parent >> 7)?;
            let name = string(data, number(&mut ty)?)?;
            if name.is_empty() || name.len() > 1024 || name == b"Void" {
                return None;
            }
            Some(ManagedReturn::NonVoid)
        }
        _ => None,
    }
}

fn declaration_return(data: &[u8], mut sig: &[u8]) -> Option<ManagedReturn> {
    match number(&mut sig)? {
        0 | 0x20 => {}
        _ => return None,
    }
    let generic_count = number(&mut sig)?;
    if generic_count > 64 {
        return None;
    }
    let result = classify_return(data, number(&mut sig)?)?;
    let count = usize::try_from(number(&mut sig)?).ok()?;
    if count > 256 {
        return None;
    }
    for _ in 0..count {
        number(&mut sig)?;
    }
    if number(&mut sig)? != 0 {
        return None;
    }
    Some(result)
}

fn valid_owner_record(data: &[u8], owner: u32) -> bool {
    matches!(owner >> 25, TYPE_DEFINITION | TYPE_REFERENCE | 0x3e)
        && record(data, owner & 0x01ff_ffff).is_some()
}

fn merge_return(a: Option<ManagedReturn>, b: Option<ManagedReturn>) -> Option<ManagedReturn> {
    if a == b {
        return a;
    }
    match (a?, b?) {
        (ManagedReturn::Void, _) | (_, ManagedReturn::Void) => None,
        _ => Some(ManagedReturn::NonVoid),
    }
}

struct Budgets {
    current: usize,
    void: usize,
    scalar: usize,
    legacy_valid: bool,
}

impl Budgets {
    fn apply(&mut self, data: &[u8], raw: u32, rows: &mut [Row]) {
        if rows.is_empty() {
            return;
        }
        // Only a reader that will be charged may authorize a walk. This
        // keeps total work bounded even for repeated large invalid owners.
        let mut limit = self.current;
        if self.legacy_valid {
            if limit < self.void && rows.iter().any(|r| r.legacy_void) {
                limit = self.void;
            }
            if limit < self.scalar && rows.iter().any(|r| r.legacy_scalar) {
                limit = self.scalar;
            }
        }
        let mut state = Owner::default();
        state.simple = simple_owner(data, raw, limit, &mut state);
        let simple = state.charge(&mut self.current) == Some(true);
        for row in rows {
            if !simple {
                row.signature = None;
            }
            if row.legacy_void {
                let valid = state.charge(&mut self.void);
                self.legacy_valid &= valid.is_some();
                row.legacy_void = valid == Some(true);
            } else if row.legacy_scalar {
                row.legacy_scalar = state.charge(&mut self.scalar) == Some(true);
            }
        }
    }
}

fn decode(data: &[u8], address: u64, map: &[u8], code: &Region) -> Option<Entries> {
    let mut bytes = map;
    let count = usize::try_from(word(&mut bytes)?).ok()?;
    if count > MAX_ENTRIES || count > bytes.len() / 5 {
        return None;
    }
    // The index owns eligible answers after the blobs are released.
    // Keep rejected rows until conflicts at the same PC are resolved.
    let mut rows = Vec::with_capacity(count);
    let mut budgets = Budgets {
        current: MAX_BLOB as usize,
        void: MAX_BLOB as usize,
        scalar: MAX_BLOB as usize,
        legacy_valid: true,
    };
    let (mut raw, mut start) = (0, 0);
    let mut owner_ok = false;
    let mut named = None;
    let mut signature = None;
    let mut return_kind = None;
    let (mut void, mut scalar) = (false, false);
    for _ in 0..count {
        let flags = *bytes.split_off_first()?;
        if flags & !31 != 0 || flags & 12 == 12 {
            return None;
        }
        if flags & 1 != 0 {
            budgets.apply(data, raw, &mut rows[start..]);
            start = rows.len();
            raw = word(&mut bytes)?;
            owner_ok = valid_owner_record(data, raw);
        }
        if flags & 2 != 0 {
            named = string(data, number(&mut bytes)?).map(|s| !s.is_empty());
        }
        if flags & 12 != 0 {
            let mut sig = record(data, number(&mut bytes)?)?;
            void = false;
            scalar = false;
            signature = None;
            return_kind = declaration_return(data, sig);
            if flags & 8 != 0 {
                number(&mut bytes)?; // method instantiation
            } else {
                signature = declaration(data, sig);
                // Preserve both old questions, including the distinction
                // between a malformed void and a rejected scalar answer.
                if number(&mut sig)? == 0 && number(&mut sig)? == 0 {
                    let result = number(&mut sig)?;
                    if core_type(data, result, b"Void")? {
                        void = number(&mut sig)? == 0 && number(&mut sig)? == 0;
                    } else {
                        scalar = number(&mut sig) == Some(0)
                            && number(&mut sig) == Some(0)
                            && register_result(data, result) == Some(true);
                    }
                }
            }
        }
        let base = address.checked_add(u64::try_from(map.len() - bytes.len()).ok()?)?;
        let rel = word(&mut bytes)?.cast_signed();
        let pc = base.checked_add_signed(i64::from(rel))?;
        offset(code, pc, 1)?;
        budgets.legacy_valid &= !void || named.is_some();
        let valid = named == Some(true);
        rows.push(Row {
            pc,
            signature: signature.filter(|_| valid),
            return_kind: return_kind.filter(|_| valid && owner_ok),
            legacy_void: valid && void,
            legacy_scalar: valid && scalar,
        });
    }
    if !bytes.is_empty() {
        return None;
    }
    budgets.apply(data, raw, &mut rows[start..]);
    rows.sort_unstable_by_key(|r| r.pc);
    let legacy_valid = budgets.legacy_valid && !rows.windows(2).any(|w| w[0].pc == w[1].pc);
    let mut kept = 0;
    let mut i = 0;
    while i < rows.len() {
        let mut row = rows[i];
        i += 1;
        while i < rows.len() && rows[i].pc == row.pc {
            if row.signature != rows[i].signature {
                row.signature = None;
            }
            row.return_kind = merge_return(row.return_kind, rows[i].return_kind);
            i += 1;
        }
        row.legacy_void &= legacy_valid;
        row.legacy_scalar &= legacy_valid;
        if row.signature.is_some()
            || row.return_kind.is_some()
            || row.legacy_void
            || row.legacy_scalar
        {
            rows[kept] = row;
            kept += 1;
        }
    }
    rows.truncate(kept);
    rows.shrink_to_fit();
    Some(Entries { rows })
}
