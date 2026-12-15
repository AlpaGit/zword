//! Bind an ABIInternal interface entry to both the interface signature
//! and the concrete method's Ifn. All offsets are local to one Go module.
use super::GoFunction;

struct Types<'a> {
    base: u64,
    data: &'a [u8],
    text: u64,
}

fn word(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..)?.get(..8)?.try_into().ok()?))
}

fn offset(b: &[u8], at: usize) -> Option<usize> {
    usize::try_from(i32::from_le_bytes(b.get(at..)?.get(..4)?.try_into().ok()?)).ok()
}

fn count(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_le_bytes(
        b.get(at..)?.get(..2)?.try_into().ok()?,
    )))
}

impl<'a> Types<'a> {
    fn at(&self, addr: u64) -> Option<&'a [u8]> {
        self.data
            .get(usize::try_from(addr.checked_sub(self.base)?).ok()?..)
    }

    fn slice(&self, b: &[u8], at: usize, stride: usize) -> Option<&'a [u8]> {
        let n = word(b, at + 8)?;
        if n == 0 || n > 1024 || n != word(b, at + 16)? {
            return None;
        }
        self.at(word(b, at)?)?
            .get(..usize::try_from(n).ok()? * stride)
    }

    fn method(
        &self,
        tab: &[u8],
        method: &[u8],
        f: &GoFunction,
        size: u8,
        trace: &[u8],
    ) -> Option<usize> {
        let receiver = self.at(word(tab, 8)?)?;
        if tab.get(16..20)? != receiver.get(16..20)? || receiver.get(20)? & 1 == 0 {
            return None;
        }
        // Direct function value, or a pointer wrapper around an indirect
        // slice or struct. Never treat a generic dictionary as a receiver.
        // Go moved DirectIface from Kind to TFlag. The other accepted
        // receiver types require an indirect interface and FuncIDWrapper.
        const WRAPPER: u8 = 23;
        let uncommon = match (*receiver.get(23)?, receiver.get(20)? & 32) {
            (0x33, 0) | (19, 32)
                if word(receiver, 0)? == 8 && word(receiver, 8)? == 8 && f.func_id == 0 =>
            {
                56
            }
            (23, 0) if word(receiver, 0)? == 24 && f.func_id == WRAPPER => 56,
            (25, 0) if word(receiver, 0)? > 8 && f.func_id == WRAPPER => 80,
            _ => return None,
        };
        let name = self.data.get(offset(method, 0)?..)?;
        let len = usize::from(*name.get(1)?);
        if !(1..128).contains(&len) {
            return None;
        }
        let suffix = f
            .name
            .as_deref()?
            .as_bytes()
            .strip_suffix(name.get(2..2 + len)?)?;
        if !suffix.ends_with(b".") {
            return None;
        }
        let extra = receiver.get(uncommon..)?;
        let n = count(extra, 4)?;
        if n > 256 {
            return None;
        }
        let methods = extra.get(offset(extra, 8)?..)?.get(..n * 16)?;
        let mut matched = methods
            .as_chunks::<16>()
            .0
            .iter()
            .filter(|m| m.starts_with(method));
        let m = matched.next()?;
        if matched.next().is_some() || self.text.checked_add(offset(m, 8)? as u64)? != f.address {
            return None;
        }
        let signature = self.data.get(offset(method, 4)?..)?;
        if signature.get(23)? & 31 != 19 || count(signature, 48)? != 1 || count(signature, 50)? != 1
        {
            return None;
        }
        let first = if signature.get(20)? & 1 != 0 { 72 } else { 56 };
        let id = word(signature, first)?;
        if word(signature, first + 8)? != id {
            return None;
        }
        let arg = self.at(id)?;
        if word(arg, 0)? != u64::from(size) || *arg.get(23)? != 25 {
            return None;
        }
        // Recreate EmitArgInfo including the compiler's ten-component
        // limit. A limit marker is not a license to accept a short read.
        let mut cursor = Trace {
            rest: trace,
            words: 1,
            budget: 64,
            receiver: false,
            array: false,
        };
        self.fields(arg, 0, 1, &mut cursor)?;
        (cursor.words > 10 && cursor.rest.first() == Some(&0xff))
            .then_some(trace.len() - cursor.rest.len() + 1)
    }

    fn fields(&self, ty: &[u8], base: u8, depth: u8, trace: &mut Trace<'_>) -> Option<()> {
        if depth > 3 {
            return None;
        }
        let mut end = 0;
        // A nested aggregate reached after the trace limit still has
        // to contain integer components, but emits no delimiters.
        let visible = trace.words < 10;
        let mut stopped = !visible;
        for field in self.slice(ty, 56, 24)?.as_chunks::<24>().0 {
            trace.budget = trace.budget.checked_sub(1)?;
            let child = self.at(word(field, 8)?)?;
            let off = word(field, 16)?;
            let size = word(child, 0)?;
            if off < end || size == 0 {
                return None;
            }
            end = off.checked_add(size)?;
            if end > word(ty, 0)? {
                return None;
            }
            let at = base.checked_add(u8::try_from(off).ok()?)?;
            if !stopped && trace.words >= 10 {
                trace.take(0xfc)?;
                stopped = true;
            }
            let kind = *child.get(23)? & 31;
            match kind {
                17 if trace.receiver => {
                    let len = u8::try_from(word(child, 64)?).ok()?;
                    let elem = self.at(word(child, 48)?)?;
                    let stride = u8::try_from(word(elem, 0)?).ok()?;
                    if len == 0
                        || u64::from(len.checked_mul(stride)?) != size
                        || !matches!(
                            (*elem.get(23)? & 31, stride),
                            (1 | 3 | 8, 1) | (4 | 9, 2) | (5 | 10, 4) | (2 | 6 | 7 | 11 | 12, 8)
                        )
                    {
                        return None;
                    }
                    trace.array |= len > 1;
                    if !stopped {
                        if depth >= 3 {
                            return None;
                        }
                        trace.take(0xfe)?;
                        for i in 0..len {
                            if trace.words >= 10 {
                                trace.take(0xfc)?;
                                break;
                            }
                            trace.scalar(at.checked_add(i * stride)?, stride)?;
                        }
                        trace.take(0xfd)?;
                    }
                }
                25 => {
                    if !stopped {
                        trace.take(0xfe)?;
                    }
                    self.fields(child, at, depth + 1, trace)?;
                }
                20 | 24 if size == 16 => trace.aggregate(at, 2)?,
                23 if size == 24 => trace.aggregate(at, 3)?,
                1 | 3 | 8 if size == 1 => trace.scalar(at, 1)?,
                4 | 9 if size == 2 => trace.scalar(at, 2)?,
                5 | 10 if size == 4 => trace.scalar(at, 4)?,
                2 | 6 | 7 | 11 | 12 | 18 | 19 | 21 | 22 | 26 if size == 8 => {
                    trace.scalar(at, 8)?;
                }
                _ => return None,
            }
        }
        if visible {
            trace.take(0xfd)?;
        }
        Some(())
    }
}

struct Trace<'a> {
    receiver: bool,
    array: bool,
    rest: &'a [u8],
    words: u8,
    budget: u8,
}

impl Trace<'_> {
    fn take(&mut self, b: u8) -> Option<()> {
        self.rest = self.rest.strip_prefix(&[b])?;
        Some(())
    }
    fn scalar(&mut self, at: u8, size: u8) -> Option<()> {
        if self.words < 10 {
            self.take(at)?;
            self.take(size)?;
        }
        self.words = self.words.checked_add(1)?;
        Some(())
    }
    fn aggregate(&mut self, at: u8, words: u8) -> Option<()> {
        if self.words >= 10 {
            self.words = self.words.checked_add(words)?;
            return Some(());
        }
        self.take(0xfe)?;
        for i in 0..words {
            if self.words >= 10 {
                self.take(0xfc)?;
                self.words += words - i;
                break;
            }
            self.scalar(at.checked_add(i * 8)?, 8)?;
        }
        self.take(0xfd)
    }
}

// The concrete Tfn accepts the value receiver itself. Ifn can instead
// point to a pointer wrapper and cannot prove a stack receiver here.
#[allow(clippy::too_many_arguments)]
pub(crate) fn receivers(
    entries: &mut [GoFunction],
    pcln: &[u8],
    trace: &super::TraceData<'_>,
    base: u64,
    data: &[u8],
    text: u64,
    links: &[u8],
    wrapper: u8,
) -> Option<()> {
    let types = Types { base, data, text };
    let (links, []) = links.as_chunks::<4>() else {
        return None;
    };
    // Collect only candidate bindings. Sort once so a shared Tfn is
    // rejected before publishing anything, even on budget exhaustion.
    let mut found = Vec::new();
    let mut remaining = 131072usize;
    for link in links {
        let ptr = data.get(offset(link, 0)?..)?;
        if ptr.get(23)? & 31 != 22 || word(ptr, 0)? != 8 {
            continue;
        }
        let ty = types.at(word(ptr, 48)?)?;
        if *ty.get(23)? != 25 || ty.get(20)? & 1 == 0 {
            continue;
        }
        let size = word(ty, 0)?;
        if !(8..=120).contains(&size) || !size.is_multiple_of(8) {
            continue;
        }
        let extra = ty.get(80..)?;
        let n = count(extra, 4)?;
        remaining = remaining.checked_sub(n)?;
        let methods = extra.get(offset(extra, 8)?..)?.get(..16 * n)?;
        for m in methods.as_chunks::<16>().0 {
            let Some(pc) = offset(m, 12).and_then(|off| text.checked_add(off as u64)) else {
                continue;
            };
            let Ok(i) = entries.binary_search_by_key(&pc, |e| e.address) else {
                continue;
            };
            let f = &entries[i];
            if f.flag != 0
                || (f.func_id != 0 && f.func_id != wrapper)
                || f.args_size.map(u64::from) != Some(size + 8)
            {
                continue;
            }
            let Some(raw) = f
                .trace_record(pcln, trace)
                .filter(|r| r.first() == Some(&0xfe))
            else {
                continue;
            };
            if found.len() >= 4096 {
                return None;
            }
            let width = types.receiver(ty, m, f, raw, u8::try_from(size).ok()?);
            found.push((i, width));
        }
    }
    found.sort_unstable_by_key(|v| v.0);
    for group in found.chunk_by(|a, b| a.0 == b.0) {
        if let [(i, Some(size))] = group {
            entries[*i].header = Some(super::GoHeader::Receiver(*size));
        }
    }
    Some(())
}

impl Types<'_> {
    fn receiver(&self, ty: &[u8], m: &[u8], f: &GoFunction, raw: &[u8], size: u8) -> Option<u8> {
        let name = self.data.get(offset(m, 0)?..)?;
        let len = usize::from(*name.get(1)?);
        let symbol = f.name.as_ref()?;
        if !(1..128).contains(&len)
            || symbol.contains('[')
            || !symbol
                .as_bytes()
                .strip_suffix(name.get(2..2 + len)?)?
                .ends_with(b".")
        {
            return None;
        }
        let sig = self.data.get(offset(m, 4)?..)?;
        if sig.get(23)? & 31 != 19 || count(sig, 48)? != 1 || count(sig, 50)? > 1 {
            return None;
        }
        let first = if sig.get(20)? & 1 != 0 { 72 } else { 56 };
        let input = self.at(word(sig, first)?)?;
        if !matches!(
            *input.get(23)? & 31,
            2 | 6 | 7 | 11 | 12 | 18 | 19 | 21 | 22 | 26
        ) || word(input, 0)? != 8
        {
            return None;
        }
        if count(sig, 50)? == 1 {
            let out = self.at(word(sig, first + 8)?)?;
            if !matches!(*out.get(23)? & 31,1..=14|18..=24|26) {
                return None;
            }
        }
        let mut cursor = Trace {
            rest: raw,
            words: 0,
            budget: 64,
            receiver: true,
            array: false,
        };
        cursor.take(0xfe)?;
        self.fields(ty, 0, 1, &mut cursor)?;
        if !cursor.array && cursor.words <= 9 {
            return None;
        }
        if cursor.words >= 10 {
            cursor.take(0xfc)?;
        } else {
            cursor.scalar(size, 8)?;
        }
        cursor.take(0xff)?;
        Some(size)
    }
}

const MAX_TYPES: usize = 131_072;
const MAX_METHODS: usize = 2 * MAX_TYPES;

/// One walk per image. The stack tracks active ancestors, independently
/// of the remaining depth used to cache completed aggregate proofs.
struct OutputTypes {
    // Shared nested types recur in many signatures. Two bitsets per address
    // avoid separate map entries for each remaining depth. Leaves need no cache.
    memo: crate::fast_hash::FastHashMap<u64, (u8, u8)>,
    path: [u64; 8],
    fields_left: usize,
}

impl OutputTypes {
    fn new() -> Self {
        Self {
            memo: Default::default(),
            path: [0; 8],
            fields_left: MAX_METHODS,
        }
    }

    fn no_float(&mut self, types: &Types<'_>, addr: u64, depth: usize) -> bool {
        if depth >= self.path.len() || self.path[..depth].contains(&addr) {
            return false;
        }
        let Some(ty) = types.at(addr) else {
            return false;
        };
        let Some(kind) = ty.get(23).map(|k| k & 31) else {
            return false;
        };
        match kind {
            1..=12 | 18..=24 | 26 => return true,
            17 | 25 => {}
            _ => return false,
        }
        let bit = 1u8 << (self.path.len() - depth - 1);
        if let Some(&(done, proven)) = self.memo.get(&addr)
            && done & bit != 0
        {
            return proven & bit != 0;
        }
        if self.fields_left == 0 {
            return false;
        }
        self.path[depth] = addr;
        let proven = if kind == 17 {
            self.fields_left -= 1;
            word(ty, 48).is_some_and(|elem| self.no_float(types, elem, depth + 1))
        } else {
            let Some(fields) = types.slice(ty, 56, 24) else {
                return false;
            };
            let fields = fields.as_chunks::<24>().0;
            if fields.len() > 64 || fields.len() > self.fields_left {
                return false;
            }
            self.fields_left -= fields.len();
            fields
                .iter()
                .all(|field| word(field, 8).is_some_and(|va| self.no_float(types, va, depth + 1)))
        };
        let masks = self.memo.entry(addr).or_default();
        masks.0 |= bit;
        if proven {
            masks.1 |= bit;
        }
        proven
    }

    /// Classify an `abi.FuncType`'s return contract: `VOID`, `NON_VOID_NO_FLOAT`
    /// when every output type is recursively proven free of float/complex fields,
    /// or `NON_VOID` otherwise.
    fn func_return_kind(&mut self, types: &Types<'_>, mtyp: &[u8]) -> Option<u8> {
        let in_cnt = count(mtyp, 48)?;
        let out_cnt = count(mtyp, 50)? & 0x7fff;
        if out_cnt == 0 {
            return Some(super::GoReturns::VOID);
        }
        let first: usize = if *mtyp.get(20)? & 1 != 0 { 72 } else { 56 };
        let all_non_float = out_cnt <= 32
            && (0..out_cnt).all(|k| {
                in_cnt
                    .checked_add(k)
                    .and_then(|idx| idx.checked_mul(8))
                    .and_then(|delta| first.checked_add(delta))
                    .and_then(|off| word(mtyp, off))
                    .is_some_and(|addr| self.no_float(types, addr, 0))
            });
        Some(if all_non_float {
            super::GoReturns::NON_VOID_NO_FLOAT
        } else {
            super::GoReturns::NON_VOID
        })
    }
}

pub(crate) fn resolve(
    entries: &mut [GoFunction],
    pcln: &[u8],
    trace: &super::TraceData<'_>,
    base: u64,
    data: &[u8],
    text: u64,
    links: &[u8],
) -> Option<()> {
    let types = Types { base, data, text };
    // Keep only the few candidate indices and a borrowed descriptor.
    // Deferring publication until the scan ends rejects conflicting
    // bindings and exhausted budgets without a full per-PC index.
    let mut candidates = Vec::new();
    let legacy = trace.legacy();
    for (index, f) in entries.iter().enumerate() {
        if let Some((size, args)) = f.stack_candidate(pcln, &legacy) {
            if candidates.len() == 256 {
                return None;
            }
            candidates.push((index, size, args, None));
        }
    }
    let mut left = 131072usize;
    let (tables, []) = links.as_chunks::<8>() else {
        return None;
    };
    for link in tables {
        let tab = types.at(word(link, 0)?)?;
        let interface = types.at(word(tab, 0)?)?;
        if *interface.get(23)? != 20 || word(interface, 0)? != 16 {
            return None;
        }
        let methods = types.slice(interface, 56, 8)?;
        left = left.checked_sub(methods.len() / 8)?;
        for (i, method) in methods.as_chunks::<8>().0.iter().enumerate() {
            let pc = word(tab, 24 + i * 8)?;
            if let Ok(j) = candidates.binary_search_by_key(&pc, |c| entries[c.0].address) {
                let binding = &mut candidates[j].3;
                // Even a second entry of the same size need not be the same type.
                *binding = Some(if binding.is_none() {
                    Some((tab, method))
                } else {
                    None
                });
            }
        }
    }
    for (index, size, args, binding) in candidates {
        if let Some(Some((tab, method))) = binding
            && let Some(consumed) = types.method(tab, method, &entries[index], size, args)
        {
            entries[index].legacy_stack_pair = Some(size);
            // Both views start at the same slot. Include the terminator
            // in the length check without repeating the descriptor walk.
            if entries[index]
                .stack_candidate(pcln, trace)
                .is_some_and(|(_, record)| record.len() >= consumed)
            {
                entries[index].stack_pair = Some(size);
            }
        }
    }
    Some(())
}

/// Byte offset from an `abi.Type` start to its trailing `abi.UncommonType`
/// header on 64-bit Go 1.20+ (kinds from `internal/abi/type.go`).
const fn uncommon_offset(kind_low: u8) -> usize {
    match kind_low {
        25 => 80, // StructType
        22 => 56, // PtrType
        23 => 56, // SliceType
        17 => 72, // ArrayType
        18 => 64, // ChanType
        19 => 56, // FuncType
        20 => 80, // InterfaceType
        21 => 88, // MapType
        _ => 48,  // basic Type
    }
}

// cmd/compile/internal/staticinit creates map.init.N with an empty
// signature. PathToPrefix escapes dots in the last path component.
// The suffix is only a candidate. Linker names can be supplied by hand.
fn outlined_map(entry: &GoFunction) -> bool {
    if entry.flag != 0 || entry.func_id != 0 || entry.args_size != Some(0) {
        return false;
    }
    let Some((package, digits)) = entry
        .name
        .as_deref()
        .and_then(|n| n.rsplit_once(".map.init."))
    else {
        return false;
    };
    let last = package.rsplit('/').next().unwrap_or(package);
    !last.is_empty()
        && !last.contains(['.', '(', ')', '[', ']'])
        && super::release_number(digits).is_some()
}

fn is_compiler_void_wrapper_name(name: &str) -> bool {
    let Some(suffix) = name
        .rsplit_once(".deferwrap")
        .or_else(|| name.rsplit_once(".gowrap"))
        .map(|(_, digits)| digits)
    else {
        return false;
    };
    !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
}

fn read_vm<'a>(regions: &[(u64, &'a [u8])], va: u64, len: usize) -> Option<&'a [u8]> {
    for &(base, bytes) in regions {
        if let Some(delta) = va.checked_sub(base)
            && let Ok(at) = usize::try_from(delta)
            && let Some(slice) = bytes.get(at..).and_then(|s| s.get(..len))
        {
            return Some(slice);
        }
    }
    None
}

/// Recover verified void/non-void return contracts for compiled Go120 amd64
/// functions from four independent runtime sources:
/// 1. A stack of type references from `typelinks` and `itablinks` reaches
///    `uncommonType.methods` (`ifn`/`tfn`) and their `abi.FuncType.outCount`.
/// 2. `itablinks` associates `InterfaceType.Methods[j].Typ` with `itab.fun[j]`.
/// 3. `moduledata.inittasks` (`[]*initTask`, validated all-or-nothing).
/// 4. Compiler-synthesized `.deferwrap<N>` and `.gowrap<N>` wrappers (`FuncIDWrapper`,
///    `flag == 0`, `args_size == 0`), whose runtime contracts are `func()`.
///
/// A cap on declarations can hide a conflict at any PC, so discard that
/// index. Exhausting just the field proof preserves the output count.
#[allow(clippy::too_many_arguments)]
pub(crate) fn returns(
    entries: &[GoFunction],
    base: u64,
    data: &[u8],
    text: u64,
    typelinks: Option<&[u8]>,
    itablinks: Option<&[u8]>,
    inittasks: Option<(u64, u64)>,
    module_region: Option<(u64, &[u8])>,
    wrapper: Option<u8>,
) -> super::GoReturns {
    let types = Types { base, data, text };
    let mut rows: Vec<(u64, u8)> = Vec::new();
    let is_compiled = |pc: u64| {
        entries
            .binary_search_by_key(&pc, |e| e.address)
            .ok()
            .is_some_and(|i| entries[i].flag == 0)
    };
    let mut record = |pc: u64, kind: u8| {
        if is_compiled(pc) {
            rows.push((pc, kind));
        }
    };

    // 1 & 2. Visit itab slots first, then drain the type stack.
    if !data.is_empty() && (typelinks.is_some() || itablinks.is_some()) {
        let mut outputs = OutputTypes::new();
        let mut graph_fields_left = MAX_METHODS;
        // Bitset over 4-byte aligned offsets in `.rodata` (temporary, dropped on return).
        let bit_words = (data.len() / 4 + 1).div_ceil(64);
        let mut visited = vec![0u64; bit_words];
        let mut work: Vec<usize> = Vec::new();
        let mut scheduled = 0;
        let mut push_off = |off: usize, visited: &mut [u64], work: &mut Vec<usize>| {
            if !off.is_multiple_of(4) || off.checked_add(48).is_none_or(|end| end > data.len()) {
                return;
            }
            let idx = off / 4;
            let mask = 1u64 << (idx % 64);
            let slot = &mut visited[idx / 64];
            if *slot & mask == 0 {
                if scheduled >= MAX_TYPES {
                    scheduled = MAX_TYPES + 1;
                    return;
                }
                scheduled += 1;
                *slot |= mask;
                work.push(off);
            }
        };
        if let Some(links) = typelinks
            && let (chunks, []) = links.as_chunks::<4>()
        {
            for link in chunks {
                if let Some(off) = offset(link, 0) {
                    push_off(off, &mut visited, &mut work);
                }
            }
        }
        if let Some(links) = itablinks
            && let (tables, []) = links.as_chunks::<8>()
        {
            let mut itab_budget = MAX_METHODS;
            for link in tables {
                let Some(tab_va) = word(link, 0) else {
                    continue;
                };
                let Some(tab) = types.at(tab_va) else {
                    continue;
                };
                let (Some(inter_va), Some(typ_va)) = (word(tab, 0), word(tab, 8)) else {
                    continue;
                };
                for va in [inter_va, typ_va] {
                    if let Some(off) = va.checked_sub(base).and_then(|d| usize::try_from(d).ok()) {
                        push_off(off, &mut visited, &mut work);
                    }
                }
                let Some(inter) = types.at(inter_va) else {
                    continue;
                };
                if inter.get(23).is_none_or(|&k| k & 31 != 20) {
                    continue;
                }
                if word(inter, 64).is_some_and(|count| count > 256) {
                    return super::GoReturns::default();
                }
                let Some(methods) = types.slice(inter, 56, 8) else {
                    continue;
                };
                let mlen = methods.len() / 8;
                if itab_budget < mlen {
                    return super::GoReturns::default();
                }
                itab_budget -= mlen;
                for (j, m) in methods.as_chunks::<8>().0.iter().enumerate() {
                    let Some(mtyp_o) = offset(m, 4) else {
                        continue;
                    };
                    let Some(mtyp) = data.get(mtyp_o..) else {
                        continue;
                    };
                    if mtyp.get(23).is_none_or(|&k| k & 31 != 19) {
                        continue;
                    }
                    let Some(ret_kind) = outputs.func_return_kind(&types, mtyp) else {
                        continue;
                    };
                    if let Some(fpc) = word(tab, 24 + j * 8) {
                        record(fpc, ret_kind);
                    }
                }
            }
        }

        let mut methods_seen = 0usize;
        while let Some(toff) = work.pop() {
            let Some(ty) = data.get(toff..) else {
                continue;
            };
            if ty.len() < 48 {
                continue;
            }
            let tflag = ty[20];
            let kind = ty[23] & 31;
            if let Some(ptr_to_this) = offset(ty, 44)
                && ptr_to_this > 0
            {
                push_off(ptr_to_this, &mut visited, &mut work);
            }
            let mut push_va = |va: u64, visited: &mut [u64], work: &mut Vec<usize>| {
                if let Some(off) = va.checked_sub(base).and_then(|d| usize::try_from(d).ok()) {
                    push_off(off, visited, work);
                }
            };
            match kind {
                17 | 18 | 22 | 23 => {
                    if let Some(elem_va) = word(ty, 48) {
                        push_va(elem_va, &mut visited, &mut work);
                    }
                }
                21 => {
                    if let Some(k_va) = word(ty, 48) {
                        push_va(k_va, &mut visited, &mut work);
                    }
                    if let Some(v_va) = word(ty, 56) {
                        push_va(v_va, &mut visited, &mut work);
                    }
                }
                25 => {
                    if word(ty, 64).is_some_and(|count| count > 1024) {
                        return super::GoReturns::default();
                    }
                    if let Some(fields) = types.slice(ty, 56, 24) {
                        let Some(left) = graph_fields_left.checked_sub(fields.len() / 24) else {
                            return super::GoReturns::default();
                        };
                        graph_fields_left = left;
                        for field in fields.as_chunks::<24>().0 {
                            if let Some(ft_va) = word(field, 8) {
                                push_va(ft_va, &mut visited, &mut work);
                            }
                        }
                    }
                }
                _ => {}
            }
            if tflag & 1 == 0 {
                continue;
            }
            let uoff = toff + uncommon_offset(kind);
            let Some(uncommon) = data.get(uoff..) else {
                continue;
            };
            let (Some(mcount), Some(moff)) = (count(uncommon, 4), offset(uncommon, 8)) else {
                continue;
            };
            if mcount > 4096 || methods_seen + mcount > MAX_METHODS {
                return super::GoReturns::default();
            }
            if mcount == 0 {
                continue;
            }
            let Some(methods) = uncommon.get(moff..).and_then(|s| s.get(..mcount * 16)) else {
                continue;
            };
            methods_seen += mcount;
            for m in methods.as_chunks::<16>().0 {
                let Some(name_o) = offset(m, 0) else {
                    continue;
                };
                if data
                    .get(name_o..)
                    .and_then(|n| n.get(1))
                    .is_none_or(|&len| len == 0)
                {
                    continue;
                }
                let Some(mtyp_o) = offset(m, 4) else {
                    continue;
                };
                let Some(mtyp) = data.get(mtyp_o..) else {
                    continue;
                };
                if mtyp.get(23).is_none_or(|&k| k & 31 != 19) {
                    continue;
                }
                let Some(ret_kind) = outputs.func_return_kind(&types, mtyp) else {
                    continue;
                };
                for slot in [8, 12] {
                    if let Some(fn_o) = offset(m, slot)
                        && fn_o > 0
                        && let Some(fpc) = text.checked_add(fn_o as u64)
                    {
                        record(fpc, ret_kind);
                    }
                }
            }
        }
        if scheduled > MAX_TYPES {
            return super::GoReturns::default();
        }
    }

    // 3. `moduledata.inittasks`: every package init function has signature `func()`.
    // Validate all tasks before publishing any PC.
    if let Some((ptr, len)) = inittasks {
        let mut regions: [(u64, &[u8]); 2] = [(base, data), (0, &[])];
        let rslice = if let Some(m) = module_region {
            regions[1] = m;
            &regions[..]
        } else {
            &regions[..1]
        };
        if let Ok(byte_len) = usize::try_from(len.saturating_mul(8))
            && let Some(arr) = read_vm(rslice, ptr, byte_len)
        {
            let mut task_pcs: Vec<u64> = Vec::new();
            let mut valid = true;
            for chunk in arr.as_chunks::<8>().0 {
                let Some(tva) = word(chunk, 0) else {
                    valid = false;
                    break;
                };
                let Some(hdr) = read_vm(rslice, tva, 8) else {
                    valid = false;
                    break;
                };
                let state = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                let nfns = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
                if state != 0 || nfns > 512 {
                    valid = false;
                    break;
                }
                if nfns == 0 {
                    continue;
                }
                let Some(fns) = read_vm(rslice, tva.saturating_add(8), nfns * 8) else {
                    valid = false;
                    break;
                };
                for fchunk in fns.as_chunks::<8>().0 {
                    let Some(fpc) = word(fchunk, 0) else {
                        valid = false;
                        break;
                    };
                    let Ok(idx) = entries.binary_search_by_key(&fpc, |e| e.address) else {
                        valid = false;
                        break;
                    };
                    let entry = &entries[idx];
                    if entry.flag != 0 || entry.args_size != Some(0) {
                        valid = false;
                        break;
                    }
                    task_pcs.push(fpc);
                }
                if !valid {
                    break;
                }
            }
            if valid {
                for fpc in task_pcs {
                    rows.push((fpc, super::GoReturns::VOID));
                }
            }
        }
    }

    // 4. Compiler-synthesized `.deferwrap<N>` and `.gowrap<N>` wrappers (`func()`).
    if let Some(wrapper_id) = wrapper {
        for entry in entries {
            if entry.flag == 0
                && entry.func_id == wrapper_id
                && entry.args_size == Some(0)
                && entry
                    .name
                    .as_deref()
                    .is_some_and(is_compiler_void_wrapper_name)
            {
                rows.push((entry.address, super::GoReturns::VOID));
            } else if matches!(wrapper_id, 22 | 23) && outlined_map(entry) {
                // This tag stays out of lookup. Current readers also need
                // the package init task and decoded caller and body evidence.
                rows.push((entry.address, super::GoReturns::MAP_INITIALIZER));
            }
        }
    }

    super::GoReturns::from_rows(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_header_value_method_needs_its_own_tfn_and_array_layout() {
        let mut data = [0u8; 768];
        let mut put = |at: usize, n: u64| data[at..at + 8].copy_from_slice(&n.to_le_bytes());
        // A pointer link, its concrete struct, and a single [2]uint32 field.
        put(0, 8);
        put(48, 64);
        put(64, 8);
        put(120, 192);
        put(128, 1);
        put(136, 1);
        put(152, 16);
        put(160, (480 << 32) | 464);
        put(168, (64 << 32) | 96);
        put(200, 224);
        put(224, 8);
        put(272, 304);
        put(288, 2);
        put(304, 4);
        put(536, 608);
        put(608, 8);
        data[23] = 22;
        data[84] = 1;
        data[87] = 25;
        data[148] = 1;
        data[247] = 17;
        data[327] = 10;
        data[464..467].copy_from_slice(&[0, 1, b'M']);
        data[503] = 19;
        data[528] = 1;
        data[631] = 11;
        let raw = [0xfe, 0xfe, 0, 4, 4, 4, 0xfd, 0xfd, 8, 8, 0xff];
        let check = |bytes: &[u8], trace: &[u8], links: &[u8]| {
            let mut rows = [GoFunction {
                address: 0x1040,
                end: 0x1060,
                table_offset: 0,
                name: Some("p.T.M".to_owned()),
                func_id: 0,
                func_id_offset: 40,
                flag: 0,
                flag_offset: 41,
                args_size: Some(16),
                args_size_offset: 8,
                defer_return: None,
                arg_liveness: None,
                input_groups: None,
                header: None,
                stack_pair: None,
                legacy_groups: None,
                legacy_stack_pair: None,
            }];
            let mut pcln = [0; 68];
            pcln[43] = 6;
            let data = super::super::TraceData::new(&rows, &pcln, trace);
            receivers(&mut rows, &pcln, &data, 0, bytes, 0x1000, links, 23);
            rows[0].header
        };
        assert_eq!(
            check(&data, &raw, &[0; 4]),
            Some(super::super::GoHeader::Receiver(8))
        );
        assert_eq!(check(&data, &raw, &[0; 8]), None);
        assert_eq!(check(&data, &raw[..10], &[0; 4]), None);
        for at in [172, 288, 528, 608] {
            let mut broken = data;
            broken[at] ^= 1;
            assert_eq!(check(&broken, &raw, &[0; 4]), None);
        }
    }

    #[test]
    fn go_frame_needs_both_method_bindings_and_the_exact_compiler_trace() {
        let mut data = [0u8; 1024];
        // A named function receiver, an interface with one method and
        // one struct of ten uint64 fields passed in both directions.
        let mut put = |at: usize, n: u64| data[at..at + 8].copy_from_slice(&n.to_le_bytes());
        put(0, 64);
        put(8, 160);
        put(24, 0x1040);
        put(64, 16);
        put(64 + 56, 144);
        put(64 + 64, 1);
        put(64 + 72, 1);
        put(144, (288 << 32) | 264);
        put(160, 8);
        put(168, 8);
        put(216 + 8, 16);
        put(232, (288 << 32) | 264);
        put(240, 0x40);
        put(288 + 56, 384);
        put(288 + 64, 384);
        put(384, 80);
        put(384 + 56, 480);
        put(384 + 64, 10);
        put(384 + 72, 10);
        for i in 0..10 {
            put(480 + i * 24 + 8, 736);
            put(480 + i * 24 + 16, (i * 8) as u64);
        }
        put(736, 8);
        data[64 + 23] = 20;
        data[160 + 20] = 1;
        data[160 + 23] = 0x33;
        data[216 + 4] = 1;
        data[264..267].copy_from_slice(&[0, 1, b'M']);
        data[288 + 23] = 0x33;
        data[288 + 48] = 1;
        data[288 + 50] = 1;
        data[384 + 23] = 25;
        data[736 + 23] = 11;
        let mut pcln = [0; 68];
        pcln[43] = 6;
        let args = [
            160, 8, 0xfe, 0, 8, 8, 8, 16, 8, 24, 8, 32, 8, 40, 8, 48, 8, 56, 8, 64, 8, 0xfc, 0xfd,
            0xff,
        ];
        let check = |data: &[u8], args: &[u8], links: &[u8], name: &str| {
            let mut rows = [GoFunction {
                address: 0x1040,
                end: 0x1080,
                table_offset: 0,
                name: Some(name.to_owned()),
                func_id: 0,
                func_id_offset: 40,
                flag: 0,
                flag_offset: 41,
                args_size: Some(168),
                args_size_offset: 8,
                defer_return: None,
                arg_liveness: None,
                input_groups: None,
                header: None,
                stack_pair: None,
                legacy_groups: None,
                legacy_stack_pair: None,
            }];
            let trace = super::super::TraceData::new(&rows, &pcln, args);
            resolve(&mut rows, &pcln, &trace, 0, data, 0x1000, links);
            if let Some(size) = rows[0].stack_pair {
                let mut adjacent = pcln;
                adjacent[44] = u8::try_from(args.len() - 1).unwrap();
                rows[0].stack_pair = None;
                rows[0].legacy_stack_pair = None;
                let bounds = super::super::TraceData::new(&rows, &adjacent, args);
                resolve(&mut rows, &adjacent, &bounds, 0, data, 0x1000, links);
                assert_eq!(rows[0].legacy_stack_pair, Some(size));
                assert_eq!(rows[0].stack_pair, None);
                return Some(size);
            }
            rows[0].stack_pair
        };
        assert_eq!(check(&data, &args, &[0; 8], "p.T.M"), Some(80));
        data[160 + 23] = 19;
        assert_eq!(check(&data, &args, &[0; 8], "p.T.M"), None);
        data[160 + 20] |= 32;
        assert_eq!(check(&data, &args, &[0; 8], "p.T.M"), Some(80));
        for len in 0..args.len() {
            assert_eq!(check(&data, &args[..len], &[0; 8], "p.T.M"), None);
        }
        for links in [&[][..], &[0; 16], &[255; 8]] {
            assert_eq!(check(&data, &args, links, "p.T.M"), None);
        }
        assert_eq!(check(&data, &args, &[0; 8], "p.T[int].M"), None);
        assert_eq!(check(&data, &args, &[0; 8], "p.T.N"), None);
        for at in [
            16,
            24,
            144,
            232,
            240,
            288 + 50,
            288 + 64,
            384,
            480 + 16,
            736 + 23,
        ] {
            let mut conflict = data;
            conflict[at] ^= 1;
            assert_eq!(check(&conflict, &args, &[0; 8], "p.T.M"), None, "{at}");
        }
    }

    #[test]
    fn go_returns_recovers_typelinks_itab_inittasks_wrappers_and_drops_conflicts() {
        let mut data = [0u8; 1024];
        fn put64(data: &mut [u8], at: usize, n: u64) {
            data[at..at + 8].copy_from_slice(&n.to_le_bytes());
        }
        fn put32(data: &mut [u8], at: usize, n: u32) {
            data[at..at + 4].copy_from_slice(&n.to_le_bytes());
        }
        // Offset 0: StructType (kind 25, uncommon at +80) with 2 methods:
        //   method 0 -> 0x1040 (outCount=0 -> Void)
        //   method 1 -> 0x1080 (outCount=1 -> NonVoid)
        data[20] = 1; // TFlagUncommon
        data[23] = 25; // Struct
        // UncommonType at 80: mcount=2 at +4, moff=16 at +8 -> methods at 96
        data[84] = 2;
        put32(&mut data, 88, 16);
        // Method 0 at 96: name=300, mtyp=320, ifn=0x40, tfn=0x40
        put32(&mut data, 96, 300);
        put32(&mut data, 100, 320);
        put32(&mut data, 104, 0x40);
        put32(&mut data, 108, 0x40);
        // Method 1 at 112: name=304, mtyp=400, ifn=0x80, tfn=0x140 (conflict with method 2)
        put32(&mut data, 112, 304);
        put32(&mut data, 116, 400);
        put32(&mut data, 120, 0x80);
        put32(&mut data, 124, 0x140);
        // Names at 300 and 304
        data[300..303].copy_from_slice(&[0, 1, b'V']);
        data[304..307].copy_from_slice(&[0, 1, b'R']);
        // FuncType Void at 320 (kind 19, outCount at +50 = 0)
        data[320 + 23] = 19;
        // FuncType NonVoid at 400 (kind 19, outCount at +50 = 1)
        data[400 + 23] = 19;
        data[400 + 50] = 1;
        // Itab at 512: inter=560, typ=0, fun[0]=0x140 (Void -> conflicts with 0x140 NonVoid above)
        put64(&mut data, 512, 0x2000 + 560);
        put64(&mut data, 520, 0x2000);
        put64(&mut data, 536, 0x1140);
        // InterfaceType at 560 (kind 20, methods slice at +56: ptr=640, len=1, cap=1)
        data[560 + 23] = 20;
        put64(&mut data, 560 + 56, 0x2000 + 640);
        put64(&mut data, 560 + 64, 1);
        put64(&mut data, 560 + 72, 1);
        // imethod at 640: name=300, typ=320 (Void)
        put32(&mut data, 640, 300);
        put32(&mut data, 644, 320);
        // inittasks slice at 700: 1 task pointer -> task at 720 (state=0, nfns=1, fn=0x10c0)
        put64(&mut data, 700, 0x2000 + 720);
        put32(&mut data, 720, 0);
        put32(&mut data, 724, 1);
        put64(&mut data, 728, 0x10c0);

        let mk = |addr: u64, name: &str, func_id: u8, flag: u8, args: u32| GoFunction {
            address: addr,
            end: addr + 0x20,
            table_offset: 0,
            name: Some(name.to_owned()),
            func_id,
            func_id_offset: 40,
            flag,
            flag_offset: 41,
            args_size: Some(args),
            args_size_offset: 8,
            defer_return: None,
            arg_liveness: None,
            input_groups: None,
            header: None,
            stack_pair: None,
            legacy_groups: None,
            legacy_stack_pair: None,
        };
        let entries = [
            mk(0x1040, "p.T.V", 0, 0, 8),
            mk(0x1080, "p.T.R", 0, 0, 8),
            mk(0x10c0, "p.init.0", 0, 0, 0),
            mk(0x1100, "p.F.deferwrap1", 23, 0, 0),
            mk(0x1120, "p.asmfn", 0, 4, 0),
            mk(0x1140, "p.T.Conflict", 0, 0, 8),
        ];
        let typelinks = 0u32.to_le_bytes();
        let itablinks = (0x2000u64 + 512).to_le_bytes();
        let found = returns(
            &entries,
            0x2000,
            &data,
            0x1000,
            Some(&typelinks),
            Some(&itablinks),
            Some((0x2000 + 700, 1)),
            None,
            Some(23),
        );
        assert_eq!(found.lookup(0x1040), Some(super::super::GoReturn::Void));
        assert_eq!(found.lookup(0x1080), Some(super::super::GoReturn::NonVoid));
        assert_eq!(found.lookup(0x10c0), Some(super::super::GoReturn::Void));
        assert_eq!(found.lookup(0x1100), Some(super::super::GoReturn::Void));
        assert_eq!(found.lookup(0x1120), None);
        assert_eq!(found.lookup(0x1140), None);
    }

    #[test]
    fn audit68_go_shared_dag_cycle_and_remaining_depth() {
        let mut data = vec![0u8; 8 * 2048];
        for i in 0..7 {
            let at = i * 2048;
            data[at + 23] = 25;
            data[at + 56..at + 64].copy_from_slice(&((at + 80) as u64).to_le_bytes());
            data[at + 64] = 64;
            data[at + 72] = 64;
            for j in 0..64 {
                let field = at + 88 + j * 24;
                data[field..field + 8].copy_from_slice(&((at + 2048) as u64).to_le_bytes());
            }
        }
        data[7 * 2048 + 23] = 2;
        // The entire proof has 448 edges, even though it has 64^7 paths.
        let types = Types {
            base: 0,
            text: 0,
            data: &data,
        };
        let mut walk = OutputTypes::new();
        walk.fields_left = 7 * 64;
        assert!(walk.no_float(&types, 0, 0));
        assert_eq!(walk.fields_left, 0);
        assert!(walk.no_float(&types, 0, 0));
        walk.fields_left = 7 * 64;
        assert!(!walk.no_float(&types, 0, 1));
        data[88..96].fill(0);
        let cyclic = Types {
            base: 0,
            text: 0,
            data: &data,
        };
        let mut walk = OutputTypes::new();
        assert!(!walk.no_float(&cyclic, 0, 0));
        assert_eq!(walk.fields_left, MAX_METHODS - 64);
    }

    #[test]
    fn audit68_go_budget_is_shared_across_output_types() {
        // Distinct structs share the same 64 field records, all int.
        // Two outputs per method consume more than 262144 field edges.
        const BASE: u64 = 0x2000;
        const FIELDS: usize = 0x11000;
        const START: usize = 0x12000;
        let mut data = vec![0u8; START + 4096 * 240];
        data[20] = 1;
        data[23] = 25;
        data[84..86].copy_from_slice(&4096u16.to_le_bytes());
        data[88] = 16;
        data[0x10f01] = 1;
        data[0x10f80 + 23] = 2;
        for i in 0..64 {
            let at = FIELDS + i * 24 + 8;
            data[at..at + 8].copy_from_slice(&(BASE + 0x10f80).to_le_bytes());
        }
        for i in 0..4096 {
            let method = 96 + i * 16;
            let sig = START + i * 240;
            data[method..method + 4].copy_from_slice(&0x10f00u32.to_le_bytes());
            data[method + 4..method + 8]
                .copy_from_slice(&u32::try_from(sig).unwrap().to_le_bytes());
            data[method + 8] = if i == 0 { 0x40 } else { 0x80 };
            data[sig + 23] = 19;
            data[sig + 50] = 2;
            for k in 0..2 {
                let at = sig + 56 + k * 8;
                let ty = sig + 80 + k * 80;
                data[at..at + 8].copy_from_slice(&(BASE + ty as u64).to_le_bytes());
                data[ty + 23] = 25;
                data[ty + 56..ty + 64].copy_from_slice(&(BASE + FIELDS as u64).to_le_bytes());
                data[ty + 64] = 64;
                data[ty + 72] = 64;
            }
        }
        let entries = [return_entry(0x1040, "X"), return_entry(0x1080, "Y")];
        let scan = |data: &[u8]| {
            returns(
                &entries,
                BASE,
                data,
                0x1000,
                Some(&0u32.to_le_bytes()),
                None,
                None,
                None,
                None,
            )
        };
        let found = scan(&data);
        assert!(found.lookup_non_float(0x1040));
        assert_eq!(found.lookup(0x1080), Some(super::super::GoReturn::NonVoid));
        assert!(!found.lookup_non_float(0x1080));
        // An oversized declaration set may hide a void/non-void conflict.
        data[84..86].copy_from_slice(&4097u16.to_le_bytes());
        assert_eq!(scan(&data).lookup(0x1040), None);
    }

    #[test]
    fn go_returns_non_float_distinguishes_integer_and_float_outputs() {
        let mut data = vec![0u8; 2048];
        fn put16(data: &mut [u8], at: usize, n: u16) {
            data[at..at + 2].copy_from_slice(&n.to_le_bytes());
        }
        fn put32(data: &mut [u8], at: usize, n: u32) {
            data[at..at + 4].copy_from_slice(&n.to_le_bytes());
        }
        fn put64(data: &mut [u8], at: usize, n: u64) {
            data[at..at + 8].copy_from_slice(&n.to_le_bytes());
        }
        // Struct type at 0 with TFlagUncommon and 2 methods at offset 96 (80 + 16).
        data[20] = 1;
        data[23] = 25;
        put16(&mut data, 80 + 4, 2);
        put32(&mut data, 80 + 8, 16);
        // Method 0: mtyp=400 (returns int -> non-float), tfn=0x40
        put32(&mut data, 96, 300);
        put32(&mut data, 100, 400);
        put32(&mut data, 104, 0x40);
        put32(&mut data, 108, 0x40);
        // Method 1: mtyp=480 (returns struct { int; float64 } -> float!), tfn=0x80
        put32(&mut data, 112, 304);
        put32(&mut data, 116, 480);
        put32(&mut data, 120, 0x80);
        put32(&mut data, 124, 0x80);
        data[300..303].copy_from_slice(&[0, 1, b'I']);
        data[304..307].copy_from_slice(&[0, 1, b'F']);
        // FuncType at 400: 0 inputs, 1 output -> int type at 600
        data[400 + 23] = 19;
        data[400 + 50] = 1;
        put64(&mut data, 400 + 56, 0x2000 + 600);
        // FuncType at 480: 0 inputs, 1 output -> struct type at 700
        data[480 + 23] = 19;
        data[480 + 50] = 1;
        put64(&mut data, 480 + 56, 0x2000 + 700);
        // int type at 600 (kind 2)
        data[600 + 23] = 2;
        // float64 type at 650 (kind 14)
        data[650 + 23] = 14;
        // struct type at 700 (kind 25, fields slice at +56: ptr=800, len=2, cap=2)
        data[700 + 23] = 25;
        put64(&mut data, 700 + 56, 0x2000 + 800);
        put64(&mut data, 700 + 64, 2);
        put64(&mut data, 700 + 72, 2);
        // StructField 0 at 800 (24 bytes): typ at +8 -> int (600)
        put64(&mut data, 800 + 8, 0x2000 + 600);
        // StructField 1 at 824: typ at +8 -> float64 (650)
        put64(&mut data, 824 + 8, 0x2000 + 650);

        let entries = [return_entry(0x1040, "p.T.I"), return_entry(0x1080, "p.T.F")];
        let typelinks = 0u32.to_le_bytes();
        let found = returns(
            &entries,
            0x2000,
            &data,
            0x1000,
            Some(&typelinks),
            None,
            None,
            None,
            None,
        );
        assert_eq!(found.lookup(0x1040), Some(super::super::GoReturn::NonVoid));
        assert_eq!(found.lookup(0x1080), Some(super::super::GoReturn::NonVoid));
        assert!(found.lookup_non_float(0x1040));
        assert!(!found.lookup_non_float(0x1080));
    }

    fn return_entry(addr: u64, name: &str) -> GoFunction {
        GoFunction {
            address: addr,
            end: addr + 0x20,
            table_offset: 0,
            name: Some(name.to_owned()),
            func_id: 0,
            func_id_offset: 40,
            flag: 0,
            flag_offset: 41,
            args_size: Some(8),
            args_size_offset: 8,
            defer_return: None,
            arg_liveness: None,
            input_groups: None,
            header: None,
            stack_pair: None,
            legacy_groups: None,
            legacy_stack_pair: None,
        }
    }
}
