//! Direct amd64 helper calls from the Go120 pclntab family.
//! The table layout alone cannot identify a toolchain release.

use super::{GoPclnLayout, GoTable, inline_release};
use std::num::NonZeroU64;

/// Register order is the helper's own, even when it differs from ABIInternal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Contract {
    MapInitNoop = 1,
    Nanotime = 2,
    Unspill = 3,
    CallRet = 4,
    PanicIndex = 5,
    Exit = 6,
    RawSyscall = 7,
    Futex = 8,
    /// Preservation only. The saved register bank is not a scalar argument.
    Spill = 9,
}

// A compact layout copied into the call table for the emitter.
#[derive(Clone, Copy, Debug)]
pub(crate) enum StackOutput {
    Word32,
    Pair64,
}

impl Contract {
    pub(crate) fn stack_output(self) -> Option<StackOutput> {
        match self {
            Self::RawSyscall => Some(StackOutput::Pair64),
            Self::Futex => Some(StackOutput::Word32),
            _ => None,
        }
    }

    pub(crate) fn decode(value: u32) -> Option<Self> {
        match value {
            1 => Some(Self::MapInitNoop),
            2 => Some(Self::Nanotime),
            3 => Some(Self::Unspill),
            4 => Some(Self::CallRet),
            5 => Some(Self::PanicIndex),
            6 => Some(Self::Exit),
            7 => Some(Self::RawSyscall),
            8 => Some(Self::Futex),
            9 => Some(Self::Spill),
            _ => None,
        }
    }

    pub(crate) fn registers(self) -> &'static [&'static str] {
        match self {
            Self::MapInitNoop | Self::Nanotime | Self::Exit | Self::RawSyscall | Self::Futex => &[],
            Self::Spill | Self::Unspill => &["r12"],
            Self::CallRet => &["rdx", "rdi", "rsi", "rcx", "r12"],
            Self::PanicIndex => &["rax", "rcx"],
        }
    }

    /// Byte offset from the caller's SP and width in bits, excluding results.
    pub(crate) fn stack(self) -> &'static [(u32, u16)] {
        match self {
            Self::Exit => &[(0, 32)],
            Self::RawSyscall => &[(0, 64), (8, 64), (16, 64), (24, 64)],
            Self::Futex => &[(0, 64), (8, 32), (12, 32), (16, 64), (24, 64), (32, 32)],
            _ => &[],
        }
    }

    // Check the machine convention as well as _func. In particular callRet
    // is a local assembler symbol with no package prefix.
    fn matches(self, code: &[u8], jump: Option<i32>) -> bool {
        match self {
            Self::MapInitNoop => code.starts_with(&[0xc3]),
            Self::Nanotime => code.starts_with(&[
                0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x49, 0x89, 0xe4, 0x49, 0x8b, 0x5e,
                0x30,
            ]),
            Self::Unspill | Self::Spill => register_bank(code, self == Self::Spill),
            Self::CallRet => {
                code.starts_with(&[
                    0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x28, 0x48, 0x89, 0x14, 0x24, 0x48,
                    0x89, 0x7c, 0x24, 8, 0x48, 0x89, 0x74, 0x24, 16, 0x48, 0x89, 0x4c, 0x24, 24,
                    0x4c, 0x89, 0x64, 0x24, 32, 0xe8,
                ]) && code.get(37..43) == Some(&[0x48, 0x83, 0xc4, 0x28, 0x5d, 0xc3])
            }
            Self::PanicIndex => {
                code.starts_with(&[0x48, 0x89, 0xcb, 0xe9])
                    && jump.is_some_and(|rel| code.get(4..8) == Some(&rel.to_le_bytes()))
            }
            Self::Exit => {
                code.starts_with(&[0x8b, 0x7c, 0x24, 8, 0xb8, 0xe7, 0, 0, 0, 0x0f, 5, 0xc3])
            }
            Self::RawSyscall => code.starts_with(&[
                0x48, 0x8b, 0x7c, 0x24, 16, 0x48, 0x8b, 0x74, 0x24, 24, 0x48, 0x8b, 0x54, 0x24, 32,
                0x48, 0x8b, 0x44, 0x24, 8, 0x0f, 5, 0x48, 0x89, 0x44, 0x24, 40, 0x48, 0x89, 0x54,
                0x24, 48, 0xc3,
            ]),
            Self::Futex => code.starts_with(&[
                0x48, 0x8b, 0x7c, 0x24, 8, 0x8b, 0x74, 0x24, 16, 0x8b, 0x54, 0x24, 20, 0x4c, 0x8b,
                0x54, 0x24, 24, 0x4c, 0x8b, 0x44, 0x24, 32, 0x44, 0x8b, 0x4c, 0x24, 40, 0xb8, 0xca,
                0, 0, 0, 0x0f, 5, 0x89, 0x44, 0x24, 48, 0xc3,
            ]),
        }
    }
}

#[derive(Default)]
pub(crate) struct Index {
    helpers: [Option<NonZeroU64>; 9],
    handler: Option<NonZeroU64>,
    copy: Option<NonZeroU64>,
    legacy_release: bool,
}

impl Index {
    pub(crate) fn read(table: &GoTable, bytes: &[u8], info: &[u8]) -> Option<Self> {
        if table.truncated || table.layout != GoPclnLayout::Go120 || bytes.get(6..8)? != [1, 8] {
            return None;
        }
        // Go 1.20 introduced this table layout. The register bank, callRet
        // (runtime/asm_amd64.s), Linux runtime calls (sys_linux_amd64.s)
        // and rawSyscallNoError (syscall/asm_linux_amd64.s) retain these
        // conventions through 1.26. Check the actual code for every patch.
        let (version, minor) = inline_release(info, 8)?;
        if !(20..=26).contains(&minor) || (minor >= 21 && version.matches('.').count() != 2) {
            return None;
        }
        let mut index = Self {
            legacy_release: matches!(version, "go1.24.4" | "go1.26.0"),
            ..Self::default()
        };
        // The handler needs an independent duplicate bit too.
        let mut seen = 0u16;
        // A long unrelated name can exhaust the name budget. Check even
        // omitted rows for aliases, without scanning unbounded strings.
        let offset =
            |at| usize::try_from(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?)).ok();
        let names = bytes.get(offset(32)?..offset(40)?)?;
        for f in &table.entries {
            let name = match f.name.as_deref() {
                Some(name) => name,
                None => {
                    let at = usize::try_from(f.func_id_offset).ok()?.checked_sub(36)?;
                    let start = usize::try_from(super::u32_at(bytes, at)).ok()?;
                    let tail = names.get(start..)?;
                    let Some(end) = tail.iter().take(32).position(|&b| b == 0) else {
                        continue;
                    };
                    let Ok(name) = std::str::from_utf8(&tail[..end]) else {
                        continue;
                    };
                    name
                }
            };
            // asm.s, asm_amd64.s and sys_linux_amd64.s. Nanotime's eight
            // bytes are its result. It also has FuncFlagSPWrite.
            let (contract, flag, area) = match name {
                "runtime.duffcopy" => {
                    let size = usize::try_from(f.args_size_offset).ok()?;
                    index.copy = NonZeroU64::new(f.address).filter(|_| {
                        seen & (1 << 10) == 0
                            && f.name.is_some()
                            && f.flag == 4
                            && f.func_id == 0
                            && super::u32_at(bytes, size) == 0
                            && f.end
                                .checked_sub(f.address)
                                .is_some_and(|len| len >= DuffCopy::SIZE as u64)
                    });
                    seen |= 1 << 10;
                    continue;
                }
                // runtime/asm.s added this stub in Go 1.21.
                "runtime.mapinitnoop" if minor >= 21 => (Contract::MapInitNoop, 4, 0),
                "runtime.nanotime1" => (Contract::Nanotime, 6, 8),
                "runtime.unspillArgs" => (Contract::Unspill, 4, 0),
                "runtime.spillArgs" => (Contract::Spill, 4, 0),
                "callRet" => (Contract::CallRet, 4, 0),
                // Go 1.26 replaced the 1.20 to 1.25 stubs with panicBounds.
                "runtime.panicIndex" if minor <= 25 => (Contract::PanicIndex, 4, 16),
                "runtime.goPanicIndex" if minor <= 25 => {
                    let size = usize::try_from(f.args_size_offset).ok()?;
                    index.handler = NonZeroU64::new(f.address).filter(|_| {
                        seen & (1 << 9) == 0
                            && f.name.is_some()
                            && f.flag == 0
                            && f.func_id == 0
                            && super::u32_at(bytes, size) == 16
                    });
                    seen |= 1 << 9;
                    continue;
                }
                "runtime.exit" => (Contract::Exit, 4, 4),
                "syscall.rawSyscallNoError" => (Contract::RawSyscall, 4, 48),
                // sys_linux_amd64.s omits the argument size. Require
                // ArgsSizeUnknown and the complete six-load body above.
                "runtime.futex" => (Contract::Futex, 4, 0x8000_0000),
                _ => continue,
            };
            let slot = contract as usize - 1;
            let size_offset = usize::try_from(f.args_size_offset).ok()?;
            let unique = seen & (1 << slot) == 0;
            seen |= 1 << slot;
            index.helpers[slot] = NonZeroU64::new(f.address).filter(|_| {
                unique
                    && f.name.is_some()
                    && f.flag == flag
                    && f.func_id == 0
                    && super::u32_at(bytes, size_offset) == area
            });
        }
        Some(index)
    }

    pub(crate) fn copy_base(&self) -> Option<u64> {
        self.copy.map(NonZeroU64::get)
    }

    pub(crate) fn lookup(&self, address: u64) -> Option<Contract> {
        let address = NonZeroU64::new(address)?;
        let slot = self.helpers.iter().position(|&a| a == Some(address))?;
        Contract::decode(u32::try_from(slot + 1).ok()?)
    }

    pub(crate) fn verified(&self, address: u64, code: &[u8]) -> Option<Contract> {
        let contract = self.lookup(address)?;
        let jump = if contract == Contract::PanicIndex {
            let next = address.checked_add(8)?;
            Some(i32::try_from(i128::from(self.handler?.get()) - i128::from(next)).ok()?)
        } else {
            None
        };
        contract.matches(code, jump).then_some(contract)
    }

    // Only plans sealed before the jump check used a prefix alone.
    pub(crate) fn legacy(
        &self,
        address: u64,
        code: &[u8],
        current: Option<Contract>,
    ) -> Option<Contract> {
        if !self.legacy_release {
            return None;
        }
        current.or_else(|| {
            self.lookup(address).filter(|c| {
                *c == Contract::PanicIndex
                    && code.starts_with(&[0x48, 0x89, 0xcb, 0xe9])
                    && code.len() >= 8
            })
        })
    }
}

// runtime/mkduff.go emits 64 identical steps followed by RET. Calls may
// enter at any step. Only SI, DI, X0, flags and memory can be changed.
#[derive(Debug)]
pub(crate) struct DuffCopy(u64);

impl DuffCopy {
    const STEP: [u8; 14] = [
        0x0f, 0x10, 6, 0x48, 0x83, 0xc6, 16, 0x0f, 0x11, 7, 0x48, 0x83, 0xc7, 16,
    ];
    pub(crate) const SIZE: usize = Self::STEP.len() * 64 + 1;

    pub(crate) fn verify(address: u64, body: &[u8]) -> Option<Self> {
        let (&ret, steps) = body.split_last()?;
        (body.len() == Self::SIZE
            && ret == 0xc3
            && steps
                .as_chunks::<{ DuffCopy::STEP.len() }>()
                .0
                .iter()
                .all(|step| *step == Self::STEP))
        .then_some(Self(address))
    }

    pub(crate) fn contains(&self, target: u64) -> bool {
        target.checked_sub(self.0).is_some_and(|offset| {
            offset < (Self::SIZE - 1) as u64 && offset.is_multiple_of(Self::STEP.len() as u64)
        })
    }
}

#[test]
fn go_copy_only_accepts_complete_steps_and_aligned_entries() {
    let mut body = [0xc3; DuffCopy::SIZE];
    for step in body.as_chunks_mut::<14>().0 {
        step.copy_from_slice(&DuffCopy::STEP);
    }
    let copy = DuffCopy::verify(0x1000, &body).unwrap();
    assert!(copy.contains(0x1000 + 14 * 63));
    assert!(!copy.contains(0x1001));
    assert!(!copy.contains(0x1000 + 14 * 64));
    body[31] ^= 1;
    assert!(DuffCopy::verify(0x1000, &body).is_none());
}

// Both helpers move nine GPRs and fifteen low XMM lanes through R12.
// Check every instruction before allowing R12 to survive a call.
fn register_bank(code: &[u8], store: bool) -> bool {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register::*};
    let mut decoder = Decoder::new(64, code, DecoderOptions::NONE);
    let (mem, reg) = if store { (0, 1) } else { (1, 0) };
    for (offset, root) in (0u64..).step_by(8).zip([
        RAX, RBX, RCX, RDI, RSI, R8, R9, R10, R11, XMM0, XMM1, XMM2, XMM3, XMM4, XMM5, XMM6, XMM7,
        XMM8, XMM9, XMM10, XMM11, XMM12, XMM13, XMM14,
    ]) {
        let i = decoder.decode();
        if i.mnemonic()
            != if offset < 72 {
                Mnemonic::Mov
            } else {
                Mnemonic::Movq
            }
            || i.op_kind(mem) != OpKind::Memory
            || i.op_register(reg) != root
            || i.memory_base() != R12
            || i.memory_index() != None
            || i.memory_displacement64() != offset
            || i.segment_prefix() != None
            || i.memory_size().size() != 8
        {
            return false;
        }
    }
    code.get(decoder.position()) == Some(&0xc3)
}
