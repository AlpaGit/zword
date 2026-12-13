//! Direct amd64 helper calls in the two audited Go releases.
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

impl Contract {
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
    pub(crate) fn matches(self, code: &[u8]) -> bool {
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
            Self::PanicIndex => code.starts_with(&[0x48, 0x89, 0xcb, 0xe9]) && code.len() >= 8,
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
pub(crate) struct Index([Option<NonZeroU64>; 9]);

impl Index {
    pub(crate) fn read(table: &GoTable, bytes: &[u8], info: &[u8]) -> Option<Self> {
        if table.truncated || table.layout != GoPclnLayout::Go120 || bytes.get(6..8)? != [1, 8] {
            return None;
        }
        let older = match inline_release(info, 8)?.0 {
            "go1.24.4" => true,
            "go1.26.0" => false,
            _ => return None,
        };
        let mut index = Self::default();
        // All nine identities must have independent duplicate bits.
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
                "runtime.mapinitnoop" => (Contract::MapInitNoop, 4, 0),
                "runtime.nanotime1" => (Contract::Nanotime, 6, 8),
                "runtime.unspillArgs" => (Contract::Unspill, 4, 0),
                "runtime.spillArgs" => (Contract::Spill, 4, 0),
                "callRet" => (Contract::CallRet, 4, 0),
                "runtime.panicIndex" if older => (Contract::PanicIndex, 4, 16),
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
            index.0[slot] = NonZeroU64::new(f.address).filter(|_| {
                unique
                    && f.name.is_some()
                    && f.flag == flag
                    && f.func_id == 0
                    && super::u32_at(bytes, size_offset) == area
            });
        }
        Some(index)
    }

    pub(crate) fn lookup(&self, address: u64) -> Option<Contract> {
        let address = NonZeroU64::new(address)?;
        let slot = self.0.iter().position(|&a| a == Some(address))?;
        Contract::decode(u32::try_from(slot + 1).ok()?)
    }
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
