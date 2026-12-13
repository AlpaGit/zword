//! Register-only managed declarations on System V AMD64.
use super::{
    ArgLoc, ArgPlace, CallConvention, CallSite, CalleeSource, Confidence, FloatLane, Function,
    RecoveredArg, argument_registers, input_reaches, register,
};
use std::num::NonZeroU32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Class {
    Void,
    Integer,
    Single,
    Double,
}

/// Two bits per location in declaration order, result first. Bit 30
/// identifies an implicit receiver. Bit 31 keeps even void() nonzero.
/// Copy one word between the image index, call recovery and replay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagedSignature(NonZeroU32);

impl ManagedSignature {
    const INSTANCE: u32 = 1 << 30;
    const MARKER: u32 = 1 << 31;

    pub(crate) fn new(result: Class, instance: bool, params: &[Class]) -> Option<Self> {
        let mut bits = Self::MARKER | result as u32;
        let mut shift = 2;
        if instance {
            bits |= Self::INSTANCE | (Class::Integer as u32) << shift;
            shift += 2;
        }
        for &class in params {
            if class == Class::Void || shift >= 30 {
                return None;
            }
            bits |= (class as u32) << shift;
            shift += 2;
        }
        Self::decode(bits)
    }

    pub(crate) fn decode(bits: u32) -> Option<Self> {
        if bits & Self::MARKER == 0 || (bits & Self::INSTANCE != 0 && (bits >> 2) & 3 != 1) {
            return None;
        }
        let sig = Self(NonZeroU32::new(bits)?);
        let mut gpr = 0;
        for i in 0..sig.len() {
            match (bits >> (2 * i + 2)) & 3 {
                0 => return None,
                1 => gpr += 1,
                _ => {}
            }
        }
        (gpr <= 6 && sig.len() - gpr <= 8).then_some(sig)
    }

    pub(crate) fn encode(self) -> u32 {
        self.0.get()
    }

    pub(crate) fn result(self) -> Class {
        match self.encode() & 3 {
            0 => Class::Void,
            1 => Class::Integer,
            2 => Class::Single,
            _ => Class::Double,
        }
    }

    fn len(self) -> usize {
        let params = (self.encode() & (Self::INSTANCE - 1)) >> 2;
        (32 - params.leading_zeros()).div_ceil(2) as usize
    }

    pub(crate) fn registers(
        self,
    ) -> impl ExactSizeIterator<Item = (&'static str, Option<FloatLane>)> {
        let mut gpr = 0;
        let mut xmm = 0;
        (0..self.len()).map(move |i| {
            let code = (self.encode() >> (2 * i + 2)) & 3;
            // decode checked both banks and excluded gaps.
            if code == 1 {
                gpr += 1;
                (argument_registers(CallConvention::SysvAmd64)[gpr - 1], None)
            } else {
                xmm += 1;
                let lane = if code == 2 {
                    FloatLane::Float
                } else {
                    FloatLane::Double
                };
                (
                    super::super::ssa_build::SYSV_AMD64_FLOAT_ARGUMENTS[xmm - 1],
                    Some(lane),
                )
            }
        })
    }

    pub(super) fn arguments(
        self,
        function: &Function,
        site: &CallSite,
        callees: &dyn CalleeSource,
    ) -> Option<Vec<RecoveredArg>> {
        // The recovered call owns its selected operands after SSA traversal.
        let mut args = Vec::with_capacity(self.len());
        for (root, float) in self.registers() {
            let var = register(function, root)?;
            let value = site
                .args
                .iter()
                .find(|arg| arg.loc == ArgLoc::Register(var))?
                .value;
            if !input_reaches(function, value, var, callees) {
                return None;
            }
            args.push(RecoveredArg {
                place: ArgPlace::Register(var),
                value,
                confidence: Confidence::High,
                float,
            });
        }
        Some(args)
    }
}
