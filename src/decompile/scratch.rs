// Changed in the AlpaGit/zword fork; see "About this fork" in README.md.
//! Bounded per-worker scratch buffers reused across functions in a native sweep.
//!
//! Each worker thread holds one `DecompileScratch` (alongside `AnalysisScratch`)
//! and calls [`DecompileScratch::reset_capped`] after every function so reused
//! allocations stay bounded to ~1 to 2 MiB per worker even after a giant
//! function.

use std::collections::{HashMap, HashSet, VecDeque};

pub(crate) const MAX_SCRATCH_VALUES: usize = 4_096;
pub(crate) const MAX_SCRATCH_BLOCKS: usize = 512;
pub(crate) const MAX_SCRATCH_MAP_CAP: usize = 4_096;
pub(crate) const MAX_SCRATCH_BYTES: usize = 64 * 1024;
/// Maximum `u64` words kept in a reused `BitMatrix` (64 KiB = 8,192 words).
pub(crate) const MAX_SCRATCH_BIT_WORDS: usize = MAX_SCRATCH_BYTES / std::mem::size_of::<u64>();

#[inline]
pub(crate) fn clear_vec_capped<T>(buf: &mut Vec<T>, max_cap: usize) {
    buf.clear();
    if buf.capacity() > max_cap {
        buf.shrink_to(max_cap);
    }
}

#[inline]
pub(crate) fn clear_deque_capped<T>(buf: &mut VecDeque<T>, max_cap: usize) {
    buf.clear();
    if buf.capacity() > max_cap {
        buf.shrink_to(max_cap);
    }
}

#[inline]
pub(crate) fn clear_map_capped<K, V, S>(map: &mut HashMap<K, V, S>, max_cap: usize)
where
    K: Eq + std::hash::Hash,
    S: std::hash::BuildHasher,
{
    map.clear();
    if map.capacity() > max_cap {
        map.shrink_to(max_cap);
    }
}

#[inline]
pub(crate) fn clear_set_capped<T, S>(set: &mut HashSet<T, S>, max_cap: usize)
where
    T: Eq + std::hash::Hash,
    S: std::hash::BuildHasher,
{
    set.clear();
    if set.capacity() > max_cap {
        set.shrink_to(max_cap);
    }
}

/// Reset `buf` to `len` copies of `value` while reusing its heap capacity.
#[inline]
pub(crate) fn reset_vec_filled<T: Copy>(buf: &mut Vec<T>, len: usize, value: T) {
    buf.clear();
    buf.resize(len, value);
}

/// Reused scratch across the native decompilation stages of one worker thread.
#[derive(Default)]
pub(crate) struct DecompileScratch {
    pub(crate) ssa: super::ssa_build::SsaScratch,
    pub(crate) simplify: super::simplify::SimplifyScratch,
    pub(crate) emit: super::emit_text::EmitScratch,
}

impl DecompileScratch {
    pub(crate) fn reset_capped(&mut self) {
        self.ssa.reset_capped();
        self.simplify.reset_capped();
        self.emit.reset_capped();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis;
    use crate::decompile::{calls::NoCallees, pipeline, profile};

    #[test]
    fn clear_capped_enforces_upper_bounds() {
        let mut vec = Vec::with_capacity(MAX_SCRATCH_VALUES * 3);
        vec.extend(0..MAX_SCRATCH_VALUES * 2);
        clear_vec_capped(&mut vec, MAX_SCRATCH_VALUES);
        assert!(vec.is_empty());
        assert!(vec.capacity() <= MAX_SCRATCH_VALUES);

        let mut deque = VecDeque::with_capacity(MAX_SCRATCH_BLOCKS * 3);
        deque.extend(0..MAX_SCRATCH_BLOCKS * 2);
        clear_deque_capped(&mut deque, MAX_SCRATCH_BLOCKS);
        assert!(deque.is_empty());
        assert!(deque.capacity() <= MAX_SCRATCH_BLOCKS);

        let mut map = crate::fast_hash::FastHashMap::default();
        for i in 0..(MAX_SCRATCH_MAP_CAP * 2) {
            map.insert(i, i);
        }
        clear_map_capped(&mut map, MAX_SCRATCH_MAP_CAP);
        assert!(map.is_empty());
        assert!(map.capacity() <= MAX_SCRATCH_MAP_CAP * 2);

        let mut set = crate::fast_hash::FastHashSet::default();
        for i in 0..(MAX_SCRATCH_MAP_CAP * 2) {
            set.insert(i);
        }
        clear_set_capped(&mut set, MAX_SCRATCH_MAP_CAP);
        assert!(set.is_empty());
        assert!(set.capacity() <= MAX_SCRATCH_MAP_CAP * 2);
    }

    #[test]
    fn decompile_scratch_reuse_large_then_small_is_bit_identical() {
        // Complete loop + branch function with phis, stack frame, and arithmetic,
        // followed by a small leaf function reusing the same scratch after reset_capped().
        let mut large_bytes = Vec::new();
        // push rbp; mov rbp, rsp; xor eax, eax; test rdi, rdi; jz +9
        large_bytes
            .extend_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x48, 0x85, 0xff, 0x74, 0x09]);
        // add rax, rdi; sub rdi, 1; jne -8 (back to add)
        large_bytes.extend_from_slice(&[0x48, 0x01, 0xf8, 0x48, 0x83, 0xef, 0x01, 0x75, 0xf7]);
        // Chain of 32 additions + shifts to exercise SSA values, SCCP, DCE, and emit buffers.
        for i in 1u8..=32 {
            // add eax, imm8
            large_bytes.extend_from_slice(&[0x83, 0xc0, i]);
        }
        // xor eax, esi; pop rbp; ret
        large_bytes.extend_from_slice(&[0x31, 0xf0, 0x5d, 0xc3]);

        // Small function: lea rax, [rdi + rsi * 4 + 8]; ret
        let small_bytes = [0x48, 0x8d, 0x44, 0xb7, 0x08, 0xc3];

        let large_graph = analysis::test_x64_graph(&large_bytes, 0x401000, 0x401000);
        assert_eq!(large_graph.status, analysis::AnalysisStatus::Complete);
        let small_graph = analysis::test_x64_graph(&small_bytes, 0x402000, 0x402000);
        assert_eq!(small_graph.status, analysis::AnalysisStatus::Complete);

        let ctx = pipeline::Context::for_profile(profile::native());
        let mut scratch = DecompileScratch::default();

        let large_fresh = pipeline::run_owned(large_graph.clone(), &ctx);
        let large_reused =
            pipeline::run_owned_with_scratch(large_graph, &ctx, &NoCallees, &mut scratch);
        assert_eq!(
            large_fresh.decompilation.status,
            large_reused.decompilation.status
        );
        assert_eq!(
            serde_json::to_vec(&large_fresh.decompilation).unwrap(),
            serde_json::to_vec(&large_reused.decompilation).unwrap()
        );

        scratch.reset_capped();

        let small_fresh = pipeline::run_owned(small_graph.clone(), &ctx);
        let small_reused =
            pipeline::run_owned_with_scratch(small_graph, &ctx, &NoCallees, &mut scratch);
        assert_eq!(
            small_fresh.decompilation.status,
            small_reused.decompilation.status
        );
        assert_eq!(
            serde_json::to_vec(&small_fresh.decompilation).unwrap(),
            serde_json::to_vec(&small_reused.decompilation).unwrap()
        );
    }
}
