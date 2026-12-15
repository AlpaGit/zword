// Added in the AlpaGit/zword fork. See "About this fork" in README.md.
//! A local LSDA landing pad can consist of a copy of the exception object
//! and a direct jump to a split handler. Follow just that edge. Neither
//! adjacent FDEs nor adjacent exception tables imply shared ownership.

use super::*;

const AMBIGUOUS: &str = "ambiguous ELF unwind start or unverified range";

impl UnwindIndex {
    pub(crate) fn contains_dispatch(
        &self,
        image: &Image,
        entry: u64,
        jump: u64,
        table: &crate::jump_table::JumpTableEvidence,
    ) -> bool {
        let Self::Elf(elf) = self else { return false };
        let Some(row) = self.owner(image, entry) else {
            return false;
        };
        let owned = row.start..row.end;
        row.start == entry
            && elf.ranges_verified
            && elf.ambiguous.is_empty()
            && owned.contains(&jump)
            && owned.contains(&table.guard_address)
            && table.entries.iter().all(|r| {
                owned.contains(&r.target_address)
                    && image.is_executable_code_address(r.target_address)
            })
    }

    pub(crate) fn linked_entry(
        &self,
        image: &Image,
        entry: u64,
        branch_owner: bool,
    ) -> Option<UnwindEntry> {
        let Self::Elf(elf) = self else {
            return self.entry_with(image, entry, true, true, branch_owner);
        };
        if elf.ambiguous.binary_search(&entry).is_ok() {
            if elf.dotnet.is_some_and(|layout| {
                (layout.managed_code.0..layout.managed_code.1).contains(&entry)
            }) {
                return self.entry_with(image, entry, true, true, branch_owner);
            }
            // Neither FDE is authoritative. The reason is kept on the owned
            // diagnostic even when the live image is detached.
            return Some(UnwindEntry {
                start: entry,
                end: entry,
                record: None,
                record_file_offset: None,
                part: None,
                exceptions: Some(ExceptionTable {
                    lsda: None,
                    lsda_file_offset: None,
                    unread: Some(AMBIGUOUS.to_owned()),
                    pads: Vec::new(),
                    rows: 0,
                    stopped_at: None,
                    split_header: false,
                    dotnet: false,
                }),
            });
        }
        let mut row = self.entry_with(image, entry, true, true, branch_owner)?;
        if let Some(PartEvidence::ElfMidFrame {
            pad_owner,
            pad_owner_unread,
            ..
        }) = &mut row.part
            && pad_owner_unread.is_none()
        {
            let result = elf.link(image, entry, *pad_owner);
            *pad_owner = result.ok().flatten();
            // The diagnostic outlives the read and is serialized with the part.
            *pad_owner_unread = result.err().map(str::to_owned);
        }
        Some(row)
    }
}

impl ElfRows {
    fn link(
        &self,
        image: &Image,
        part: u64,
        existing: Option<PadOwner>,
    ) -> Result<Option<PadOwner>, &'static str> {
        if !self.ranges_verified || !self.ambiguous.is_empty() {
            return Err(AMBIGUOUS);
        }
        if self.owner_tables.is_empty() {
            return Ok(existing);
        }
        // Publish only a finished scan. Cancellation must not poison later queries.
        if self.handler_links.get().is_none() {
            let _guard = self.handler_scan.lock().unwrap_or_else(|e| e.into_inner());
            if self.handler_links.get().is_none() {
                let scan = self.scan_links(image);
                if super::super::cancel::requested()
                    || image.capture_failure().is_some()
                    || matches!(scan, Err(OWNER_CANCELLED))
                {
                    return Err(OWNER_CANCELLED);
                }
                let _ = self.handler_links.set(scan);
            }
        }
        let links = self
            .handler_links
            .get()
            .ok_or(OWNER_CANCELLED)?
            .as_ref()
            .map_err(|e| *e)?;
        match links.get(&part) {
            None => Ok(existing),
            Some(Some(p)) if existing.is_none_or(|q| p.start == q.start) => {
                Ok(existing.or(Some(*p)))
            }
            _ => Err(OWNER_AMBIGUOUS),
        }
    }

    fn scan_links(&self, image: &Image) -> Result<BTreeMap<u64, Option<PadOwner>>, &'static str> {
        // One sparse owner map per image. Scratch space is reused for every LSDA.
        let mut links = BTreeMap::new();
        let mut scratch = Vec::with_capacity(OWNER_FIRST_READ);
        let mut addresses = self.owner_tables.iter();
        let mut steps = MAX_OWNER_STEPS;
        let mut budget = MAX_OWNER_LSDA_BYTES;
        if self.owner_tables.len() > MAX_OWNER_FDES {
            return Err(OWNER_READ_LIMIT);
        }
        for (&(start, record), &(len, flags)) in self.rows.iter().zip(&self.facts) {
            if super::super::cancel::requested() {
                return Err(OWNER_CANCELLED);
            }
            if flags & ROW_READ == 0 || flags & ROW_BAD_POINTER != 0 {
                return Err(OWNER_FDE_UNREAD);
            }
            if flags & (ROW_LSDA | ROW_PART) != ROW_LSDA {
                continue;
            }
            let lsda = *addresses.next().ok_or(OWNER_FDE_UNREAD)?;
            if flags & ROW_DOTNET_EH != 0 {
                continue;
            }
            let end = start.checked_add(u64::from(len)).ok_or(OWNER_FDE_UNREAD)?;
            scratch.clear();
            let (table, split) = read_owner_lsda(
                self,
                image,
                lsda,
                start..end,
                &mut scratch,
                &mut budget,
                &mut steps,
            )?;
            if table.stopped_at.is_some() && !split {
                return Err(OWNER_TABLE_STOP);
            }
            for site in table.rows {
                let Some(pad) = site.landing_pad.filter(|p| (start..end).contains(p)) else {
                    continue;
                };
                steps = steps.checked_sub(1).ok_or(OWNER_READ_LIMIT)?;
                let Some((jump, target)) = handler_jump(image, pad, end) else {
                    continue;
                };
                let Ok(index) = self.rows.binary_search_by_key(&target, |r| r.0) else {
                    continue;
                };
                if self.facts[index].1 & ROW_PART == 0 {
                    continue;
                }
                if links.len() >= MAX_PAD_OWNERS {
                    return Err(OWNER_PAD_LIMIT);
                }
                let owner = PadOwner {
                    start,
                    end,
                    record,
                    lsda,
                    pad,
                    via_jump: Some(jump),
                };
                let known = links.entry(target).or_insert(Some(owner));
                if known.is_some_and(|p| p.start != start) {
                    *known = None;
                }
            }
        }
        Ok(links)
    }
}

/// Accept JMP rel32, optionally preceded by MOV r64,RAX (except RSP).
/// These exact bytes exclude segment, address-size and operand-size prefixes.
fn handler_jump(image: &Image, pad: u64, end: u64) -> Option<(u64, u64)> {
    let mut buffer = [0; 8];
    let bytes = image.read_code_into(pad, &mut buffer).ok()?;
    let (jump, disp) = match bytes {
        [0xe9, d @ ..] => (pad, d.get(..4)?),
        [rex @ (0x48 | 0x49), 0x89, m @ 0xc0..=0xc7, 0xe9, d @ ..]
            if (*rex, *m) != (0x48, 0xc4) =>
        {
            (pad.checked_add(3)?, d)
        }
        _ => return None,
    };
    let next = jump.checked_add(5)?;
    if next > end {
        return None;
    }
    let target = next.checked_add_signed(i64::from(i32::from_le_bytes(disp.try_into().ok()?)))?;
    image
        .is_executable_code_address(target)
        .then_some((jump, target))
}

pub(super) fn protected_sites<'a>(
    owner: &'a UnwindEntry,
    pad: PadOwner,
    part: &UnwindEntry,
) -> Option<&'a LandingPad> {
    let table = owner.exceptions.as_ref()?;
    if owner.part.is_some()
        || (owner.start, owner.end, owner.record) != (pad.start, pad.end, Some(pad.record))
        || table.lsda != Some(pad.lsda)
        || table.unread.is_some()
        || table.dotnet
        || (table.stopped_at.is_some() && !table.split_header)
    {
        return None;
    }
    match pad.via_jump {
        Some(jump)
            if pad.start <= pad.pad && pad.pad <= jump && jump.checked_add(5)? <= pad.end => {}
        None if (part.start..part.end).contains(&pad.pad) => {}
        _ => return None,
    }
    table.pads.iter().find(|p| {
        p.address == pad.pad
            && !p.sites.is_empty()
            && p.sites
                .iter()
                .all(|&(a, b)| pad.start <= a && a < b && b <= pad.end)
    })
}
