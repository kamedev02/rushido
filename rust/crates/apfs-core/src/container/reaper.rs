//! The container's reaper (nx_reaper_phys) and reap list (nx_reap_list_phys). macOS deletes a volume or snapshot piece by
//! piece through the reaper; when done it leaves the list object empty in place. Two states count as idle (what apfsck's
//! parse_reaper accepts, plus our own safety conditions):
//! * no list: head, tail, list count and the object being reaped are 0;
//! * a single empty list: object 0, CONTINUE clear, completed + 1 = next, not tied to a volume, head = tail, list count 1;
//!   the list is in the checkpoint, of type NX_REAP_LIST, next/flags/count 0, first/last 0xFFFFFFFF,
//!   max = (block − 64) / 40. Its body (old entries, free) is not checked; the writer carries the list over as is.
//!
//! Any other state is busy or corrupt ([`ReaperState::problem`]): the full check reports an error and the write gate closes.

use super::checkpoint::{Checkpoint, CheckpointMapping};
use super::constants::*;
use super::superblock::NxSuperblock;
use crate::error::Result;
use crate::t;
use crate::util::bin;

pub const FLAG_CONTINUE: u32 = 0x2;
const LIST_HEADER: u32 = 64;
const LIST_ENTRY: u32 = 40;

pub struct ReaperState {
    /// The reaper object (raw, checksum verified).
    pub raw: Vec<u8>,
    /// The list the reaper points to (at most one when idle).
    pub lists: Vec<(CheckpointMapping, Vec<u8>)>,
    /// `None`: idle. Otherwise the reason ("reaper busy: …" or "reaper list …").
    pub problem: Option<String>,
}

impl ReaperState {
    pub fn is_idle(&self) -> bool {
        self.problem.is_none()
    }

    /// The reaper must be in the checkpoint map (otherwise reading fails).
    pub fn read(cp: &Checkpoint, sb: &NxSuperblock) -> Result<Self> {
        let r = cp.read_ephemeral(sb.reaper_oid)?;
        let next = bin::u64(&r, 32)?;
        let completed = bin::u64(&r, 40)?;
        let head = bin::u64(&r, 48)?;
        let tail = bin::u64(&r, 56)?;
        let flags = bin::u32(&r, 64)?;
        let count = bin::u32(&r, 68)?;
        let fs_oid = bin::u64(&r, 80)?;
        let oid = bin::u64(&r, 88)?;
        let mut lists = Vec::new();

        let problem = if oid != 0 {
            Some(t!("Reaper.DeletingObject", oid))
        } else if flags & FLAG_CONTINUE != 0 {
            Some(t!("Reaper.ContinuePending"))
        } else if head == 0 {
            (tail != 0 || count != 0).then(|| t!("Reaper.ListPointersInconsistent"))
        } else if completed.wrapping_add(1) != next {
            Some(t!("Reaper.DeletionUnfinished", next, completed))
        } else if fs_oid != 0 {
            Some(t!("Reaper.VolumeRecord", fs_oid))
        } else if head != tail || count != 1 {
            Some(t!("Reaper.MultipleLists", head, tail, count))
        } else if let Some(m) = cp.find(head) {
            let l = cp.read_ephemeral_mapping(&m)?;
            let p = if m.object_type() != TYPE_NX_REAP_LIST || m.subtype != 0 {
                Some(t!("Reaper.ListWrongType", head))
            } else if l.len() != sb.block_size as usize || bin::u32(&l, 44)? != (sb.block_size - LIST_HEADER) / LIST_ENTRY {
                Some(t!("Reaper.ListWrongMax", head))
            } else if bin::u64(&l, 32)? != 0
                || bin::u32(&l, 40)? != 0
                || bin::u32(&l, 48)? != 0
                || bin::u32(&l, 52)? != u32::MAX
                || bin::u32(&l, 56)? != u32::MAX
            {
                Some(t!("Reaper.ListNotEmpty", head))
            } else {
                None
            };
            lists.push((m, l));
            p
        } else {
            Some(t!("Reaper.ListNotMapped", head))
        };
        Ok(Self { raw: r, lists, problem })
    }

    /// Ephemeral objects the writer does not rewrite at commit. The writer writes only: the reaper, its list, the space
    /// manager and the free-queue tree nodes (subtype SPACEMAN_FREE_QUEUE; emptied nodes drop on purpose). Any other type
    /// would silently vanish at commit; such a container is not written.
    pub fn not_rewritten_by_writer(&self, cp: &Checkpoint, sb: &NxSuperblock) -> Vec<CheckpointMapping> {
        cp.mappings
            .iter()
            .filter(|m| {
                m.oid != sb.reaper_oid
                    && m.oid != sb.spaceman_oid
                    && !self.lists.iter().any(|l| l.0.oid == m.oid)
                    && !(matches!(m.object_type(), TYPE_BTREE | TYPE_BTREE_NODE) && m.subtype == TYPE_SPACEMAN_FREE_QUEUE)
            })
            .copied()
            .collect()
    }
}
