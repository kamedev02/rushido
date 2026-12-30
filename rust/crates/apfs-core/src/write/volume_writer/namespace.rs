//! Delete, rename/move and attributes. apfsck's rules:
//! * Every inode carries its name (NAME field) and parent folder; for a single-link file they must match the directory
//!   entry.
//! * For a hard-linked file every link has a sibling record (SiblingLink: inode+sibling → parent+name) and a sibling map
//!   (SiblingMap: sibling → inode); the directory entry carries a SIBLING_ID field. The primary link is the smallest
//!   sibling id; the inode's name/parent are its. The number of sibling records equals the link count (a single link may
//!   or may not have one).
//! * A shared data stream (clone; dstream refcnt > 1): deleting only drops the count.

use super::space::{INODE_ONLY_COST, RENAME_COST, Room};
use super::{UF_HIDDEN, VolumeHandle, now_ns, validate_name};
use crate::error::{ApfsError, ErrorCode, Result};
use crate::t;
use crate::util::bin;
use crate::volume::directory_index::EntryRef;
use crate::volume::records::{Inode, JType};
use crate::write::records::{self, InodeRecord};

const DREC_EXT_SIBLING_ID: u8 = 1;

pub(super) fn sibling_link_key(inode_id: u64, sibling_id: u64) -> Vec<u8> {
    let mut k = records::key(inode_id, JType::SiblingLink, 8);
    bin::put_u64(&mut k, 8, sibling_id);
    k
}

fn sibling_link_val(parent_id: u64, name: &str) -> Vec<u8> {
    let nb = records::name_z(name);
    let mut v = vec![0u8; 10 + nb.len()];
    bin::put_u64(&mut v, 0, parent_id);
    bin::put_u16(&mut v, 8, nb.len() as u16);
    v[10..].copy_from_slice(&nb);
    v
}

fn sibling_id_of(drec_val: &[u8]) -> Result<Option<u64>> {
    if drec_val.len() <= 18 {
        return Ok(None);
    }
    for x in records::parse_xfields(&drec_val[18..])? {
        if x.ty == DREC_EXT_SIBLING_ID && x.data.len() >= 8 {
            return Ok(Some(bin::u64(&x.data, 0)?));
        }
    }
    Ok(None)
}

impl VolumeHandle<'_> {
    /// The on-disk key and value of a directory entry (the entry with its real name).
    fn drec_record(&self, parent_id: u64, name: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let key = records::drec_key(parent_id, name, self.w.hashed, self.w.case_insensitive)?;
        let val = self.fs_get(&key)?.ok_or_else(|| ApfsError::corrupt(t!("VolWriter.EntryRecordMissing", name)))?;
        Ok((key, val))
    }

    /// The inode's sibling records: (sibling id, parent, name), in id order.
    pub(super) fn siblings(&self, inode_id: u64) -> Result<Vec<(u64, u64, String)>> {
        let mut list = Vec::new();
        for e in self.fs_scan(inode_id, JType::SiblingLink)? {
            let len = usize::from(bin::u16(&e.value, 8)?);
            list.push((bin::u64(&e.key, 8)?, bin::u64(&e.value, 0)?, bin::utf8z(bin::slice(&e.value, 10, len)?)));
        }
        list.sort_by_key(|s| s.0);
        Ok(list)
    }

    /// The inode's primary name/parent: the smallest-id sibling's when there are siblings.
    fn sync_primary_name(&self, ino: &mut InodeRecord, inode_id: u64) -> Result<()> {
        if let Some((_, parent, name)) = self.siblings(inode_id)?.into_iter().next() {
            ino.parent_id = parent;
            ino.set(records::XT_NAME, records::XF_DO_NOT_COPY, records::name_xfield(&name));
        }
        Ok(())
    }

    // ---- Delete ----

    /// Deletes entry `name` in `parent_id`. A folder must be empty. When a file's last link goes, the inode, its
    /// attributes and (unless shared) its data are released.
    pub fn delete(&mut self, parent_id: u64, name: &str) -> Result<()> {
        // Check (nothing changes; see mutate)
        let parent = self.require_directory(parent_id)?;
        let de = self.find_entry(parent_id, name)?.ok_or_else(|| ApfsError::new(ErrorCode::NotFound, name.to_string()))?;
        let target = self
            .get_inode(de.file_id)?
            .ok_or_else(|| ApfsError::corrupt(t!("VolWriter.EntryInodeMissing", de.name.as_str())))?;
        if target.is_directory() && target.children_or_links != 0 {
            return Err(ApfsError::new(ErrorCode::DirectoryNotEmpty, de.name.clone()));
        }
        let (key, val) = self.drec_record(parent_id, &de.name)?;
        // Frees space: the reserve may be used (so a full disk can still delete)
        let cost = self.delete_cost(parent_id, &key, de.file_id, &target)?;
        self.ensure_space(Room::Release, cost, 0, 0)?;
        self.mutate(|h| h.delete_core(parent_id, parent, &de, target, &key, &val))
    }

    fn delete_core(
        &mut self,
        parent_id: u64,
        mut parent: InodeRecord,
        de: &EntryRef,
        mut target: InodeRecord,
        key: &[u8],
        val: &[u8],
    ) -> Result<()> {
        self.fs_delete(key)?;
        let now = now_ns();
        parent.children_or_links -= 1;
        parent.mod_ns = now;
        parent.change_ns = now;
        self.put_inode(parent_id, &parent)?;

        if target.is_directory() {
            self.delete_inode_and_attributes(de.file_id, &target)?;
            self.counter(192, -1);
        } else if target.children_or_links > 1 {
            // One of the hard links: delete its sibling record and map, refresh the primary name
            if let Some(sib) = sibling_id_of(val)? {
                self.fs_delete(&sibling_link_key(de.file_id, sib))?;
                self.fs_delete(&records::key(sib, JType::SiblingMap, 0))?;
            }
            target.children_or_links -= 1;
            target.change_ns = now;
            self.sync_primary_name(&mut target, de.file_id)?;
            self.put_inode(de.file_id, &target)?;
        } else {
            if let Some(sib) = sibling_id_of(val)? {
                self.fs_delete(&sibling_link_key(de.file_id, sib))?;
                self.fs_delete(&records::key(sib, JType::SiblingMap, 0))?;
            }
            self.delete_inode_and_attributes(de.file_id, &target)?;
            let at = match target.mode & Inode::MODE_TYPE_MASK {
                Inode::MODE_REGULAR => 184,
                Inode::MODE_SYMLINK => 200,
                _ => 208,
            };
            self.counter(at, -1);
        }
        self.touch();
        Ok(())
    }

    /// Deletes the inode, its attributes (with their streams), the remaining sibling records and its own data stream.
    fn delete_inode_and_attributes(&mut self, id: u64, ino: &InodeRecord) -> Result<()> {
        for e in self.fs_scan(id, JType::Xattr)? {
            if e.value.len() >= 4 + 8 && bin::u16(&e.value, 0)? & records::XATTR_DATA_STREAM != 0 {
                self.delete_stream(bin::u64(&e.value, 4)?)?;
            }
            self.fs_delete(&e.key)?;
        }
        for (sib, _, _) in self.siblings(id)? {
            self.fs_delete(&sibling_link_key(id, sib))?;
            self.fs_delete(&records::key(sib, JType::SiblingMap, 0))?;
        }
        // The file data stream: when shared (clone) only the count drops; one that may be another file's stays as it is
        if !self.may_share_stream_id(id, ino)? {
            let ds_key = records::key(ino.private_id, JType::DstreamId, 0);
            match self.fs_get(&ds_key)? {
                Some(ds) => {
                    let refcnt = bin::u32(&ds, 0)?;
                    if refcnt > 1 {
                        self.fs_put(ds_key, Some(records::dstream_id_val(refcnt - 1)))?;
                    } else {
                        self.delete_stream(ino.private_id)?;
                        self.fs_delete(&ds_key)?;
                    }
                }
                None => self.delete_stream(ino.private_id)?, // a stream without a dstream_id record (old/empty)
            }
        }
        self.fs_delete(&records::key(id, JType::Inode, 0))?;
        Ok(())
    }

    /// Tests: this (empty) file's stream id becomes `stream_id`, as in macOS's clone of an empty or compressed file.
    #[cfg(test)]
    pub(crate) fn share_stream_id_for_test(&mut self, id: u64, stream_id: u64) {
        self.mutate(|h| {
            let mut ino = h.get_inode(id)?.expect("exists");
            assert!(ino.dstream().is_none());
            ino.private_id = stream_id;
            h.put_inode(id, &ino)?;
            h.touch();
            Ok(())
        })
        .unwrap();
    }

    /// Tests: a file whose content macOS moved to the cloud: `size` bytes, no block of them on the disk (`None`: no stream).
    #[cfg(test)]
    pub(crate) fn make_dataless_for_test(&mut self, id: u64, size: Option<u64>) {
        self.mutate(|h| {
            let mut ino = h.get_inode(id)?.expect("exists");
            ino.bsd_flags |= Inode::BSD_FLAG_DATALESS;
            if let Some(size) = size {
                h.update_stream(id, ino.clone(), size, &[])?;
            } else {
                h.put_inode(id, &ino)?;
                h.touch();
            }
            Ok(())
        })
        .unwrap();
    }

    /// Tests: a second name for a file that has one, as macOS's `ln` writes it (the writer itself makes no hard links).
    #[cfg(test)]
    pub(crate) fn hard_link_for_test(&mut self, dir: u64, name: &str, other: &str) {
        self.mutate(|h| {
            let id = h.find_entry(dir, name)?.expect("exists").file_id;
            for n in [name, other] {
                let sib = h.next_obj_id();
                let x = records::encode_xfields(&[records::XField { ty: 1, flags: 0, data: sib.to_le_bytes().to_vec() }]);
                let key = records::drec_key(dir, n, h.w.hashed, h.w.case_insensitive)?;
                h.fs_put(key, Some(records::drec_val(id, now_ns(), crate::volume::records::DirEntryType::REGULAR, Some(&x))))?;
                h.fs_put(sibling_link_key(id, sib), Some(sibling_link_val(dir, n)))?;
                let mut map = vec![0u8; 8];
                bin::put_u64(&mut map, 0, id);
                h.fs_put(records::key(sib, JType::SiblingMap, 0), Some(map))?;
            }
            let mut ino = h.get_inode(id)?.expect("exists");
            ino.children_or_links = 2;
            h.put_inode(id, &ino)?;
            let mut parent = h.get_inode(dir)?.expect("exists");
            parent.children_or_links += 1;
            h.put_inode(dir, &parent)?;
            h.touch();
            Ok(())
        })
        .unwrap();
    }

    /// Deletes every extent of a data stream and drops the reference of their physical blocks.
    fn delete_stream(&mut self, stream_id: u64) -> Result<()> {
        for x in self.load_extents(stream_id)? {
            self.delete_extent(stream_id, x)?;
            if x.phys != 0 {
                self.dec_ref(x.phys, x.blocks)?;
            }
        }
        Ok(())
    }

    // ---- Rename / move ----

    /// Moves the entry to a new folder/name. When the target exists: with `replace` and compatible types (file→file,
    /// empty folder→folder) it is deleted first; otherwise AlreadyExists. A case change of the same item (on an
    /// insensitive volume) is free. A folder cannot be moved below itself.
    pub fn rename(&mut self, src_parent_id: u64, src_name: &str, dst_parent_id: u64, dst_name: &str, replace: bool) -> Result<()> {
        validate_name(dst_name)?;
        let src_parent = self.require_directory(src_parent_id)?;
        self.require_directory(dst_parent_id)?;
        let de = self
            .find_entry(src_parent_id, src_name)?
            .ok_or_else(|| ApfsError::new(ErrorCode::NotFound, src_name.to_string()))?;
        let ino = self
            .get_inode(de.file_id)?
            .ok_or_else(|| ApfsError::corrupt(t!("VolWriter.EntryInodeMissing", de.name.as_str())))?;

        if ino.is_directory() {
            // The target's parent chain reaches the virtual parent in at most folder count + 2 steps (root, special
            // folder; not in the counter); more is a loop: on a volume with a corrupt parent_id the walk used to spin
            // forever holding the session lock
            let limit = bin::u64(&self.w.apsb, 192)? + 2;
            let mut steps = 0u64;
            let mut p = dst_parent_id;
            while p != Inode::ROOT_DIR_PARENT && p != 0 {
                if p == de.file_id {
                    return Err(ApfsError::new(ErrorCode::InvalidArgument, t!("VolWriter.MoveIntoSelf")));
                }
                steps += 1;
                if steps > limit {
                    return Err(ApfsError::corrupt(t!("VolWriter.ParentChainLoop", dst_parent_id)));
                }
                p = self.get_inode(p)?.map_or(0, |i| i.parent_id);
            }
        }

        let existing = self.find_collision(dst_parent_id, dst_name)?;
        // The entry itself, not just the same file: another hard link in this folder is a collision like any other
        let same_item = existing.as_ref().is_some_and(|e| e.name == de.name) && dst_parent_id == src_parent_id;
        let replace_existing = existing.is_some() && !same_item;
        let mut cost = RENAME_COST;
        if replace_existing {
            let existing = existing.as_ref().expect("checked above");
            if !replace {
                return Err(ApfsError::new(ErrorCode::AlreadyExists, dst_name.to_string()));
            }
            let other = self
                .get_inode(existing.file_id)?
                .ok_or_else(|| ApfsError::corrupt(t!("VolWriter.EntryInodeMissing", existing.name.as_str())))?;
            if other.is_directory() != ino.is_directory() {
                return Err(ApfsError::new(ErrorCode::AlreadyExists, dst_name.to_string()));
            }
            // Delete's checks here: if the nested Delete failed with an ordinary error in the change phase the session
            // would fault
            if other.is_directory() && other.children_or_links != 0 {
                return Err(ApfsError::new(ErrorCode::DirectoryNotEmpty, existing.name.clone()));
            }
            let (existing_key, _) = self.drec_record(dst_parent_id, &existing.name)?;
            // the nested Delete is checked here (not in the change phase)
            cost += self.delete_cost(dst_parent_id, &existing_key, existing.file_id, &other)?;
        }
        if same_item && existing.as_ref().is_some_and(|e| e.name == dst_name) {
            return Ok(()); // no change
        }
        let (old_key, val) = self.drec_record(src_parent_id, &de.name)?;
        self.ensure_space(Room::Metadata, cost, 0, 0)?;

        self.mutate(|h| {
            let mut src_parent = src_parent;
            if replace_existing {
                let existing_name = existing.as_ref().map(|e| e.name.clone()).unwrap_or_default();
                h.delete(dst_parent_id, &existing_name)?;
                if dst_parent_id == src_parent_id {
                    src_parent = h.get_inode(src_parent_id)?.ok_or_else(|| ApfsError::code_only(ErrorCode::NotFound))?;
                }
            }
            h.rename_core(src_parent_id, src_parent, &de, dst_parent_id, dst_name, &old_key, val)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn rename_core(
        &mut self,
        src_parent_id: u64,
        mut src_parent: InodeRecord,
        de: &EntryRef,
        dst_parent_id: u64,
        dst_name: &str,
        old_key: &[u8],
        val: Vec<u8>,
    ) -> Result<()> {
        self.fs_delete(old_key)?;
        let sib = sibling_id_of(&val)?;
        self.fs_put(records::drec_key(dst_parent_id, dst_name, self.w.hashed, self.w.case_insensitive)?, Some(val))?;

        let now = now_ns();
        src_parent.mod_ns = now;
        src_parent.change_ns = now;
        if dst_parent_id != src_parent_id {
            src_parent.children_or_links -= 1;
            self.put_inode(src_parent_id, &src_parent)?;
            let mut dst_parent =
                self.get_inode(dst_parent_id)?.ok_or_else(|| ApfsError::code_only(ErrorCode::NotFound))?;
            dst_parent.children_or_links += 1;
            dst_parent.mod_ns = now;
            dst_parent.change_ns = now;
            self.put_inode(dst_parent_id, &dst_parent)?;
        } else {
            self.put_inode(src_parent_id, &src_parent)?;
        }

        // The inode's name/parent; for a hard link this link's sibling record
        let mut ino = self.get_inode(de.file_id)?.ok_or_else(|| ApfsError::code_only(ErrorCode::NotFound))?;
        match sib {
            Some(sib) => {
                self.fs_put(sibling_link_key(de.file_id, sib), Some(sibling_link_val(dst_parent_id, dst_name)))?;
                self.sync_primary_name(&mut ino, de.file_id)?;
            }
            None => {
                ino.parent_id = dst_parent_id;
                ino.set(records::XT_NAME, records::XF_DO_NOT_COPY, records::name_xfield(dst_name));
            }
        }
        ino.change_ns = now;
        self.put_inode(de.file_id, &ino)?;
        self.touch();
        Ok(())
    }

    // ---- Attributes ----

    /// Changes the times (`None` ones stay). APFS times are nanoseconds since 1970.
    pub fn set_times(
        &mut self,
        id: u64,
        create_ns: Option<i64>,
        mod_ns: Option<i64>,
        change_ns: Option<i64>,
        access_ns: Option<i64>,
    ) -> Result<()> {
        let mut ino = self.get_inode(id)?.ok_or_else(|| ApfsError::new(ErrorCode::NotFound, format!("inode {id}")))?;
        self.ensure_space(Room::Metadata, INODE_ONLY_COST, 0, 0)?;
        self.mutate(|h| {
            if let Some(c) = create_ns {
                ino.create_ns = c;
            }
            if let Some(m) = mod_ns {
                ino.mod_ns = m;
            }
            if let Some(a) = access_ns {
                ino.access_ns = a;
            }
            ino.change_ns = change_ns.unwrap_or_else(now_ns);
            h.put_inode(id, &ino)?;
            h.touch();
            Ok(())
        })
    }

    /// Turns the hidden (UF_HIDDEN) flag on/off.
    pub fn set_hidden(&mut self, id: u64, hidden: bool) -> Result<()> {
        let mut ino = self.get_inode(id)?.ok_or_else(|| ApfsError::new(ErrorCode::NotFound, format!("inode {id}")))?;
        let flags = if hidden { ino.bsd_flags | UF_HIDDEN } else { ino.bsd_flags & !UF_HIDDEN };
        if flags == ino.bsd_flags {
            return Ok(());
        }
        self.ensure_space(Room::Metadata, INODE_ONLY_COST, 0, 0)?;
        self.mutate(|h| {
            ino.bsd_flags = flags;
            ino.change_ns = now_ns();
            h.put_inode(id, &ino)?;
            h.touch();
            Ok(())
        })
    }
}
