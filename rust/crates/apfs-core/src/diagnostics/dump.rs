//! `apfs dump`: the container's internal structure as text (container superblock, checkpoint, space manager, free
//! queues, reaper, object map, volume superblocks). Used while developing write support to compare the structures
//! macOS and our writer produce. Read-only; inconsistencies are written with a "PROBLEM:" prefix. Lines go to `out` as
//! they are produced (an I/O error stops the dump after what was already written).

use std::sync::Arc;

use crate::container::ApfsContainer;
use crate::container::checkpoint::Checkpoint;
use crate::container::constants::*;
use crate::container::reaper::ReaperState;
use crate::container::spaceman::Spaceman;
use crate::error::{ErrorCode, Result};
use crate::t;
use crate::util::{bin, fletcher64};

/// Lines of a dump.
pub type LineFn<'a> = dyn FnMut(String) + 'a;

/// `Ok(value)` / `Err(message)` for a non-I/O error; I/O errors propagate.
fn soft<T>(r: Result<T>) -> Result<std::result::Result<T, String>> {
    match r {
        Ok(v) => Ok(Ok(v)),
        Err(e) if e.code != ErrorCode::IoError => Ok(Err(e.detail_or_code())),
        Err(e) => Err(e),
    }
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    bin::u64(b, o).unwrap_or(0)
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    bin::u32(b, o).unwrap_or(0)
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    bin::u16(b, o).unwrap_or(0)
}

pub fn lines(c: &ApfsContainer, out: &mut LineFn<'_>) -> Result<()> {
    let sb = c.superblock();
    out(t!("Dump.ContainerHeader", sb.xid, sb.paddr, sb.next_xid, sb.next_oid));
    out(t!("Dump.ContainerBlocks", sb.block_size, sb.block_count, sb.uuid));
    out(t!("Dump.ContainerFeatures", sb.features, sb.read_only_compatible_features, sb.incompatible_features, sb.flags));
    out(t!("Dump.DescRing", sb.xp_desc_base, sb.xp_desc_blocks, sb.xp_desc_index, sb.xp_desc_len, sb.xp_desc_next));
    out(t!("Dump.DataRing", sb.xp_data_base, sb.xp_data_blocks, sb.xp_data_index, sb.xp_data_len, sb.xp_data_next));
    out(format!(
        "  spaceman oid {}, omap {}, reaper oid {}, efi {}, keylocker {}+{}",
        sb.spaceman_oid, sb.omap_oid, sb.reaper_oid, sb.efi_jumpstart, sb.keylocker_start, sb.keylocker_block_count
    ));
    let oids: Vec<String> = sb.fs_oids.iter().map(u64::to_string).collect();
    out(t!("Dump.ContainerVolumes", oids.join(", "), sb.max_file_systems, sb.blocked_out_start, sb.blocked_out_count));
    for w in &c.warnings {
        out(t!("Dump.Warning", w));
    }

    let block0 = c.reader().read_block(0)?;
    let b0_valid = fletcher64::verify(&block0);
    let b0_xid = u64_at(&block0, 16);
    let check = if b0_valid { t!("Dump.ChecksumOk") } else { t!("Dump.ChecksumBad") };
    let same = if b0_xid == sb.xid { t!("Dump.Block0SameAsLatest") } else { t!("Dump.Block0Older") };
    out(t!("Dump.Block0Copy", b0_xid, check) + &same);

    // ---- Checkpoint ----
    let cp = Arc::new(Checkpoint::of(c)?);
    let maps: Vec<String> = cp.map_blocks.iter().map(u64::to_string).collect();
    out(t!("Dump.CheckpointHeader", maps.join(", "), cp.mappings.len()));
    for m in &cp.mappings {
        let vol = if m.fs_oid != 0 { t!("Dump.CheckpointMappingVolume", m.fs_oid) } else { String::new() };
        out(t!("Dump.CheckpointMapping", m.oid, m.ty, m.subtype, m.size, m.paddr, vol));
    }
    for p in &cp.problems {
        out(t!("Dump.Problem", p));
    }

    // ---- Space manager ----
    match soft(Spaceman::read(&cp))? {
        Ok(sm) => spaceman_lines(c, &sm, out)?,
        Err(e) => out(t!("Dump.SpacemanUnreadable", e)),
    }

    // ---- Reaper ----
    match cp.find(sb.reaper_oid) {
        Some(rm) => match soft(cp.read_ephemeral_mapping(&rm))? {
            Err(e) => out(t!("Dump.ReaperProblem", e)),
            Ok(r) => {
                out(t!(
                    "Dump.ReaperHeader",
                    u64_at(&r, 32),
                    u64_at(&r, 40),
                    u64_at(&r, 48),
                    u64_at(&r, 56),
                    u32_at(&r, 64),
                    u32_at(&r, 68),
                    u32_at(&r, 72),
                    u64_at(&r, 80),
                    u64_at(&r, 88),
                    u64_at(&r, 96)
                ));
                match soft(ReaperState::read(&cp, sb))? {
                    Ok(st) => {
                        for (m, l) in &st.lists {
                            out(t!(
                                "Dump.ReapList",
                                m.oid,
                                m.paddr,
                                u64_at(l, 32),
                                u32_at(l, 40),
                                u32_at(l, 44),
                                u32_at(l, 48),
                                u32_at(l, 52),
                                u32_at(l, 56),
                                u32_at(l, 60)
                            ));
                        }
                        out(match &st.problem {
                            None => t!("Dump.ReaperStatusIdle"),
                            Some(p) => t!("Dump.ReaperStatus", p),
                        });
                    }
                    Err(e) => out(t!("Dump.ReaperStatusProblem", e)),
                }
            }
        },
        None => out(t!("Dump.ReaperNotInCheckpoint")),
    }

    // ---- Object map ----
    let omap = c.reader().read_object(sb.omap_oid, TYPE_OMAP, 0, None)?;
    out(omap_line(&t!("Dump.ContainerOmapTitle"), sb.omap_oid, &omap));

    // ---- Volumes ----
    for &oid in &sb.fs_oids {
        let read = c.omap().resolve(oid, c.xid()).and_then(|loc| {
            let v = c.reader().read_object(loc.paddr, TYPE_FS, oid, None)?;
            Ok((loc.paddr, v))
        });
        match soft(read)? {
            Ok((paddr, v)) => volume_lines(c, oid, paddr, &v, out)?,
            Err(e) => out(t!("Dump.VolumeProblem", oid, e)),
        }
    }
    Ok(())
}

fn spaceman_lines(c: &ApfsContainer, sm: &Spaceman, out: &mut LineFn<'_>) -> Result<()> {
    let d = sm.main;
    out(t!("Dump.SpacemanHeader", sm.xid, sm.mapping.size, sm.version, sm.struct_size, sm.flags));
    out(t!("Dump.SpacemanGeometry", sm.blocks_per_chunk, sm.chunks_per_cib, sm.cibs_per_cab));
    out(t!("Dump.SpacemanMainDevice", d.block_count, d.chunk_count, d.cib_count, d.cab_count, d.free_count, d.addr_offset));
    if sm.tier2.block_count != 0 {
        out(t!("Dump.SpacemanTier2", sm.tier2.block_count));
    }
    out(t!(
        "Dump.SpacemanInternalPool",
        sm.ip_base,
        sm.ip_block_count,
        sm.ip_bm_base,
        sm.ip_bm_block_count,
        sm.ip_bm_size_in_blocks,
        sm.ip_bm_tx_multiplier,
        sm.ip_bm_free_head,
        sm.ip_bm_free_tail
    ));
    out(t!("Dump.SpacemanReserve", sm.fs_reserve_block_count, sm.fs_reserve_alloc_count));

    // Chunks: free counted from the bitmap = free in the chunk info = the device counter
    let chunks = match soft(sm.main_chunks())? {
        Ok(c) => c,
        Err(e) => {
            out(t!("Dump.ChunkInfoUnreadable", e));
            return Ok(());
        }
    };
    let (mut sum_info, mut sum_bitmap, mut blocks, mut expect) = (0u64, 0u64, 0u64, 0u64);
    let (mut mismatched, mut not_consecutive) = (0u32, 0u32);
    for ch in chunks {
        let from_bitmap = Spaceman::count_free(&sm.read_chunk_bitmap(ch)?, ch.block_count);
        sum_info += u64::from(ch.free_count);
        sum_bitmap += u64::from(from_bitmap);
        blocks += u64::from(ch.block_count);
        if from_bitmap != ch.free_count {
            mismatched += 1;
        }
        if ch.addr != expect {
            not_consecutive += 1;
        }
        expect = ch.addr + u64::from(ch.block_count);
    }
    out(t!("Dump.ChunksSummary", chunks.len(), blocks, d.free_count, sum_info, sum_bitmap));
    if sum_info != d.free_count || sum_bitmap != d.free_count {
        out(t!("Dump.FreeCountersDisagree"));
    }
    if mismatched > 0 {
        out(t!("Dump.ChunkBitmapMismatch", mismatched));
    }
    if not_consecutive > 0 {
        out(t!("Dump.ChunksNotConsecutive", not_consecutive));
    }
    if blocks != d.block_count || chunks.len() as u64 != d.chunk_count {
        out(t!("Dump.ChunkCountsMismatch"));
    }
    if d.block_count != c.superblock().block_count {
        out(t!("Dump.SpacemanBlockCountMismatch"));
    }

    // Internal pool bitmap
    out(match soft(sm.read_ip_bitmap())? {
        Ok(ip) => {
            let used = (0..sm.ip_block_count).filter(|&i| ip[(i >> 3) as usize] & (1 << (i & 7)) != 0).count();
            t!("Dump.IpBitmapUsage", used, sm.ip_block_count)
        }
        Err(e) => t!("Dump.IpBitmapUnreadable", e),
    });

    let names = [t!("Dump.QueueInternalPool"), t!("Dump.QueueMainDevice"), t!("Dump.QueueTier2")];
    for (q, name) in names.iter().enumerate() {
        let fq = sm.free_queues[q];
        if fq.tree_oid == 0 && fq.count == 0 {
            continue;
        }
        out(match soft(sm.read_free_queue(q))? {
            Ok(entries) => {
                let total: u64 = entries.iter().map(|e| e.length).sum();
                let oldest = entries.iter().map(|e| e.xid).min().unwrap_or(u64::MAX);
                let mut line =
                    t!("Dump.FreeQueue", name, fq.count, fq.tree_oid, fq.oldest_xid, fq.node_limit, entries.len(), total);
                if total != fq.count {
                    line += &t!("Dump.FreeQueueCountMismatch");
                }
                if !entries.is_empty() && oldest != fq.oldest_xid {
                    line += &t!("Dump.FreeQueueOldestMismatch");
                }
                line
            }
            Err(e) => t!("Dump.FreeQueueUnreadable", name, e),
        });
    }
    Ok(())
}

fn omap_line(title: &str, paddr: u64, om: &[u8]) -> String {
    t!(
        "Dump.OmapLine",
        title,
        paddr,
        u32_at(om, 32),
        u32_at(om, 36),
        u32_at(om, 40),
        u64_at(om, 48),
        u64_at(om, 56),
        u64_at(om, 64)
    )
}

fn volume_lines(c: &ApfsContainer, oid: u64, paddr: u64, v: &[u8], out: &mut LineFn<'_>) -> Result<()> {
    let name = bin::utf8z(bin::slice(v, 704, 256)?);
    out(t!("Dump.VolumeHeader", oid, name, paddr, u64_at(v, 16), u32_at(v, 36), u16_at(v, 964)));
    out(t!("Dump.VolumeFeatures", u64_at(v, 40), u64_at(v, 48), u64_at(v, 56), u64_at(v, 264)));
    out(t!(
        "Dump.VolumeTrees",
        u64_at(v, 128),
        u64_at(v, 136),
        u32_at(v, 116),
        u64_at(v, 144),
        u32_at(v, 120),
        u64_at(v, 152),
        u32_at(v, 124)
    ));
    out(t!("Dump.VolumeCounts", u64_at(v, 184), u64_at(v, 192), u64_at(v, 200), u64_at(v, 208), u64_at(v, 216)));
    out(t!("Dump.VolumeBlocks", u64_at(v, 88), u64_at(v, 224), u64_at(v, 232), u64_at(v, 72), u64_at(v, 80)));
    out(t!("Dump.VolumeIds", u64_at(v, 176), u32_at(v, 960), u64_at(v, 256), u64_at(v, 64)));
    out(t!("Dump.VolumeMetaCrypto", u16_at(v, 96), u16_at(v, 98), u32_at(v, 100), u32_at(v, 104)));
    out(t!("Dump.VolumeFormattedBy", modified_by(v, 272)));
    for i in 0..8 {
        let o = 320 + i * 48;
        if v.get(o).copied().unwrap_or(0) == 0 {
            continue;
        }
        out(t!("Dump.VolumeModifiedBy", i, modified_by(v, o)));
    }
    out(t!(
        "Dump.VolumeMisc",
        u64_at(v, 160),
        u64_at(v, 976),
        u64_at(v, 984),
        u64_at(v, 992),
        u64_at(v, 1024),
        u64_at(v, 1032)
    ));

    // The volume's object map
    let om = c.reader().read_object(u64_at(v, 128), TYPE_OMAP, 0, None)?;
    out(omap_line(&t!("Dump.VolumeOmapTitle"), u64_at(v, 128), &om));
    Ok(())
}

fn modified_by(v: &[u8], o: usize) -> String {
    let id = v.get(o..o + 32).map(bin::utf8z).unwrap_or_default();
    t!("Dump.ModifiedByEntry", id, u64_at(v, o + 32), u64_at(v, o + 40))
}

