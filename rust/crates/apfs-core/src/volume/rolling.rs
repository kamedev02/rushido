//! The volume's ongoing encryption change (er_state_phys_t; when apfs_er_state_oid is non-zero). While encrypting a volume
//! macOS converts files in turn and keeps the progress here: `file_id` is the data stream being converted, `file_offset`
//! the end of the converted bytes in it. Beyond that offset the stream's extent is still plain on disk even though it
//! carries a crypto_id. Only the state verified with a Mac image counts as "understood": version 2, encrypting only (not
//! decrypting/key rolling), crypto_id = tweak, no failure. In a state that is not understood, the volume's encrypted extents
//! are not read (an unreadable file instead of silent wrong data).

use crate::container::constants::TYPE_ER_STATE;
use crate::container::object_reader::ObjectReader;
use crate::error::{ErrorCode, Result};
use crate::t;
use crate::util::bin;

const MAGIC: u32 = 0x464C_4142; // 'FLAB'
const SUPPORTED_VERSION: u32 = 2;
const FLAG_ENCRYPTING: u64 = 0x1;
const FLAG_DECRYPTING: u64 = 0x2;
const FLAG_KEYROLLING: u64 = 0x4;
const FLAG_PAUSED: u64 = 0x8;
const FLAG_FAILED: u64 = 0x10;
const FLAG_CID_IS_TWEAK: u64 = 0x20;
const FLAG_CM_BLOCK_SIZE_MASK: u64 = 0xF00;
const FLAG_PHASE_MASK: u64 = 0x3000;
const FLAG_FROM_ONEKEY: u64 = 0x4000;
const KNOWN_FLAGS: u64 = FLAG_ENCRYPTING
    | FLAG_DECRYPTING
    | FLAG_KEYROLLING
    | FLAG_PAUSED
    | FLAG_FAILED
    | FLAG_CID_IS_TWEAK
    | FLAG_CM_BLOCK_SIZE_MASK
    | FLAG_PHASE_MASK
    | FLAG_FROM_ONEKEY;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionRolling {
    /// The data stream being converted (the object id of its j_file_extent keys).
    pub file_id: u64,
    /// End of the encrypted bytes in that stream (logical offset, bytes).
    pub file_offset: u64,
    /// Why the state is not understood (technical, tr/en only); `None` when understood.
    pub problem: Option<String>,
}

impl EncryptionRolling {
    pub fn understood(&self) -> bool {
        self.problem.is_none()
    }

    fn unknown(problem: String) -> Self {
        Self { file_id: 0, file_offset: 0, problem: Some(problem) }
    }

    /// Reads the volume's er_state object; `None` when no change is in progress. An unreadable/unknown state comes back
    /// "not understood". I/O errors propagate.
    pub fn read(reader: &ObjectReader, oid: u64) -> Result<Option<Self>> {
        if oid == 0 {
            return Ok(None);
        }
        if oid >= reader.block_count() {
            return Ok(Some(Self::unknown(t!("Er.Unreadable", oid))));
        }
        let b = match reader.read_object(oid, TYPE_ER_STATE, 0, None) {
            Ok(b) => b,
            Err(e) if e.code == ErrorCode::IoError => return Err(e),
            Err(_) => return Ok(Some(Self::unknown(t!("Er.Unreadable", oid)))),
        };
        let (magic, version) = (bin::u32(&b, 32)?, bin::u32(&b, 36)?);
        let flags = bin::u64(&b, 40)?;
        if magic != MAGIC || version != SUPPORTED_VERSION {
            return Ok(Some(Self::unknown(t!("Er.UnknownVersion", magic, version))));
        }
        // No conversion marked: nothing in progress, the volume reads as before (an abandoned object of a finished operation
        // must not make a fully encrypted volume unreadable)
        if flags & (FLAG_ENCRYPTING | FLAG_DECRYPTING | FLAG_KEYROLLING) == 0 {
            return Ok(None);
        }
        if flags & !KNOWN_FLAGS != 0
            || flags & (FLAG_DECRYPTING | FLAG_KEYROLLING | FLAG_FAILED) != 0
            || flags & FLAG_ENCRYPTING == 0
            || flags & FLAG_CID_IS_TWEAK == 0
        {
            return Ok(Some(Self::unknown(t!("Er.UnknownFlags", flags))));
        }
        let (file_id, file_offset) = (bin::u64(&b, 56)?, bin::u64(&b, 64)?);
        if file_offset % u64::from(reader.block_size()) != 0 {
            return Ok(Some(Self::unknown(t!("Er.UnalignedOffset", file_offset))));
        }
        Ok(Some(Self { file_id, file_offset, problem: None }))
    }
}
