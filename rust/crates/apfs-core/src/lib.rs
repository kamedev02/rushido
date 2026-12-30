//! APFS container and volume reader/writer — the Rust port of `Apfs.Core`.
//!
//! The disk is always opened read-only through [`io::BlockDevice`]; writing goes only through
//! [`io::WritableBlockDevice`], which can be built only with a [`io::WriteGrant`] from the write gate.

pub mod lang;
pub mod text;

pub mod btree;
pub mod compression;
pub mod container;
pub mod crypto;
pub mod diagnostics;
pub mod error;
pub mod io;
pub mod partitions;
pub mod util;
pub mod volume;
pub mod write;

pub use error::{ApfsError, ErrorCode, Result};
