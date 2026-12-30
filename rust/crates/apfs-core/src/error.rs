//! Error type (port of `ApfsException`). Messages are plain, non-technical, localised text.

use std::fmt;

use crate::u;

/// Kinds of error that can be shown to the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    NotApfs,
    NoValidCheckpoint,
    Corrupt,
    ChecksumMismatch,
    Unsupported,
    Encrypted,
    NotFound,
    IoError,
    AccessDenied,
    InvalidArgument,
    WrongPassword,
    DiskFull,
    AlreadyExists,
    DirectoryNotEmpty,
    /// The name exceeds 255 bytes in UTF-8 (the APFS limit; Windows' 255 characters can exceed it in ja/zh/ko names).
    /// An ordinary error: the driver says "file name too long", no notification.
    NameTooLong,
    /// The name cannot be written on this drive (a character from the escape range of invalid Mac names). An ordinary
    /// error: the driver says "file name invalid" (STATUS_OBJECT_NAME_INVALID), no notification.
    InvalidName,
    /// A broken internal invariant (C#'s InvalidOperationException / ArgumentException): a bug, not a damaged disk.
    Internal,
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// An APFS error: a code, an optional technical detail and an optional underlying cause.
#[derive(Debug)]
pub struct ApfsError {
    pub code: ErrorCode,
    pub detail: Option<String>,
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

pub type Result<T, E = ApfsError> = std::result::Result<T, E>;

impl ApfsError {
    pub fn new(code: ErrorCode, detail: impl Into<Option<String>>) -> Self {
        Self { code, detail: detail.into(), source: None }
    }

    pub fn with_source(
        code: ErrorCode,
        detail: impl Into<Option<String>>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self { code, detail: detail.into(), source: Some(Box::new(source)) }
    }

    pub fn code_only(code: ErrorCode) -> Self {
        Self::new(code, None)
    }

    /// A broken internal invariant (a bug in the caller), never a disk problem.
    pub fn internal(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, Some(detail.into()))
    }

    /// The file's content is only in the cloud (iCloud Drive): reading it as empty or zeros would be a silent loss.
    pub fn content_not_on_disk() -> Self {
        Self::new(ErrorCode::Unsupported, crate::u!("Volume.ContentNotOnDisk"))
    }

    pub fn corrupt(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::Corrupt, Some(detail.into()))
    }

    /// Maps an I/O error of the host OS: missing file → NotFound, permission → AccessDenied, else IoError.
    pub fn from_io(e: std::io::Error, path: Option<&str>) -> Self {
        use std::io::ErrorKind;
        match e.kind() {
            ErrorKind::NotFound => Self::with_source(ErrorCode::NotFound, path.map(str::to_owned), e),
            ErrorKind::PermissionDenied => Self::with_source(ErrorCode::AccessDenied, path.map(str::to_owned), e),
            _ => {
                let msg = e.to_string();
                Self::with_source(ErrorCode::IoError, Some(msg), e)
            }
        }
    }

    /// The user-facing description (`ApfsException.Describe`).
    pub fn describe(code: ErrorCode, detail: Option<&str>) -> String {
        let key = match code {
            ErrorCode::NotApfs => "Error.NotApfs",
            ErrorCode::NoValidCheckpoint => "Error.NoValidCheckpoint",
            ErrorCode::Corrupt => "Error.Corrupt",
            ErrorCode::ChecksumMismatch => "Error.ChecksumMismatch",
            ErrorCode::Unsupported => "Error.Unsupported",
            ErrorCode::Encrypted => "Error.Encrypted",
            ErrorCode::NotFound => "Error.NotFound",
            ErrorCode::IoError => "Error.IoError",
            ErrorCode::AccessDenied => "Error.AccessDenied",
            ErrorCode::InvalidArgument | ErrorCode::NameTooLong | ErrorCode::InvalidName => "Error.InvalidArgument",
            ErrorCode::WrongPassword => "Error.WrongPassword",
            ErrorCode::DiskFull => "Error.DiskFull",
            ErrorCode::AlreadyExists => "Error.AlreadyExists",
            ErrorCode::DirectoryNotEmpty => "Error.DirectoryNotEmpty",
            ErrorCode::Internal => "Error.Unknown",
        };
        let mut s = match crate::lang::of_thread() {
            Some(l) => crate::text::user_in(l.code(), key, &[]),
            None => u!(key),
        };
        if let Some(d) = detail.filter(|d| !d.is_empty()) {
            s.push_str(" (");
            s.push_str(d);
            s.push(')');
        }
        s
    }

    /// The detail, or the code's name when there is none (as the C# `e.Detail ?? e.Code.ToString()`).
    pub fn detail_or_code(&self) -> String {
        self.detail.clone().unwrap_or_else(|| self.code.to_string())
    }
}

impl fmt::Display for ApfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&Self::describe(self.code, self.detail.as_deref()))
    }
}

impl std::error::Error for ApfsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_deref().map(|e| e as &(dyn std::error::Error + 'static))
    }
}
