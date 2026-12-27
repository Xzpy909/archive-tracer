use std::{fmt, io};

/// The result of an operation on an archive.
pub type Result<T> = std::result::Result<T, Error>;

/// What can go wrong with an archive.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Reading or writing failed in the operating system.
    Io(io::Error),
    /// The file is not an archive of a known format.
    UnknownFormat,
    /// The archive is damaged. The text says what is wrong with it.
    Corrupt(&'static str),
    /// The data was unpacked, but its checksum is not the one stored in the archive.
    Checksum,
    /// The archive uses a feature that this library does not have.
    Unsupported(String),
    /// The data is encrypted, which this library cannot read.
    Encrypted,
    /// Unpacking would exceed one of the [`Limits`](crate::Limits).
    LimitExceeded(&'static str),
    /// The caller asked for something impossible, such as an entry with an invalid name.
    InvalidInput(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => e.fmt(f),
            Error::UnknownFormat => f.write_str("not an archive of a known format"),
            Error::Corrupt(what) => write!(f, "the archive is damaged: {what}"),
            Error::Checksum => f.write_str("the archive is damaged: wrong checksum"),
            Error::Unsupported(what) => write!(f, "not supported: {what}"),
            Error::Encrypted => f.write_str("the data is encrypted"),
            Error::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
            Error::InvalidInput(what) => f.write_str(what),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

/// Unwraps errors of this library that went through [`std::io::Read`].
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        match e.downcast::<Error>() {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => EARLY_END,
            Err(e) => Error::Io(e),
        }
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        match e {
            Error::Io(e) => e,
            e => io::Error::new(io::ErrorKind::InvalidData, e),
        }
    }
}

pub(crate) const EARLY_END: Error = Error::Corrupt("it ends too early");

/// For everything that comes after an error in the same packed data.
pub(crate) const AFTER_ERROR: Error = Error::Corrupt("the data before this could not be unpacked");

pub(crate) fn corrupt<T>(what: &'static str) -> Result<T> {
    Err(Error::Corrupt(what))
}

pub(crate) fn unsupported<T>(what: impl Into<String>) -> Result<T> {
    Err(Error::Unsupported(what.into()))
}
