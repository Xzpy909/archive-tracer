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
    /// The archive is split into several files, and one of them is missing. This has its name, if
    /// that is known. If several are missing, there can be more after it.
    MissingVolume(Option<String>),
    /// The archive uses a feature that this library does not have.
    Unsupported(String),
    /// The data, or the list of entries, is encrypted, and there is no password. See
    /// [`OpenOptions::password`](crate::OpenOptions::password) and
    /// [`Archive::set_password`](crate::Archive::set_password).
    Encrypted,
    /// The password is wrong.
    WrongPassword,
    /// The password is wrong, or the data is damaged. Some formats do not make it possible to find
    /// out which of the two it is: see [`Archive::check_password`](crate::Archive::check_password).
    WrongPasswordOrDamaged,
    /// Unpacking would exceed one of the [`Limits`](crate::Limits).
    LimitExceeded(&'static str),
    /// The archive unpacks to more than [`Limits::max_ratio`](crate::Limits::max_ratio) allows. It
    /// may be made to fill up the disk, but it can also contain something that is mostly empty,
    /// such as the image of a disk. To unpack it anyway, change the limit with
    /// [`Archive::set_limits`](crate::Archive::set_limits), and start again.
    RatioExceeded,
    /// The caller asked for something impossible, such as an entry with an invalid name.
    InvalidInput(String),
}

impl Error {
    /// The same error once more.
    pub(crate) fn again(&self) -> Error {
        match self {
            Error::Io(e) => Error::Io(io::Error::new(e.kind(), e.to_string())),
            Error::UnknownFormat => Error::UnknownFormat,
            Error::Corrupt(what) => Error::Corrupt(what),
            Error::Checksum => Error::Checksum,
            Error::MissingVolume(name) => Error::MissingVolume(name.clone()),
            Error::Unsupported(what) => Error::Unsupported(what.clone()),
            Error::Encrypted => Error::Encrypted,
            Error::WrongPassword => Error::WrongPassword,
            Error::WrongPasswordOrDamaged => Error::WrongPasswordOrDamaged,
            Error::LimitExceeded(what) => Error::LimitExceeded(what),
            Error::RatioExceeded => Error::RatioExceeded,
            Error::InvalidInput(what) => Error::InvalidInput(what.clone()),
        }
    }

    /// Whether this says that the archive is damaged or not complete.
    pub(crate) fn is_damage(&self) -> bool {
        matches!(
            self,
            Error::Corrupt(_) | Error::Checksum | Error::MissingVolume(_)
        )
    }

    /// Whether this can come from an archive whose end is missing.
    pub(crate) fn is_early_end(&self) -> bool {
        matches!(self, Error::Corrupt(what) if [END, NO_LIST, NO_ZIP_END].contains(what))
    }

    /// For an error in data that was decrypted with a password that may be wrong.
    pub(crate) fn or_wrong_password(self) -> Self {
        match self {
            Error::Corrupt(_) | Error::Checksum | Error::Unsupported(_) => {
                Error::WrongPasswordOrDamaged
            }
            e => e,
        }
    }

    /// Like `or_wrong_password`, for errors before any data was unpacked. If something is not
    /// supported, that has nothing to do with the password then.
    pub(crate) fn or_wrong_password_at_start(self) -> Self {
        match self {
            Error::Unsupported(_) => self,
            e => e.or_wrong_password(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => e.fmt(f),
            Error::UnknownFormat => f.write_str("not an archive of a known format"),
            Error::Corrupt(what) => write!(f, "the archive is damaged: {what}"),
            Error::Checksum => f.write_str("the archive is damaged: wrong checksum"),
            Error::MissingVolume(Some(name)) => {
                write!(f, "a part of the archive is missing: {name}")
            }
            Error::MissingVolume(None) => f.write_str("a part of the archive is missing"),
            Error::Unsupported(what) => write!(f, "not supported: {what}"),
            Error::Encrypted => f.write_str("the data is encrypted, and needs a password"),
            Error::WrongPassword => f.write_str("wrong password"),
            Error::WrongPasswordOrDamaged => {
                f.write_str("wrong password, or the archive is damaged")
            }
            Error::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
            Error::RatioExceeded => {
                f.write_str("limit exceeded: the unpacked data is far larger than the archive")
            }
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

const END: &str = "it ends too early";
const NO_LIST: &str = "the end with the list of files is missing";
const NO_ZIP_END: &str = "a ZIP archive without an end";

pub(crate) const EARLY_END: Error = Error::Corrupt(END);
/// 7z has its list at the end. Without it, nothing is known about the files.
pub(crate) const EARLY_END_7Z: Error = Error::Corrupt(NO_LIST);
pub(crate) const EARLY_END_ZIP: Error = Error::Corrupt(NO_ZIP_END);

/// For everything that comes after an error in the same packed data.
pub(crate) const AFTER_ERROR: Error = Error::Corrupt("the data before this could not be unpacked");

pub(crate) fn corrupt<T>(what: &'static str) -> Result<T> {
    Err(Error::Corrupt(what))
}

pub(crate) fn unsupported<T>(what: impl Into<String>) -> Result<T> {
    Err(Error::Unsupported(what.into()))
}
