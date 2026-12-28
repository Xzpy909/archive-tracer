//! Reads common archive formats, and writes ZIP.
//!
//! | Format | Read | Write |
//! |---|---|---|
//! | ZIP | yes | yes, with [`ZipWriter`] |
//! | gzip, xz, bzip2, Zstandard | yes | no |
//! | tar, also packed with one of these | yes | no |
//! | 7z | yes | no |
//! | RAR, from version 3 on | yes | no |
//!
//! [`Archive`] finds out by itself what kind of archive it gets. The archive can be larger than
//! the memory, as data is only read when it is needed.
//!
//! ```no_run
//! use archive_tracer::{Archive, ExtractOptions};
//!
//! # fn main() -> archive_tracer::Result<()> {
//! let mut archive = Archive::open("album.7z")?;
//! for entry in archive.entries()? {
//!     println!("{} ({:?} bytes)", entry.path, entry.size);
//! }
//! let report = archive.extract("album", &ExtractOptions::default())?;
//! for (path, reason) in &report.skipped {
//!     eprintln!("skipped {path}: {reason}");
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Passwords
//!
//! An archive can need a password at two places. If its list of entries is encrypted, it cannot be
//! opened without one, and gives [`Error::Encrypted`]. Otherwise it opens, and
//! [`Entry::encrypted`] says which entries need one.
//!
//! ```no_run
//! use archive_tracer::{Archive, Error, OpenOptions};
//!
//! # fn main() -> archive_tracer::Result<()> {
//! # fn ask() -> String { String::new() }
//! let mut archive = match Archive::open("album.rar") {
//!     Err(Error::Encrypted) => {
//!         Archive::open_with("album.rar", OpenOptions::default().password(ask()))?
//!     }
//!     other => other?,
//! };
//! loop {
//!     match archive.check_password() {
//!         Err(Error::Encrypted | Error::WrongPassword | Error::WrongPasswordOrDamaged) => {
//!             archive.set_password(ask());
//!         }
//!         other => break other?,
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! [`Archive::check_password`] says what can be known about a password in each format.
//!
//! Archives can come from strangers, so no part of them is trusted: damaged ones give an
//! [`Error`], and [`Limits`] protect against small archives that unpack to enormous files.

#![deny(unsafe_code)]

mod archive;
mod checksum;
mod codec;
mod crypto;
mod entry;
mod error;
mod extract;
mod format;
mod names;
mod source;
mod volumes;
mod zip_writer;

pub use archive::{Archive, Format, OpenOptions, Walk};
pub use codec::deflate::Profile;
pub use crypto::Password;
pub use entry::{Entry, EntryKind};
pub use error::{Error, Result};
pub use extract::ExtractReport;
pub use extract_tracer::{Existing, ExtractHandler, ExtractOptions, SkipReason, Stop};
pub use names::NameEncoding;
pub use source::Limits;
pub use zip_writer::{FileOptions, ZipWriter};

/// The version of this library, such as `1.2.3`. Programs can show it, or write it to a log.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
