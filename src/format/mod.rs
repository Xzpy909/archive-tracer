//! The archive formats. Each has a cursor that goes over the entries.

pub(crate) mod gzip;
pub(crate) mod rar;
pub(crate) mod sevenz;
pub(crate) mod single;
pub(crate) mod tar;
pub(crate) mod zip;

use crate::checksum::{Expected, Verifier};
use crate::entry::Entry;
use crate::error::{EARLY_END, Error, Result, corrupt};
use std::io::{self, Read};

pub(crate) type DynRead = Box<dyn Read + Send>;

/// Goes over the entries of an archive.
pub(crate) trait Cursor: Send {
    /// Goes to the next entry, whether or not the data of the current one was read.
    fn next(&mut self) -> Result<Option<Entry>>;

    /// Reads data of the current entry. After the last byte, this checks the checksum.
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize>;

    /// Goes to the entry with this number. Only used on a cursor that did not move yet.
    fn go_to(&mut self, index: usize) -> Result<Option<Entry>> {
        for _ in 0..index {
            if self.next()?.is_none() {
                return Ok(None);
            }
        }
        self.next()
    }
}

/// Reads the data of an entry whose size is known, and checks its checksum at the end.
pub(crate) struct Checked {
    left: u64,
    verifier: Verifier,
}

impl Checked {
    pub(crate) fn new(size: u64, expected: Option<Expected>) -> Self {
        Checked {
            left: size,
            verifier: Verifier::new(expected),
        }
    }

    pub(crate) fn read(&mut self, from: &mut dyn Read, out: &mut [u8]) -> io::Result<usize> {
        let max = usize::try_from(self.left)
            .unwrap_or(usize::MAX)
            .min(out.len());
        if max == 0 {
            // This is also right for empty files.
            if self.left == 0 && !self.verifier.is_right() {
                return Err(Error::Checksum.into());
            }
            return Ok(0);
        }
        let n = from.read(&mut out[..max])?;
        if n == 0 {
            return Err(EARLY_END.into());
        }
        self.verifier.update(&out[..n]);
        self.left -= n as u64;
        Ok(n)
    }
}

/// Reads fields of a header from memory.
#[derive(Clone)]
pub(crate) struct Fields<'a>(pub(crate) &'a [u8]);

impl<'a> Fields<'a> {
    pub(crate) fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            return corrupt("a header ends too early");
        }
        let (now, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(now)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.bytes(N)?.try_into().expect("the slice has this size"))
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        self.array().map(u16::from_le_bytes)
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        self.array().map(u32::from_le_bytes)
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        self.array().map(u64::from_le_bytes)
    }
}

/// Names that are not UTF-8 are mostly in an older encoding. Which one is not known, but this way
/// different names stay different.
pub(crate) fn text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(_) => bytes.iter().map(|&b| b as char).collect(),
    }
}

/// The part before the first zero.
pub(crate) fn until_zero(bytes: &[u8]) -> &[u8] {
    bytes.split(|b| *b == 0).next().unwrap_or(bytes)
}
