//! Access to the file with the archive, and the limits for what comes out of it.

use crate::crypto::Secret;
use crate::error::{AFTER_ERROR, Error, Result};
use extract_tracer::Stop;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub(crate) trait ReadSeek: Read + Seek + Send {}
impl<T: Read + Seek + Send> ReadSeek for T {}

/// Limits for unpacking, which protect against archives that were made to use up all memory or
/// all space on the disk.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// How much one pass over an archive may unpack in total, in bytes. This includes data that
    /// has to be unpacked only to get to what is behind it. There is no such limit by default.
    pub max_size: Option<u64>,
    /// How many times larger than the archive the unpacked data may be. This only counts from
    /// [`free_size`](Self::free_size) on, and gives
    /// [`Error::RatioExceeded`](crate::Error::RatioExceeded). The default is 2000.
    pub max_ratio: Option<u64>,
    /// How much can always be unpacked, whatever the ratio is. The default is 1 GiB.
    pub free_size: u64,
    /// How much memory a single decoder may use. Archives say how much they need, which is up to
    /// 4 GiB in most formats. The default is 4 GiB, and memory is only used as data comes in.
    pub max_memory: u64,
    /// How much memory the list of entries may use, roughly. For small archives,
    /// [`max_ratio`](Self::max_ratio) makes this less, but never less than 64 MiB. The default is
    /// 1 GiB, which is enough for a few million files.
    pub max_list_memory: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_size: None,
            max_ratio: Some(2000),
            free_size: 1 << 30,
            max_memory: 1 << 32,
            max_list_memory: 1 << 30,
        }
    }
}

/// How much memory the list of entries may still use.
pub(crate) struct ListMemory(u64);

impl ListMemory {
    /// How much is fine for every archive.
    const FREE: u64 = 1 << 26;

    pub(crate) fn new(limits: &Limits, packed: u64) -> Self {
        let by_ratio = match limits.max_ratio {
            Some(r) => packed.saturating_mul(r).max(Self::FREE),
            None => u64::MAX,
        };
        ListMemory(by_ratio.min(limits.max_list_memory))
    }

    /// Has to be called before the memory is used.
    pub(crate) fn spend(&mut self, n: u64) -> Result<()> {
        self.0 = self.0.checked_sub(n).ok_or(Error::LimitExceeded(
            "the list of entries needs too much memory",
        ))?;
        Ok(())
    }

    /// For so many things of a type.
    pub(crate) fn spend_for<T>(&mut self, n: usize) -> Result<()> {
        self.spend((n as u64).saturating_mul(size_of::<T>() as u64))
    }
}

/// What may still be unpacked in one pass.
#[derive(Clone)]
pub(crate) struct Budget {
    left: Arc<AtomicU64>,
    /// Whether this comes from `max_ratio`, and not from `max_size`.
    is_by_ratio: bool,
}

impl Budget {
    pub(crate) fn new(limits: &Limits, packed: u64) -> Self {
        let by_ratio = match limits.max_ratio {
            Some(r) => packed.saturating_mul(r).max(limits.free_size),
            None => u64::MAX,
        };
        let max_size = limits.max_size.unwrap_or(u64::MAX);
        Budget {
            left: Arc::new(AtomicU64::new(by_ratio.min(max_size))),
            is_by_ratio: by_ratio < max_size,
        }
    }

    pub(crate) fn spend(&self, n: u64) -> Result<()> {
        // Only one thread at a time uses this, so there is no need for more than two steps.
        match self.left.load(Ordering::Relaxed).checked_sub(n) {
            Some(left) => {
                self.left.store(left, Ordering::Relaxed);
                Ok(())
            }
            None if self.is_by_ratio => Err(Error::RatioExceeded),
            None => Err(Error::LimitExceeded("the archive unpacks to too much data")),
        }
    }

    pub(crate) fn limit<R: Read>(&self, inner: R) -> Limited<R> {
        Limited {
            inner,
            budget: self.clone(),
            failed: false,
        }
    }
}

/// Counts what is unpacked. This also keeps decoders from being used after an error, when their
/// state makes no sense any more.
pub(crate) struct Limited<R> {
    inner: R,
    budget: Budget,
    failed: bool,
}

impl<R: Read> Read for Limited<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.failed {
            return Err(AFTER_ERROR.into());
        }
        self.failed = true;
        let n = self.inner.read(out)?;
        self.budget.spend(n as u64)?;
        self.failed = false;
        Ok(n)
    }
}

/// The file with the archive. Several readers can use it at the same time.
#[derive(Clone)]
pub(crate) struct Source {
    file: Arc<Mutex<Box<dyn ReadSeek>>>,
    pub(crate) len: u64,
    /// Makes all reading fail.
    pub(crate) stop: Option<Stop>,
    pub(crate) secret: Option<Arc<Secret>>,
    /// Where each part starts, if the archive is split into files with their own headers. If the first
    /// one is a program, this is where the archive in it starts.
    pub(crate) volumes: Arc<Vec<u64>>,
    /// The name of a file to look for, if there should be more.
    pub(crate) missing: Option<Arc<str>>,
}

impl Source {
    pub(crate) fn new(mut file: Box<dyn ReadSeek>) -> Result<Self> {
        let len = file.seek(SeekFrom::End(0))?;
        Ok(Source {
            file: Arc::new(Mutex::new(file)),
            len,
            stop: None,
            secret: None,
            volumes: Arc::new(vec![0]),
            missing: None,
        })
    }

    /// The password, for something that needs it.
    pub(crate) fn secret(&self) -> Result<&Secret> {
        self.secret.as_deref().ok_or(Error::Encrypted)
    }

    /// Only one of the files of a split archive, which stays at its place. None if there are not as
    /// many. If this is not split, there is one.
    pub(crate) fn volume(&self, number: usize) -> Option<(u64, Source)> {
        let start = *self.volumes.get(number)?;
        let end = self.volumes.get(number + 1).copied();
        let mut volume = self.clone();
        volume.len = end.unwrap_or(self.len);
        Some((start, volume))
    }

    /// Where the archive starts. This is not 0 if it is inside of a program.
    pub(crate) fn start(&self) -> u64 {
        self.volumes.first().copied().unwrap_or(0)
    }

    pub(crate) fn missing_volume(&self) -> Error {
        Error::MissingVolume(self.missing.as_deref().map(str::to_owned))
    }

    /// Reads from `start` on, but no more than `len` bytes.
    pub(crate) fn section(&self, start: u64, len: u64) -> Section {
        let end = start.saturating_add(len).min(self.len);
        Section {
            source: self.clone(),
            pos: start.min(end),
            end,
        }
    }

    /// Like `section`, but fails if the file does not have it all.
    pub(crate) fn exact_section(&self, start: u64, len: u64) -> Result<Section> {
        match start.checked_add(len) {
            Some(end) if end <= self.len => Ok(self.section(start, len)),
            _ => Err(crate::error::EARLY_END),
        }
    }

    pub(crate) fn array<const N: usize>(&self, start: u64) -> Result<[u8; N]> {
        let mut out = [0; N];
        self.section(start, N as u64).read_exact(&mut out)?;
        Ok(out)
    }
}

/// A part of the file.
#[derive(Clone)]
pub(crate) struct Section {
    source: Source,
    pub(crate) pos: u64,
    pub(crate) end: u64,
}

impl Read for Section {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = (out.len() as u64).min(self.end - self.pos) as usize;
        if n == 0 {
            return Ok(0);
        }
        if self.source.stop.as_ref().is_some_and(Stop::is_stopped) {
            return Err(io::Error::other("reading was stopped"));
        }
        // If another thread panicked while it had the file, only its position may be wrong.
        let mut file = self.source.file.lock().unwrap_or_else(|e| e.into_inner());
        file.seek(SeekFrom::Start(self.pos))?;
        loop {
            match file.read(&mut out[..n]) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
                Ok(n) => {
                    self.pos += n as u64;
                    return Ok(n);
                }
            }
        }
    }
}

/// Reads bytes and throws them away. Fails if there are not enough.
pub(crate) fn skip(from: &mut dyn Read, mut n: u64) -> io::Result<()> {
    let mut buf = [0; 1 << 13];
    while n > 0 {
        let now = n.min(buf.len() as u64) as usize;
        from.read_exact(&mut buf[..now])?;
        n -= now as u64;
    }
    Ok(())
}

/// Reads `n` bytes. Memory is only used for bytes that are there.
pub(crate) fn read_vec(from: impl Read, n: u64) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    from.take(n).read_to_end(&mut v)?;
    if v.len() as u64 == n {
        Ok(v)
    } else {
        Err(crate::error::EARLY_END)
    }
}
