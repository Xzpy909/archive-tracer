//! The last part of the unpacked data, which matches refer to.

use crate::error::{Error, Result, corrupt};
use std::io::{self, Read};

/// How much is unpacked before it is passed on, to stay in the cache of the processor.
const STEP: usize = 1 << 18;
const FIRST_SIZE: usize = 1 << 16;
/// `copy` may write this many bytes too much, which must not hit data that is still needed.
const SLACK: usize = 32;

/// A ring buffer that decoders write to and readers read from.
///
/// It starts small and grows while data comes in, so that an archive cannot cause a large
/// allocation just by asking for one.
pub(crate) struct Window {
    pub(crate) buf: Vec<u8>,
    /// Where the next byte goes.
    pub(crate) pos: usize,
    /// How far the decoder may write now. Never behind the end of `buf`.
    pub(crate) limit: usize,
    /// The largest distance. `buf` does not get longer than this and `SLACK`.
    size: usize,
    /// Whether the part behind `pos` has data from the previous round.
    wrapped: bool,
    /// How many bytes of a match did not fit before `limit`, and its distance.
    pending: (usize, usize),
    /// How many bytes of a match `advance` added.
    carried: usize,
    /// Whether to start again without the old data.
    restart: bool,
}

impl Window {
    /// `size` is the largest distance that will be used.
    pub(crate) fn new(size: u64, max_memory: u64) -> Result<Self> {
        let size = usize::try_from(size)
            .ok()
            .filter(|&s| s as u64 <= max_memory);
        let size = size.ok_or(Error::LimitExceeded("the archive needs too much memory"))?;
        // A few steps more than the smallest dictionaries, so that small ones are not slower.
        let size = size.max(1 << 16);
        Ok(Window {
            buf: Vec::new(),
            pos: 0,
            limit: 0,
            size,
            wrapped: false,
            pending: (0, 0),
            carried: 0,
            restart: false,
        })
    }

    /// Forgets all data when `advance` is called next, so that no match can refer to it.
    /// Returns false if there is none.
    pub(crate) fn restart(&mut self) -> bool {
        self.restart = self.pos > 0 || self.wrapped;
        self.restart
    }

    /// How many bytes were written since `decode` ended the last time, because a match did not fit.
    pub(crate) fn take_carried(&mut self) -> usize {
        std::mem::take(&mut self.carried)
    }

    pub(crate) fn has_pending(&self) -> bool {
        self.pending.0 > 0
    }

    /// Makes room for more data, when all data up to `pos` was read. Returns where it will start.
    pub(crate) fn advance(&mut self) -> Result<usize> {
        if std::mem::take(&mut self.restart) {
            self.pos = 0;
            self.wrapped = false;
        }
        if self.pos == self.buf.len() {
            let full_size = self.size + SLACK;
            if self.wrapped || self.pos == full_size {
                self.pos = 0;
                self.wrapped = true;
            } else {
                let len = (2 * self.pos).max(FIRST_SIZE).min(full_size);
                let out_of_memory = |_| Error::Io(io::ErrorKind::OutOfMemory.into());
                self.buf
                    .try_reserve_exact(len - self.pos)
                    .map_err(out_of_memory)?;
                self.buf.resize(len, 0);
            }
        }
        let start = self.pos;
        self.limit = self.buf.len().min(start + STEP);
        let (len, distance) = self.pending;
        if len > 0 {
            self.pending = (0, 0);
            self.copy(distance, len)?;
            self.carried = self.pos - start;
        }
        Ok(start)
    }

    #[inline(always)]
    pub(crate) fn is_full(&self) -> bool {
        self.pos >= self.limit
    }

    #[inline(always)]
    pub(crate) fn put(&mut self, b: u8) {
        self.buf[self.pos] = b;
        self.pos += 1;
    }

    #[inline(always)]
    pub(crate) fn has(&self, distance: usize) -> bool {
        distance <= self.pos || (self.wrapped && distance <= self.size)
    }

    /// The byte `distance` back, or 0 if there is none.
    #[inline(always)]
    pub(crate) fn back(&self, distance: usize) -> u8 {
        if distance <= self.pos {
            self.buf[self.pos - distance]
        } else if self.wrapped && distance <= self.size {
            self.buf[self.pos + self.buf.len() - distance]
        } else {
            0
        }
    }

    /// Adds `n` bytes of `from`, starting at `at`. There must be room for them.
    #[inline(always)]
    pub(crate) fn put_from(&mut self, from: &[u8], at: usize, n: usize) {
        let pos = self.pos;
        // To copy 16 bytes is faster than to find out how many it are. `SLACK` allows this.
        if n <= 16
            && let Some(to) = self.buf.get_mut(pos..pos + 16)
            && let Some(from) = from.get(at..at + 16)
        {
            to.copy_from_slice(from);
        } else {
            self.buf[pos..pos + n].copy_from_slice(&from[at..at + n]);
        }
        self.pos += n;
    }

    /// Repeats `len` bytes from `distance` back. What does not fit follows after `advance`.
    #[inline(always)]
    #[allow(unsafe_code)]
    pub(crate) fn copy(&mut self, distance: usize, len: usize) -> Result<()> {
        if !self.has(distance) || distance == 0 {
            return corrupt("a match refers to data before the start");
        }
        let (pos, end) = (self.pos, self.pos + len);
        if distance <= pos && end + SLACK <= self.buf.len() && end <= self.limit && distance >= 16 {
            // SAFETY: Every step reads 16 bytes from `pos + i - distance`, which is not before
            // the start of `buf` as `distance <= pos`, and writes 16 bytes to `pos + i`. As
            // `i < len`, both end before `end + 16`, which is inside `buf`. The two do not
            // overlap, as `distance >= 16`.
            // Matches are mostly short, so this is where a lot of the time goes. With `copy_within`
            // it took 1.4 to 1.6 times as long to unpack a ZIP archive.
            unsafe {
                let to = self.buf.as_mut_ptr().add(pos);
                let from = to.sub(distance).cast_const();
                let mut i = 0;
                while i < len {
                    std::ptr::copy_nonoverlapping(from.add(i), to.add(i), 16);
                    i += 16;
                }
            }
            self.pos = end;
            return Ok(());
        }
        if distance <= pos && end <= self.limit && len <= 32 {
            for i in pos..end {
                self.buf[i] = self.buf[i - distance];
            }
            self.pos = end;
            return Ok(());
        }
        self.copy_slowly(distance, len);
        Ok(())
    }

    fn copy_slowly(&mut self, distance: usize, len: usize) {
        let now = len.min(self.limit - self.pos);
        self.pending = (len - now, distance);
        let end = self.pos + now;
        while self.pos < end {
            let from = if distance <= self.pos {
                self.pos - distance
            } else {
                self.pos + self.buf.len() - distance
            };
            // Everything between `from` and `pos` is there already, and doubles in every round.
            let n = (end - self.pos).min(distance).min(self.buf.len() - from);
            self.buf.copy_within(from..from + n, self.pos);
            self.pos += n;
        }
    }
}

/// A decoder that writes to a window.
pub(crate) trait Decode {
    /// Decodes until the window is full, or until the data ends. Then it returns true.
    fn decode(&mut self, window: &mut Window) -> Result<bool>;
}

/// Makes a reader from a decoder.
pub(crate) struct Decoded<D> {
    decoder: D,
    window: Window,
    /// Up to where the data in the window was read.
    read: usize,
    done: bool,
    /// An error to return after what was unpacked before it.
    failed: Option<Error>,
}

impl<D: Decode> Decoded<D> {
    pub(crate) fn new(decoder: D, window: Window) -> Self {
        Decoded {
            decoder,
            window,
            read: 0,
            done: false,
            failed: None,
        }
    }

    pub(crate) fn decoder(&mut self) -> &mut D {
        &mut self.decoder
    }

    /// Goes on with a decoder that can continue after its end, without the old data.
    pub(crate) fn restart(&mut self) {
        self.window.restart();
        self.done = false;
    }

    /// Like `restart`, but with another window.
    pub(crate) fn restart_with(&mut self, window: Window) {
        self.window = window;
        self.read = 0;
        self.done = false;
    }

    pub(crate) fn into_decoder(self) -> D {
        self.decoder
    }
}

impl<D: Decode> Read for Decoded<D> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.read == self.window.pos {
            if self.done || out.is_empty() {
                return Ok(0);
            }
            if let Some(e) = self.failed.take() {
                return Err(e.into());
            }
            self.read = self.window.advance()?;
            match self.decoder.decode(&mut self.window) {
                Ok(done) => self.done = done,
                Err(e) => self.failed = Some(e),
            }
        }
        let n = out.len().min(self.window.pos - self.read);
        out[..n].copy_from_slice(&self.window.buf[self.read..self.read + n]);
        self.read += n;
        Ok(n)
    }
}
