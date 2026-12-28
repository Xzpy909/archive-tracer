//! Buffered input for the decoders.

use crate::error::{EARLY_END, Result};
use std::io::{self, Read};

/// How many bytes can be read behind the end of the data. They are zero there.
pub(crate) const PAD: usize = 64;
/// How many bytes before the current position stay in the buffer, so that a bit reader can give
/// back what it did not need.
const HISTORY: usize = 16;
const SIZE: usize = 1 << 16;

/// A buffer that decoders read ahead in without checking for the end after every byte: they call
/// [`ensure`](Self::ensure) first, may then run into the padding, and find out with
/// [`check`](Self::check) whether they did.
pub(crate) struct Input<R> {
    src: R,
    pub(crate) buf: Box<[u8]>,
    pub(crate) pos: usize,
    /// The end of the data in `buf`. At least `PAD` more bytes follow it.
    pub(crate) end: usize,
    /// How many bytes came before `buf[0]`.
    base: u64,
    eof: bool,
}

impl<R: Read> Input<R> {
    pub(crate) fn new(src: R) -> Self {
        Input {
            src,
            buf: vec![0; HISTORY + SIZE + PAD].into_boxed_slice(),
            pos: 0,
            end: 0,
            base: 0,
            eof: false,
        }
    }

    /// How many bytes were consumed since the start.
    pub(crate) fn consumed(&self) -> u64 {
        self.base + self.pos as u64
    }

    /// Makes sure that `n` bytes can be read, up to `PAD`. If the data ends before that, zeros
    /// follow it.
    #[inline(always)]
    pub(crate) fn ensure(&mut self, n: usize) -> Result<()> {
        if self.end < self.pos + n {
            self.fill(n)
        } else {
            Ok(())
        }
    }

    #[cold]
    fn fill(&mut self, n: usize) -> Result<()> {
        debug_assert!(n <= PAD);
        while !self.eof && self.end - self.pos < n {
            let from = self.pos.saturating_sub(HISTORY);
            self.buf.copy_within(from..self.end, 0);
            self.pos -= from;
            self.end -= from;
            self.base += from as u64;
            let room = self.buf.len() - PAD;
            match self.src.read(&mut self.buf[self.end..room]) {
                Ok(0) => {
                    self.eof = true;
                    self.buf[self.end..self.end + PAD].fill(0);
                }
                Ok(got) => self.end += got,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Fails if more was consumed than there was.
    #[inline(always)]
    pub(crate) fn check(&self) -> Result<()> {
        if self.pos > self.end {
            Err(EARLY_END)
        } else {
            Ok(())
        }
    }

    pub(crate) fn is_at_end(&mut self) -> Result<bool> {
        self.ensure(1)?;
        Ok(self.pos >= self.end)
    }

    /// Whether these bytes are somewhere in the rest, which is read for this.
    pub(crate) fn rest_has(&mut self, magic: &[u8]) -> Result<bool> {
        loop {
            self.ensure(magic.len())?;
            if self.end < self.pos + magic.len() {
                return Ok(false);
            }
            let data = &self.buf[self.pos..self.end];
            if data.windows(magic.len()).any(|w| w == magic) {
                return Ok(true);
            }
            // The start of it could be at the end of the buffer.
            self.pos = self.end + 1 - magic.len();
        }
    }

    pub(crate) fn byte(&mut self) -> Result<u8> {
        self.ensure(1)?;
        let b = self.buf[self.pos];
        self.pos += 1;
        self.check()?;
        Ok(b)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0; N];
        self.exact(&mut out)?;
        Ok(out)
    }

    pub(crate) fn exact(&mut self, out: &mut [u8]) -> Result<()> {
        let mut done = 0;
        while done < out.len() {
            let n = self.some(&mut out[done..])?;
            if n == 0 {
                return Err(EARLY_END);
            }
            done += n;
        }
        Ok(())
    }

    /// Reads at least one byte, unless the data ends.
    pub(crate) fn some(&mut self, out: &mut [u8]) -> Result<usize> {
        if out.is_empty() || self.is_at_end()? {
            return Ok(0);
        }
        let n = out.len().min(self.end - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Reads bits, the lowest bit of each byte first.
pub(crate) struct BitReader<R> {
    pub(crate) input: Input<R>,
    pub(crate) bits: u64,
    pub(crate) count: u32,
}

impl<R: Read> BitReader<R> {
    pub(crate) fn new(src: R) -> Self {
        BitReader {
            input: Input::new(src),
            bits: 0,
            count: 0,
        }
    }

    /// Makes at least 56 bits available.
    #[inline(always)]
    pub(crate) fn refill(&mut self) -> Result<()> {
        self.input.ensure(8)?;
        let i = &mut self.input;
        let word = u64::from_le_bytes(i.buf[i.pos..i.pos + 8].try_into().expect("8 bytes"));
        self.bits |= word << self.count;
        i.pos += ((63 - self.count) >> 3) as usize;
        self.count |= 56;
        if i.pos > i.end {
            self.check_end()
        } else {
            Ok(())
        }
    }

    /// The bytes in `bits` are not consumed yet, so `pos` may be behind the end, but not they.
    #[cold]
    fn check_end(&self) -> Result<()> {
        let unread = (self.count >> 3) as usize;
        if self.input.pos - unread > self.input.end {
            Err(EARLY_END)
        } else {
            Ok(())
        }
    }

    fn give_back(&mut self) {
        self.input.pos -= (self.count >> 3) as usize;
        self.count &= 7;
        self.bits &= (1 << self.count) - 1;
    }

    #[inline(always)]
    pub(crate) fn consume(&mut self, n: u32) {
        self.bits >>= n;
        self.count -= n;
    }

    /// Reads up to 32 bits.
    pub(crate) fn take(&mut self, n: u32) -> Result<u32> {
        self.refill()?;
        let v = (self.bits & ((1 << n) - 1)) as u32;
        self.consume(n);
        Ok(v)
    }

    /// Skips to the next full byte, and returns the input there.
    pub(crate) fn align(&mut self) -> Result<&mut Input<R>> {
        self.give_back();
        self.bits = 0;
        self.count = 0;
        self.input.check()?;
        Ok(&mut self.input)
    }
}
