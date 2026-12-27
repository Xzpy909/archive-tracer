//! Tables to decode Huffman codes whose first bit is the highest one, as in bzip2 and RAR.

use crate::error::{Result, corrupt};

/// Codes up to this length are looked up directly.
const FAST_BITS: u32 = 10;

/// Decodes from the next 16 bits (or 20, for bzip2), without extra memory for long codes.
pub(crate) struct Huffman {
    /// Symbol and length, by the first `FAST_BITS` bits.
    fast: Box<[(u16, u8); 1 << FAST_BITS]>,
    /// The first code behind those of each length, moved to the top of 32 bits.
    ends: [u64; 22],
    /// What to add to a code of each length to get its place in `symbols`.
    offsets: [i32; 22],
    symbols: Vec<u16>,
    max_len: u32,
}

impl Huffman {
    /// Builds a table from the length of the code of each symbol, or 0 if it has none.
    ///
    /// Codes that no symbol has are accepted here, and only fail when they are used.
    pub(crate) fn new(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0u32; 22];
        for &l in lengths {
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        let mut h = Huffman {
            fast: Box::new([(0, 0); 1 << FAST_BITS]),
            ends: [0; 22],
            offsets: [0; 22],
            symbols: vec![0; counts.iter().sum::<u32>() as usize],
            max_len: 0,
        };
        let mut code = 0u64;
        let mut place = 0;
        let mut next = [0usize; 22];
        for len in 1..22 {
            code <<= 1;
            next[len] = place as usize;
            h.offsets[len] = place as i32 - code as i32;
            code += counts[len] as u64;
            place += counts[len];
            if code > 1 << len {
                return corrupt("impossible Huffman code");
            }
            h.ends[len] = code << (32 - len);
            if counts[len] > 0 {
                h.max_len = len as u32;
            }
        }
        for (symbol, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let l = l as usize;
                h.symbols[next[l]] = symbol as u16;
                if l as u32 <= FAST_BITS {
                    let code = next[l] as i32 - h.offsets[l];
                    let first = (code as usize) << (FAST_BITS as usize - l);
                    let n = 1 << (FAST_BITS as usize - l);
                    h.fast[first..first + n].fill((symbol as u16, l as u8));
                }
                next[l] += 1;
            }
        }
        Ok(h)
    }

    /// The symbol that the bits start with, and the length of its code.
    #[inline(always)]
    pub(crate) fn decode(&self, bits: u32) -> Result<(usize, u32)> {
        let (symbol, len) = self.fast[(bits >> (32 - FAST_BITS)) as usize];
        if len > 0 {
            Ok((symbol as usize, len as u32))
        } else {
            self.decode_long(bits)
        }
    }

    fn decode_long(&self, bits: u32) -> Result<(usize, u32)> {
        for len in FAST_BITS + 1..=self.max_len {
            if (bits as u64) < self.ends[len as usize] {
                let place = (bits >> (32 - len)) as i32 + self.offsets[len as usize];
                return Ok((self.symbols[place as usize] as usize, len));
            }
        }
        corrupt("impossible Huffman code")
    }
}

/// Reads bits, the highest bit of each byte first.
pub(crate) struct MsbReader<R> {
    pub(crate) input: super::input::Input<R>,
    /// The next bits, at the top.
    bits: u64,
    count: u32,
}

impl<R: std::io::Read> MsbReader<R> {
    pub(crate) fn new(input: super::input::Input<R>) -> Self {
        MsbReader {
            input,
            bits: 0,
            count: 0,
        }
    }

    /// Makes at least 56 bits available.
    #[inline(always)]
    pub(crate) fn refill(&mut self) -> Result<()> {
        self.input.ensure(8)?;
        let i = &mut self.input;
        let word = u64::from_be_bytes(i.buf[i.pos..i.pos + 8].try_into().expect("8 bytes"));
        self.bits |= word >> self.count;
        i.pos += ((63 - self.count) >> 3) as usize;
        self.count |= 56;
        // The bytes in `bits` are not consumed yet, so `pos` may be behind the end, but not they.
        if i.pos - (self.count >> 3) as usize > i.end {
            Err(crate::error::EARLY_END)
        } else {
            Ok(())
        }
    }

    /// The next 32 bits.
    #[inline(always)]
    pub(crate) fn peek(&self) -> u32 {
        (self.bits >> 32) as u32
    }

    #[inline(always)]
    pub(crate) fn consume(&mut self, n: u32) {
        self.bits <<= n;
        self.count -= n;
    }

    /// Takes up to 32 bits that are available already.
    #[inline(always)]
    pub(crate) fn bits(&mut self, n: u32) -> u32 {
        let v = ((self.bits >> 32) >> (32 - n)) as u32;
        self.consume(n);
        v
    }

    /// Reads up to 32 bits.
    pub(crate) fn take(&mut self, n: u32) -> Result<u32> {
        self.refill()?;
        Ok(self.bits(n))
    }

    #[inline(always)]
    pub(crate) fn symbol(&mut self, h: &Huffman) -> Result<usize> {
        let (symbol, len) = h.decode(self.peek())?;
        self.consume(len);
        Ok(symbol)
    }

    /// How many bits were consumed since the start.
    pub(crate) fn position(&self) -> u64 {
        self.input.consumed() * 8 - self.count as u64
    }

    /// Skips to the next full byte, and returns the input there.
    pub(crate) fn align(&mut self) -> Result<&mut super::input::Input<R>> {
        self.input.pos -= (self.count >> 3) as usize;
        self.bits = 0;
        self.count = 0;
        self.input.check()?;
        Ok(&mut self.input)
    }
}
