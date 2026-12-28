//! Unpacks bzip2, which is also inside of some ZIP and 7z archives.

use super::huffman::{Huffman, MsbReader};
use super::input::Input;
use crate::error::{Error, Result, corrupt};
use std::io::{self, Read};

const fn crc_table() -> [u32; 256] {
    let mut t = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            c = (c << 1) ^ (0x04C1_1DB7 & (c >> 31).wrapping_neg());
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
/// The start of a file, without the digit for the size of the blocks.
pub(crate) const MAGIC: [u8; 3] = *b"BZh";
/// Follows after the digit, unless the file is empty.
pub(crate) const BLOCK: [u8; 6] = [0x31, 0x41, 0x59, 0x26, 0x53, 0x59];
/// Follows after the last block.
pub(crate) const END: [u8; 6] = [0x17, 0x72, 0x45, 0x38, 0x50, 0x90];

static CRC: [u32; 256] = crc_table();

/// Reads what a bzip2 stream, or several of them in a row, contain.
pub(crate) struct Bzip2<R> {
    bits: MsbReader<R>,
    /// 0 between streams.
    max_block: usize,
    first: bool,
    done: bool,
    /// The symbols of the block in the low 8 bits, and links to the next one above.
    block: Vec<u32>,
    next: u32,
    left: usize,
    last: Option<u8>,
    run: u32,
    repeat: u32,
    crc: u32,
    block_crc: u32,
    stream_crc: u32,
}

impl<R: Read> Bzip2<R> {
    pub(crate) fn new(src: R) -> Self {
        Bzip2 {
            bits: MsbReader::new(Input::new(src)),
            max_block: 0,
            first: true,
            done: false,
            block: Vec::new(),
            next: 0,
            left: 0,
            last: None,
            run: 0,
            repeat: 0,
            crc: !0,
            block_crc: 0,
            stream_crc: 0,
        }
    }

    /// Reads headers up to the next block. Sets `done` if there is none.
    fn next_block(&mut self) -> Result<()> {
        loop {
            if self.max_block == 0 {
                let input = self.bits.align()?;
                if !self.first && input.is_at_end()? {
                    self.done = true;
                    return Ok(());
                }
                input.ensure(4)?;
                let [b'B', b'Z', b'h', level @ b'1'..=b'9'] = input.buf[input.pos..input.pos + 4]
                else {
                    // Something else can follow, which is not of any use. But if there is another
                    // stream in it, the data before that is damaged.
                    if self.first || input.rest_has(&BLOCK)? {
                        return corrupt("not a bzip2 stream");
                    }
                    self.done = true;
                    return Ok(());
                };
                input.pos += 4;
                self.first = false;
                self.max_block = (level - b'0') as usize * 100_000;
                self.stream_crc = 0;
            }
            let magic = (self.bits.take(24)?, self.bits.take(24)?);
            let crc = self.bits.take(32)?;
            match magic {
                (0x314159, 0x265359) => {
                    self.block_crc = crc;
                    self.stream_crc = self.stream_crc.rotate_left(1) ^ crc;
                    return self.read_block();
                }
                (0x177245, 0x385090) => {
                    if crc != self.stream_crc {
                        return Err(Error::Checksum);
                    }
                    self.max_block = 0;
                }
                _ => return corrupt("not a bzip2 block"),
            }
        }
    }

    fn read_block(&mut self) -> Result<()> {
        let b = &mut self.bits;
        if b.take(1)? == 1 {
            return Err(Error::Unsupported("randomized bzip2 blocks".into()));
        }
        let start = b.take(24)? as usize;
        let groups = b.take(16)?;
        let mut recent = Vec::with_capacity(256);
        for g in 0..16 {
            if groups >> (15 - g) & 1 == 1 {
                let used = b.take(16)?;
                recent.extend(
                    (0..16)
                        .filter(|i| used >> (15 - i) & 1 == 1)
                        .map(|i| (g * 16 + i) as u8),
                );
            }
        }
        if recent.is_empty() {
            return corrupt("a bzip2 block without symbols");
        }
        let symbols = recent.len() + 2;
        let tables = b.take(3)? as usize;
        let selectors = b.take(15)? as usize;
        if !(2..=6).contains(&tables) || selectors == 0 {
            return corrupt("wrong number of bzip2 tables");
        }
        let mut order = [0u8, 1, 2, 3, 4, 5];
        let mut chosen = Vec::with_capacity(selectors);
        for _ in 0..selectors {
            let mut i = 0;
            while b.take(1)? == 1 {
                i += 1;
                if i >= tables {
                    return corrupt("impossible bzip2 table");
                }
            }
            order[..=i].rotate_right(1);
            chosen.push(order[0]);
        }
        let mut codes = Vec::with_capacity(tables);
        for _ in 0..tables {
            let mut lengths = [0u8; 258];
            let mut len = b.take(5)?;
            for l in &mut lengths[..symbols] {
                loop {
                    if !(1..=20).contains(&len) {
                        return corrupt("impossible Huffman code");
                    }
                    match b.take(1)? {
                        0 => break,
                        _ if b.take(1)? == 0 => len += 1,
                        _ => len -= 1,
                    }
                }
                *l = len as u8;
            }
            codes.push(Huffman::new(&lengths[..symbols])?);
        }

        let mut counts = [0u32; 256];
        self.block.clear();
        self.block.reserve(self.max_block);
        let (mut run, mut run_bit) = (0usize, 0);
        let mut ended = false;
        'groups: for &c in &chosen {
            let code = &codes[c as usize];
            for i in 0..50 {
                if i % 2 == 0 {
                    b.refill()?;
                }
                let s = b.symbol(code)?;
                if s < 2 {
                    if run_bit > 20 {
                        return corrupt("a bzip2 block is too long");
                    }
                    run += (s + 1) << run_bit;
                    run_bit += 1;
                    continue;
                }
                if run > 0 {
                    let x = recent[0];
                    if run > self.max_block - self.block.len() {
                        return corrupt("a bzip2 block is too long");
                    }
                    counts[x as usize] += run as u32;
                    self.block.resize(self.block.len() + run, x as u32);
                    (run, run_bit) = (0, 0);
                }
                if s == symbols - 1 {
                    ended = true;
                    break 'groups;
                }
                if self.block.len() == self.max_block {
                    return corrupt("a bzip2 block is too long");
                }
                recent[..s].rotate_right(1);
                let x = recent[0];
                counts[x as usize] += 1;
                self.block.push(x as u32);
            }
        }
        if !ended {
            return corrupt("a bzip2 block without an end");
        }
        if start >= self.block.len() {
            return corrupt("a bzip2 block starts outside of itself");
        }
        let mut sum = 0;
        for c in &mut counts {
            sum += std::mem::replace(c, sum);
        }
        for i in 0..self.block.len() {
            let c = &mut counts[(self.block[i] & 255) as usize];
            self.block[*c as usize] |= (i as u32) << 8;
            *c += 1;
        }
        self.next = self.block[start] >> 8;
        self.left = self.block.len();
        self.last = None;
        self.run = 0;
        self.crc = !0;
        Ok(())
    }
}

impl<R: Read> Read for Bzip2<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        while n < out.len() && !self.done {
            if self.repeat > 0 {
                let x = self.last.unwrap_or(0);
                let now = (self.repeat as usize).min(out.len() - n);
                out[n..n + now].fill(x);
                for _ in 0..now {
                    self.crc = (self.crc << 8) ^ CRC[((self.crc >> 24) as u8 ^ x) as usize];
                }
                self.repeat -= now as u32;
                n += now;
                continue;
            }
            if self.left == 0 {
                if n > 0 {
                    // The next block could be damaged, and this must not be lost then.
                    break;
                }
                if self.max_block != 0 && !self.crc != self.block_crc {
                    return Err(Error::Checksum.into());
                }
                self.next_block()?;
                continue;
            }
            let e = self.block[self.next as usize];
            let x = e as u8;
            self.next = e >> 8;
            self.left -= 1;
            if self.run == 4 {
                // After four equal bytes, the next one says how many more there are.
                self.repeat = x as u32;
                self.run = 0;
                continue;
            }
            self.run = if self.last == Some(x) {
                self.run + 1
            } else {
                1
            };
            if self.run == 1 {
                self.last = Some(x);
            }
            self.crc = (self.crc << 8) ^ CRC[((self.crc >> 24) as u8 ^ x) as usize];
            out[n] = x;
            n += 1;
        }
        Ok(n)
    }
}
