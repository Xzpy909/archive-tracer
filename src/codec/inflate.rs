//! Unpacks DEFLATE, and Deflate64.

use super::input::{BitReader, Input};
use super::window::{Decode, Window};
use crate::error::{EARLY_END, Result, corrupt};
use std::io::Read;

/// Entries of the decoding tables:
/// - bits 0 to 5: how many bits to consume, with the extra bits
/// - bits 6 to 9: how many of them are the code, or the size of the second table
/// - `SPECIAL`, together with one of `SUBTABLE`, `END` and `INVALID`
/// - bits 14 and up: the literal, the length, the distance less 1, or the place of the table
/// - `LITERAL`
type Entry = u32;
const SPECIAL: Entry = 1 << 10;
const SUBTABLE: Entry = 1 << 11;
const END: Entry = 1 << 12;
const INVALID: Entry = SPECIAL | 1 << 13;
const LITERAL: Entry = 1 << 31;

const LITLEN_BITS: u32 = 11;
const DIST_BITS: u32 = 8;

fn entry(value: u32, extra: u32) -> Entry {
    value << 14 | extra
}

fn extra_bits(bits: u64, e: Entry) -> usize {
    ((bits & ((1 << (e & 63)) - 1)) >> (e >> 6 & 15)) as usize
}

fn litlen_entry(symbol: usize, deflate64: bool) -> Entry {
    match symbol {
        0..=255 => entry(symbol as u32, 0) | LITERAL,
        256 => SPECIAL | END,
        257..=264 => entry(symbol as u32 - 254, 0),
        265..=284 => {
            let extra = (symbol as u32 - 261) / 4;
            entry(3 + ((4 + (symbol as u32 - 261) % 4) << extra), extra)
        }
        285 if deflate64 => entry(3, 16),
        285 => entry(258, 0),
        _ => INVALID,
    }
}

fn dist_entry(symbol: usize, deflate64: bool) -> Entry {
    match symbol {
        0..=3 => entry(symbol as u32, 0),
        4..=31 if symbol < 30 || deflate64 => {
            let extra = symbol as u32 / 2 - 1;
            entry((2 + symbol as u32 % 2) << extra, extra)
        }
        _ => INVALID,
    }
}

/// Fills a table for the given code lengths. The first `1 << bits` entries are for the first
/// bits, and point to further tables for longer codes.
fn build(
    table: &mut Vec<Entry>,
    bits: u32,
    lengths: &[u8],
    entry: impl Fn(usize) -> Entry,
) -> Result<()> {
    let mut counts = [0u32; 16];
    for &l in lengths {
        counts[l as usize] += 1;
    }
    let used = lengths.len() as u32 - counts[0];
    counts[0] = 0;
    let mut next = [0u32; 16];
    let mut code = 0;
    for len in 1..16 {
        code = (code + counts[len - 1]) << 1;
        next[len] = code;
        if code + counts[len] > 1 << len {
            return corrupt("impossible Huffman code");
        }
    }
    // A code with holes is only allowed if there is at most one symbol.
    if code + counts[15] != 1 << 15 && used > 1 {
        return corrupt("incomplete Huffman code");
    }

    table.clear();
    table.resize(1 << bits, INVALID | bits);
    let first_mask = (1u32 << bits) - 1;
    let codes = |mut next: [u32; 16]| {
        lengths
            .iter()
            .enumerate()
            .filter(|(_, l)| **l > 0)
            .map(move |(symbol, &len)| {
                let code = next[len as usize];
                next[len as usize] += 1;
                (symbol, len as u32, code.reverse_bits() >> (32 - len as u32))
            })
    };
    // First find out how large the further tables must be.
    let mut sub_bits = [0u8; 1 << LITLEN_BITS];
    for (_, len, code) in codes(next) {
        if len > bits {
            let s = &mut sub_bits[(code & first_mask) as usize];
            *s = (*s).max((len - bits) as u8);
        }
    }
    for i in 0..1usize << bits {
        if sub_bits[i] > 0 {
            let start = table.len();
            let sub = sub_bits[i] as u32;
            table[i] = SPECIAL | SUBTABLE | (start as u32) << 14 | sub << 6 | bits;
            table.resize(start + (1 << sub), INVALID | sub);
        }
    }
    for (symbol, len, code) in codes(next) {
        let e = entry(symbol);
        let with_len = |len: u32| e + len + (len << 6);
        if len <= bits {
            for i in (code as usize..1 << bits).step_by(1 << len) {
                table[i] = with_len(len);
            }
        } else {
            let sub = table[(code & first_mask) as usize];
            let start = (sub >> 14) as usize;
            let end = start + (1 << (sub >> 6 & 15));
            for i in (start + (code >> bits) as usize..end).step_by(1 << (len - bits)) {
                table[i] = with_len(len - bits);
            }
        }
    }
    Ok(())
}

enum State {
    Header,
    Stored(usize),
    Codes,
    Done,
}

/// The decoder of a DEFLATE stream.
pub(crate) struct Inflate<R> {
    bits: BitReader<R>,
    state: State,
    last: bool,
    deflate64: bool,
    litlen: Vec<Entry>,
    dist: Vec<Entry>,
}

impl<R: Read> Inflate<R> {
    pub(crate) fn new(src: R, deflate64: bool) -> Self {
        Inflate {
            bits: BitReader::new(src),
            state: State::Header,
            last: false,
            deflate64,
            litlen: Vec::new(),
            dist: Vec::new(),
        }
    }

    pub(crate) fn window() -> Result<Window> {
        // Both kinds fit in this, and a larger window saves going around it all the time.
        Window::new(1 << 18, u64::MAX)
    }

    /// Prepares for the next stream in the same input.
    pub(crate) fn restart(&mut self) {
        self.state = State::Header;
        self.last = false;
    }

    /// The input behind the end of the stream.
    pub(crate) fn input(&mut self) -> Result<&mut Input<R>> {
        self.bits.align()
    }

    fn header(&mut self) -> Result<()> {
        self.last = self.bits.take(1)? == 1;
        match self.bits.take(2)? {
            0 => {
                let [a, b, c, d] = self.bits.align()?.array()?;
                let len = u16::from_le_bytes([a, b]);
                if len != !u16::from_le_bytes([c, d]) {
                    return corrupt("wrong length of a stored block");
                }
                self.state = State::Stored(len as usize);
            }
            1 => {
                let mut l = [8; 288];
                l[144..256].fill(9);
                l[256..280].fill(7);
                self.tables(&l, &[5; 32])?;
            }
            2 => self.dynamic()?,
            _ => return corrupt("unknown kind of block"),
        }
        Ok(())
    }

    fn tables(&mut self, litlen: &[u8], dist: &[u8]) -> Result<()> {
        let d64 = self.deflate64;
        build(&mut self.litlen, LITLEN_BITS, litlen, |s| {
            litlen_entry(s, d64)
        })?;
        build(&mut self.dist, DIST_BITS, dist, |s| dist_entry(s, d64))?;
        self.state = State::Codes;
        Ok(())
    }

    fn dynamic(&mut self) -> Result<()> {
        const ORDER: [usize; 19] = [
            16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
        ];
        let litlens = self.bits.take(5)? as usize + 257;
        let dists = self.bits.take(5)? as usize + 1;
        let n = self.bits.take(4)? as usize + 4;
        let mut lengths = [0u8; 19];
        for &i in &ORDER[..n] {
            lengths[i] = self.bits.take(3)? as u8;
        }
        // Use the space of the distance table for this one.
        build(&mut self.dist, 7, &lengths, |s| entry(s as u32, 0))?;
        let mut all = [0u8; 288 + 32];
        let total = litlens + dists;
        let mut i = 0;
        while i < total {
            self.bits.refill()?;
            let e = self.dist[(self.bits.bits & 127) as usize];
            if e & SPECIAL != 0 {
                return corrupt("impossible Huffman code");
            }
            self.bits.consume(e & 63);
            let (value, repeat) = match e >> 14 {
                16 if i == 0 => return corrupt("nothing to repeat"),
                16 => (all[i - 1], 3 + self.bits.take(2)?),
                17 => (0, 3 + self.bits.take(3)?),
                18 => (0, 11 + self.bits.take(7)?),
                len => (len as u8, 1),
            };
            let end = i + repeat as usize;
            if end > total {
                return corrupt("too many code lengths");
            }
            all[i..end].fill(value);
            i = end;
        }
        if all[256] == 0 {
            return corrupt("a block without an end");
        }
        let (litlen, dist) = all[..total].split_at(litlens);
        self.tables(litlen, dist)
    }

    /// Decodes a block as far as possible. Returns whether it ended.
    fn codes(&mut self, w: &mut Window) -> Result<bool> {
        let b = &mut self.bits;
        let litlen: &[Entry; 1 << LITLEN_BITS] =
            self.litlen.first_chunk().expect("the table has this size");
        let dist: &[Entry; 1 << DIST_BITS] =
            self.dist.first_chunk().expect("the table has this size");
        while !w.is_full() {
            b.refill()?;
            let mut e = litlen[b.bits as usize % litlen.len()];
            if e & LITERAL != 0 {
                // There are enough bits for up to four literals in the first table.
                b.consume(e & 63);
                w.put((e >> 14) as u8);
                for _ in 0..3 {
                    e = litlen[b.bits as usize % litlen.len()];
                    if e & LITERAL == 0 || w.is_full() {
                        break;
                    }
                    b.consume(e & 63);
                    w.put((e >> 14) as u8);
                }
                if e & LITERAL != 0 || w.is_full() {
                    continue;
                }
                b.refill()?;
            }
            if e & SPECIAL != 0 {
                if e & SUBTABLE != 0 {
                    b.consume(e & 63);
                    let sub = b.bits as usize & ((1 << (e >> 6 & 15)) - 1);
                    e = self.litlen[(e >> 14) as usize + sub];
                    if e & LITERAL != 0 {
                        b.consume(e & 63);
                        w.put((e >> 14) as u8);
                        continue;
                    }
                }
                if e & END != 0 {
                    b.consume(e & 63);
                    return Ok(true);
                }
                if e & SPECIAL != 0 {
                    return corrupt("impossible Huffman code");
                }
            }
            let len = (e >> 14) as usize + extra_bits(b.bits, e);
            b.consume(e & 63);
            if self.deflate64 {
                b.refill()?;
            }
            let mut d = dist[b.bits as usize % dist.len()];
            if d & SPECIAL != 0 {
                if d & SUBTABLE != 0 {
                    b.consume(d & 63);
                    let sub = b.bits as usize & ((1 << (d >> 6 & 15)) - 1);
                    d = self.dist[(d >> 14) as usize + sub];
                }
                if d & SPECIAL != 0 {
                    return corrupt("impossible Huffman code");
                }
            }
            let distance = (d >> 14) as usize + 1 + extra_bits(b.bits, d);
            b.consume(d & 63);
            w.copy(distance, len)?;
        }
        Ok(false)
    }
}

impl<R: Read> Decode for Inflate<R> {
    fn decode(&mut self, w: &mut Window) -> Result<bool> {
        while !w.is_full() {
            let block_ended = match self.state {
                State::Header => {
                    self.header()?;
                    false
                }
                State::Stored(0) => true,
                State::Stored(left) => {
                    let n = left.min(w.limit - w.pos);
                    let n = self.bits.input.some(&mut w.buf[w.pos..w.pos + n])?;
                    if n == 0 {
                        return Err(EARLY_END);
                    }
                    w.pos += n;
                    self.state = State::Stored(left - n);
                    false
                }
                State::Codes => self.codes(w)?,
                State::Done => return Ok(true),
            };
            if block_ended {
                self.state = if self.last {
                    State::Done
                } else {
                    State::Header
                };
            }
        }
        Ok(false)
    }
}
