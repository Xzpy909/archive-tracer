//! Unpacks LZMA and LZMA2.

use super::input::Input;
use super::window::{Decode, Window};
use crate::error::{EARLY_END, Result, corrupt, unsupported};
use std::io::Read;

const HALF: u16 = 1 << 10;
/// More than one symbol can take: at most 22 bits with a probability, and 30 without.
const MAX_SYMBOL: usize = 32;

#[derive(Clone)]
struct LenProbs {
    choice: [u16; 2],
    low: [[u16; 8]; 16],
    mid: [[u16; 8]; 16],
    high: [u16; 256],
}

impl LenProbs {
    fn new() -> Self {
        LenProbs {
            choice: [HALF; 2],
            low: [[HALF; 8]; 16],
            mid: [[HALF; 8]; 16],
            high: [HALF; 256],
        }
    }
}

/// The probabilities, apart from those of the literals.
#[derive(Clone)]
struct Probs {
    is_match: [[u16; 16]; 12],
    is_rep: [u16; 12],
    is_rep0: [u16; 12],
    is_rep0_long: [[u16; 16]; 12],
    is_rep1: [u16; 12],
    is_rep2: [u16; 12],
    dist_slot: [[u16; 64]; 4],
    /// The trees for the slots 4 to 13, each behind the last. A tree does not use its entry 0.
    dist_special: [u16; 128],
    dist_align: [u16; 16],
    len: LenProbs,
    rep_len: LenProbs,
}

impl Probs {
    fn new() -> Self {
        Probs {
            is_match: [[HALF; 16]; 12],
            is_rep: [HALF; 12],
            is_rep0: [HALF; 12],
            is_rep0_long: [[HALF; 16]; 12],
            is_rep1: [HALF; 12],
            is_rep2: [HALF; 12],
            dist_slot: [[HALF; 64]; 4],
            dist_special: [HALF; 128],
            dist_align: [HALF; 16],
            len: LenProbs::new(),
            rep_len: LenProbs::new(),
        }
    }
}

/// The range decoder. It works on a slice that always has enough bytes for a symbol.
struct Range<'a> {
    range: u32,
    code: u32,
    buf: &'a [u8],
    pos: usize,
}

impl Range<'_> {
    #[inline(always)]
    fn normalize(&mut self) {
        if self.range < 1 << 24 {
            self.range <<= 8;
            self.code = self.code << 8 | self.buf[self.pos] as u32;
            self.pos += 1;
        }
    }

    /// For bits that are easy to predict for the processor, or that need different code after.
    #[inline(always)]
    fn bit(&mut self, prob: &mut u16) -> bool {
        self.normalize();
        let bound = (self.range >> 11) * *prob as u32;
        if self.code < bound {
            self.range = bound;
            *prob += (2048 - *prob) >> 5;
            false
        } else {
            self.range -= bound;
            self.code -= bound;
            *prob -= *prob >> 5;
            true
        }
    }

    /// Decodes a bit without a branch, and returns `symbol * 2 + bit`.
    #[inline(always)]
    fn tree_bit(&mut self, prob: &mut u16, symbol: usize) -> usize {
        self.normalize();
        let p = *prob as u32;
        let bound = (self.range >> 11) * p;
        // All ones if the bit is 0.
        let zero = ((self.code < bound) as u32).wrapping_neg();
        self.range = (bound & zero) | ((self.range - bound) & !zero);
        self.code -= bound & !zero;
        let up = p + ((2048 - p) >> 5);
        let down = p - (p >> 5);
        *prob = ((up & zero) | (down & !zero)) as u16;
        symbol * 2 + (zero.wrapping_add(1)) as usize
    }

    #[inline(always)]
    fn tree<const N: usize>(&mut self, probs: &mut [u16; N]) -> usize {
        let mut s = 1;
        while s < N {
            s = self.tree_bit(&mut probs[s], s);
        }
        s - N
    }

    #[inline(always)]
    fn len(&mut self, p: &mut LenProbs, pos_state: usize) -> usize {
        if !self.bit(&mut p.choice[0]) {
            2 + self.tree(&mut p.low[pos_state])
        } else if !self.bit(&mut p.choice[1]) {
            10 + self.tree(&mut p.mid[pos_state])
        } else {
            18 + self.tree(&mut p.high)
        }
    }

    #[inline(always)]
    fn direct(&mut self, n: u32) -> u32 {
        let mut v = 0;
        for _ in 0..n {
            self.normalize();
            self.range >>= 1;
            let below = self.code.wrapping_sub(self.range) >> 31;
            // `code` is less than `range` here, so the difference has bit 31 only if negative.
            self.code -= self.range & below.wrapping_sub(1);
            v = v << 1 | (below ^ 1);
        }
        v
    }
}

/// The settings `lc`, `lp` and `pb`, as they are stored in one byte.
#[derive(Clone, Copy)]
pub(crate) struct Properties {
    lc: u32,
    lp: u32,
    pb: u32,
}

impl Properties {
    pub(crate) fn from_byte(b: u8) -> Result<Self> {
        if b >= 225 {
            return corrupt("wrong LZMA properties");
        }
        let b = b as u32;
        Ok(Properties {
            lc: b % 9,
            lp: b / 9 % 5,
            pb: b / 45,
        })
    }
}

/// Everything about an LZMA stream except for its input and output.
struct Lzma {
    probs: Box<Probs>,
    literal: Vec<[u16; 0x300]>,
    lc: u32,
    lp_mask: usize,
    pb_mask: usize,
    state: usize,
    reps: [u32; 4],
    range: u32,
    code: u32,
    /// How many bytes were unpacked since the last reset, for the position dependent part.
    position: usize,
}

impl Lzma {
    fn new(p: Properties) -> Self {
        let mut l = Lzma {
            probs: Box::new(Probs::new()),
            literal: Vec::new(),
            lc: 0,
            lp_mask: 0,
            pb_mask: 0,
            state: 0,
            reps: [0; 4],
            range: 0,
            code: 0,
            position: 0,
        };
        l.reset(p);
        l
    }

    fn reset(&mut self, p: Properties) {
        *self.probs = Probs::new();
        self.literal.clear();
        self.literal.resize(1 << (p.lc + p.lp), [HALF; 0x300]);
        self.lc = p.lc;
        self.lp_mask = (1 << p.lp) - 1;
        self.pb_mask = (1 << p.pb) - 1;
        self.state = 0;
        self.reps = [0; 4];
    }

    fn start<R: Read>(&mut self, input: &mut Input<R>) -> Result<()> {
        let [first, code @ ..] = input.array::<5>()?;
        if first != 0 {
            return corrupt("wrong start of LZMA data");
        }
        self.range = !0;
        self.code = u32::from_be_bytes(code);
        Ok(())
    }

    /// Decodes until the window is full. Returns true if the marker for the end came.
    fn decode<R: Read>(&mut self, input: &mut Input<R>, w: &mut Window) -> Result<bool> {
        let p = &mut *self.probs;
        let literal = &mut self.literal[..];
        let (lc, lp_mask, pb_mask) = (self.lc, self.lp_mask, self.pb_mask);
        let mut state = self.state;
        let mut reps = self.reps;
        // Difference between the position in the window and that in the stream.
        let offset = self.position.wrapping_sub(w.pos);
        let (mut range, mut code) = (self.range, self.code);
        let mut ended = false;

        while !w.is_full() && !ended {
            input.ensure(MAX_SYMBOL)?;
            // Go on while there are enough bytes left for another symbol.
            let last = input.end.saturating_sub(MAX_SYMBOL).max(input.pos);
            let mut rc = Range {
                range,
                code,
                buf: &input.buf,
                pos: input.pos,
            };
            loop {
                let position = w.pos.wrapping_add(offset);
                let pos_state = position & pb_mask;
                debug_assert!(state < 12 && pos_state < 16);
                let (st, ps) = (state % 12, pos_state % 16);
                if !rc.bit(&mut p.is_match[st][ps]) {
                    let previous = w.back(1) as usize;
                    let context = ((position & lp_mask) << lc) + (previous >> (8 - lc));
                    let probs = &mut literal[context];
                    let mut s = 1usize;
                    if state >= 7 {
                        // The byte that a match would give is not this one, and tells something
                        // about it until the first different bit.
                        let mut matched = (w.back(reps[0] as usize + 1) as usize) << 1;
                        let mut offs = 0x100;
                        while s < 0x100 {
                            let match_bit = matched & offs;
                            s = rc.tree_bit(&mut probs[(offs + match_bit + s) & 0x3FF], s);
                            // Stays 0x100 as long as the bits are equal.
                            offs &= if s & 1 == 1 { match_bit } else { !match_bit };
                            matched <<= 1;
                        }
                    } else {
                        while s < 0x100 {
                            s = rc.tree_bit(&mut probs[s], s);
                        }
                    }
                    w.put(s as u8);
                    state = match state {
                        0..=3 => 0,
                        4..=9 => state - 3,
                        _ => state - 6,
                    };
                } else {
                    let len;
                    if !rc.bit(&mut p.is_rep[st]) {
                        len = rc.len(&mut p.len, ps);
                        state = if state < 7 { 7 } else { 10 };
                        let slot = rc.tree(&mut p.dist_slot[(len - 2).min(3)]) as u32;
                        let mut dist = slot;
                        if slot >= 4 {
                            let extra = slot / 2 - 1;
                            dist = (2 | slot & 1) << extra;
                            if slot < 14 {
                                // The trees start at 0, 2, 4, 8, 12, 20, 28, 44, 60 and 92, less
                                // the entries 0 that they do not have.
                                let base = (dist - slot) as usize;
                                let mut m = 1usize;
                                for i in 0..extra {
                                    m = rc.tree_bit(&mut p.dist_special[(base + m) & 127], m);
                                    dist += ((m & 1) as u32) << i;
                                }
                            } else {
                                dist += rc.direct(extra - 4) << 4;
                                let mut m = 1usize;
                                for i in 0..4 {
                                    m = rc.tree_bit(&mut p.dist_align[m & 15], m);
                                    dist = dist.wrapping_add(((m & 1) as u32) << i);
                                }
                                if dist == u32::MAX {
                                    ended = true;
                                    rc.normalize();
                                    break;
                                }
                            }
                        }
                        reps = [dist, reps[0], reps[1], reps[2]];
                    } else {
                        if !rc.bit(&mut p.is_rep0[st]) {
                            if !rc.bit(&mut p.is_rep0_long[st][ps]) {
                                state = if state < 7 { 9 } else { 11 };
                                w.copy(reps[0] as usize + 1, 1)?;
                                if w.is_full() || rc.pos > last {
                                    break;
                                }
                                continue;
                            }
                        } else if !rc.bit(&mut p.is_rep1[st]) {
                            reps.swap(0, 1);
                        } else if !rc.bit(&mut p.is_rep2[st]) {
                            reps[..3].rotate_right(1);
                        } else {
                            reps.rotate_right(1);
                        }
                        len = rc.len(&mut p.rep_len, ps);
                        state = if state < 7 { 8 } else { 11 };
                    }
                    w.copy(reps[0] as usize + 1, len)?;
                }
                if w.is_full() || rc.pos > last {
                    break;
                }
            }
            (range, code) = (rc.range, rc.code);
            input.pos = rc.pos;
            input.check()?;
        }
        self.position = w.pos.wrapping_add(offset);
        self.state = state;
        self.reps = reps;
        (self.range, self.code) = (range, code);
        Ok(ended)
    }

    /// The last byte can be read late. After it, `code` is 0 if all is well.
    fn finish<R: Read>(&mut self, input: &mut Input<R>) -> Result<()> {
        if self.range < 1 << 24 {
            self.range <<= 8;
            self.code = self.code << 8 | input.byte()? as u32;
        }
        if self.code == 0 {
            Ok(())
        } else {
            corrupt("wrong end of LZMA data")
        }
    }
}

/// An LZMA stream as in ZIP and 7z, without a header.
pub(crate) struct LzmaDecoder<R> {
    input: Input<R>,
    lzma: Lzma,
    /// How many bytes are still to come, if that is known.
    left: Option<u64>,
    started: bool,
}

impl<R: Read> LzmaDecoder<R> {
    pub(crate) fn new(src: R, properties: Properties, size: Option<u64>) -> Self {
        LzmaDecoder {
            input: Input::new(src),
            lzma: Lzma::new(properties),
            left: size,
            started: false,
        }
    }
}

impl<R: Read> Decode for LzmaDecoder<R> {
    fn decode(&mut self, w: &mut Window) -> Result<bool> {
        if !self.started {
            self.lzma.start(&mut self.input)?;
            self.started = true;
        }
        let carried = w.take_carried();
        self.lzma.position = self.lzma.position.wrapping_add(carried);
        let start = w.pos;
        if let Some(left) = &mut self.left {
            // The match was allowed to be too long, but nothing behind the end is wanted.
            if carried as u64 > *left {
                return corrupt("more LZMA data than expected");
            }
            *left -= carried as u64;
        }
        if let Some(left) = self.left {
            w.limit = w
                .limit
                .min(start.saturating_add(usize::try_from(left).unwrap_or(usize::MAX)));
        }
        let ended = self.lzma.decode(&mut self.input, w)?;
        if let Some(left) = &mut self.left {
            *left -= (w.pos - start) as u64;
            if ended && *left > 0 {
                return Err(EARLY_END);
            }
            // The marker for the end may still come, but there is no need for it.
            return Ok(*left == 0);
        }
        Ok(ended)
    }
}

enum Chunk {
    Control,
    Lzma { unpacked: usize, end: u64 },
    Stored(usize),
}

/// An LZMA2 stream.
pub(crate) struct Lzma2Decoder<R> {
    input: Input<R>,
    lzma: Lzma,
    chunk: Chunk,
    needs_dictionary: bool,
    needs_properties: bool,
    needs_state: bool,
    properties: Properties,
    done: bool,
}

impl<R: Read> Lzma2Decoder<R> {
    pub(crate) fn new(input: Input<R>) -> Self {
        let properties = Properties {
            lc: 0,
            lp: 0,
            pb: 0,
        };
        Lzma2Decoder {
            input,
            lzma: Lzma::new(properties),
            chunk: Chunk::Control,
            needs_dictionary: true,
            needs_properties: true,
            needs_state: true,
            properties,
            done: false,
        }
    }

    /// The largest distance, from the byte that stores it.
    pub(crate) fn dictionary_size(b: u8) -> Result<u64> {
        match b {
            0..40 => Ok((2 | b as u64 & 1) << (b / 2 + 11)),
            40 => Ok(u32::MAX as u64),
            _ => unsupported("an LZMA2 dictionary of more than 4 GiB"),
        }
    }

    pub(crate) fn into_input(self) -> Input<R> {
        self.input
    }

    /// Reads the start of a chunk. Returns whether the window must start again before it.
    fn control(&mut self, w: &mut Window) -> Result<bool> {
        let control = self.input.byte()?;
        if control == 0 {
            self.done = true;
            return Ok(false);
        }
        let mut restart = false;
        if control == 1 || control >= 0xE0 {
            // Data from before this must not be used any more.
            restart = w.restart();
            self.lzma.position = 0;
            self.needs_dictionary = false;
        } else if self.needs_dictionary {
            return corrupt("LZMA2 data without a start");
        }
        if control < 0x80 {
            if control > 2 {
                return corrupt("unknown kind of LZMA2 data");
            }
            self.chunk = Chunk::Stored(u16::from_be_bytes(self.input.array()?) as usize + 1);
            return Ok(restart);
        }
        let [a, b, c, d] = self.input.array()?;
        let unpacked = ((control as usize & 31) << 16 | (a as usize) << 8 | b as usize) + 1;
        let packed = ((c as u64) << 8 | d as u64) + 1;
        let end = self.input.consumed() + packed + (control >= 0xC0) as u64;
        if control >= 0xC0 {
            self.properties = Properties::from_byte(self.input.byte()?)?;
            if self.properties.lc + self.properties.lp > 4 {
                return corrupt("wrong LZMA properties");
            }
            self.needs_properties = false;
        } else if self.needs_properties {
            return corrupt("LZMA2 data without properties");
        }
        if control >= 0xA0 {
            self.lzma.reset(self.properties);
            self.needs_state = false;
        } else if self.needs_state {
            return corrupt("LZMA2 data without a state");
        }
        self.lzma.start(&mut self.input)?;
        self.chunk = Chunk::Lzma { unpacked, end };
        Ok(restart)
    }
}

impl<R: Read> Decode for Lzma2Decoder<R> {
    fn decode(&mut self, w: &mut Window) -> Result<bool> {
        let full = w.limit;
        let carried = w.take_carried();
        if let Chunk::Lzma { unpacked, .. } = &mut self.chunk {
            // A match that is longer than its chunk is found out at the end of the chunk.
            *unpacked -= carried;
            self.lzma.position = self.lzma.position.wrapping_add(carried);
        }
        while w.pos < full && !self.done {
            match self.chunk {
                Chunk::Control => {
                    if self.control(w)? {
                        return Ok(false);
                    }
                }
                Chunk::Stored(left) => {
                    let n = left.min(full - w.pos);
                    let n = self.input.some(&mut w.buf[w.pos..w.pos + n])?;
                    if n == 0 {
                        return Err(EARLY_END);
                    }
                    w.pos += n;
                    self.lzma.position = self.lzma.position.wrapping_add(n);
                    self.chunk = if n < left {
                        Chunk::Stored(left - n)
                    } else {
                        Chunk::Control
                    };
                }
                Chunk::Lzma { unpacked, end } => {
                    let start = w.pos;
                    w.limit = full.min(start + unpacked);
                    let ended = self.lzma.decode(&mut self.input, w)?;
                    let left = unpacked - (w.pos - start);
                    w.limit = full;
                    if ended {
                        return corrupt("wrong end of LZMA data");
                    }
                    self.chunk = Chunk::Lzma {
                        unpacked: left,
                        end,
                    };
                    if left == 0 {
                        self.lzma.finish(&mut self.input)?;
                        if self.input.consumed() != end || w.has_pending() {
                            return corrupt("wrong size of LZMA2 data");
                        }
                        self.chunk = Chunk::Control;
                    }
                }
            }
        }
        Ok(self.done)
    }
}
