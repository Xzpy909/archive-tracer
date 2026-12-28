//! Unpacks Zstandard, as RFC 8878 describes it.

use super::input::Input;
use super::window::{Decode, Decoded, Window};
use crate::checksum::Xxh64;
use crate::error::{EARLY_END, Error, Result, corrupt, unsupported};
use std::io::{self, Read};

pub(crate) const MAGIC: [u8; 4] = 0xFD2F_B528u32.to_le_bytes();
/// The unpacked data of a block is never longer than this.
const MAX_BLOCK: usize = 1 << 17;
/// How many bytes are in front of a block, so that reading backwards can go a bit too far.
const FRONT: usize = 16;
const MAX_CODE: u32 = 11;

/// The size of what follows, if this is the start of a frame that only other programs need.
pub(crate) fn skippable(h: [u8; 8]) -> Option<u32> {
    let is_one = h[0] & 0xF0 == 0x50 && h[1..4] == [0x2A, 0x4D, 0x18];
    is_one.then(|| u32::from_le_bytes([h[4], h[5], h[6], h[7]]))
}

/// The next 57 bits before the bit `at`, or more, in the highest bits. All bits are written from
/// the first byte on and read from the last one back.
#[inline(always)]
fn before(data: &[u8], at: usize) -> u64 {
    let end = at.div_ceil(8);
    let word = u64::from_le_bytes(data[end - 8..end].try_into().expect("8 bytes"));
    word << (8 * end - at)
}

/// The highest `n` bits, up to 63.
#[inline(always)]
fn top(word: u64, n: u8) -> usize {
    (word >> 1 >> (63 - n)) as usize
}

/// Where a part of a block starts and ends, in bits. The last bit that is set marks its end.
fn bits(data: &[u8], start: usize, end: usize) -> Result<(usize, usize)> {
    match data[start..end].last() {
        None | Some(0) => corrupt("Zstandard data without an end"),
        Some(b) => Ok((8 * start, 8 * end - 1 - b.leading_zeros() as usize)),
    }
}

/// What a state of the decoder means, and how to get to the next one.
#[derive(Clone, Copy, Default)]
struct State {
    /// The value of the symbol, to which so many extra bits are added.
    value: u32,
    extra: u8,
    /// How many bits to add to `next`.
    bits: u8,
    next: u16,
}

/// The states for one kind of symbol.
struct States {
    states: Box<[State; 512]>,
    /// How many bits the first state has.
    log: u8,
}

impl States {
    #[inline(always)]
    fn get(&self, state: usize) -> State {
        self.states[state & 511]
    }

    /// Only one symbol, which needs no bits.
    fn one((value, extra): (u32, u8)) -> Self {
        let mut states = Box::new([State::default(); 512]);
        (states[0].value, states[0].extra) = (value, extra);
        States { states, log: 0 }
    }

    /// `shares` says how many states each symbol has. -1 is for the rarest ones, with one state
    /// that says nothing about the next.
    fn new(shares: &[i16], log: u8, meaning: fn(usize) -> Option<(u32, u8)>) -> Result<Self> {
        let size = 1 << log;
        let mut symbols = [0u8; 512];
        let mut counts = [0u16; 256];
        let mut end = size;
        for (s, &share) in shares.iter().enumerate() {
            counts[s] = share.unsigned_abs();
            if share < 0 {
                end -= 1;
                symbols[end] = s as u8;
            }
        }
        let mut at = 0;
        for (s, &share) in shares.iter().enumerate() {
            for _ in 0..share.max(0) {
                symbols[at] = s as u8;
                loop {
                    at = (at + (size >> 1) + (size >> 3) + 3) & (size - 1);
                    if at < end || end == 0 {
                        break;
                    }
                }
            }
        }
        let mut states = Box::new([State::default(); 512]);
        for (state, &s) in states[..size].iter_mut().zip(&symbols) {
            let Some((value, extra)) = meaning(s as usize) else {
                return corrupt("impossible symbol in Zstandard data");
            };
            let n = counts[s as usize];
            counts[s as usize] += 1;
            let bits = log - n.ilog2() as u8;
            *state = State {
                value,
                extra,
                bits,
                next: (n << bits) - size as u16,
            };
        }
        Ok(States { states, log })
    }

    /// Reads the shares from the start of `data`. Also returns how many bytes they had.
    fn read(
        data: &[u8],
        max_log: u8,
        meaning: fn(usize) -> Option<(u32, u8)>,
    ) -> Result<(Self, usize)> {
        let mut at = 0;
        // The next bits, or zeros behind the end.
        let next = |at: usize| {
            let mut word = [0; 4];
            let rest = data.get(at / 8..).unwrap_or_default();
            let n = rest.len().min(4);
            word[..n].copy_from_slice(&rest[..n]);
            (u32::from_le_bytes(word) >> (at % 8)) as usize
        };
        let log = (next(at) & 15) as u8 + 5;
        at += 4;
        if log > max_log {
            return corrupt("a Zstandard table is too large");
        }
        let mut shares = [0i16; 256];
        let mut n = 0;
        let mut left = 1usize << log;
        while left > 0 {
            // From 0 to `left + 1`. The smallest values need one bit less.
            let bits = (left + 1).ilog2() as usize + 1;
            let half = 1 << (bits - 1);
            let short = 2 * half - 1 - (left + 1);
            let mut value = next(at) & (2 * half - 1);
            if value & (half - 1) < short {
                value &= half - 1;
                at += bits - 1;
            } else {
                if value >= half {
                    value -= short;
                }
                at += bits;
            }
            let Some(share) = shares.get_mut(n) else {
                return corrupt("a Zstandard table has too many symbols");
            };
            *share = value as i16 - 1;
            left -= share.unsigned_abs() as usize;
            n += 1;
            if value == 1 {
                // How many more have no share.
                loop {
                    let more = next(at) & 3;
                    at += 2;
                    n += more;
                    if more < 3 {
                        break;
                    }
                }
            }
        }
        let used = at.div_ceil(8);
        if used > data.len() {
            return Err(EARLY_END);
        }
        Ok((Self::new(&shares[..n], log, meaning)?, used))
    }
}

/// For the length of literals, places of matches, and length of matches: what the symbols mean, the
/// shares that are used if a block has none, and how large the tables can be.
struct Kind {
    meaning: fn(usize) -> Option<(u32, u8)>,
    usual: &'static [i16],
    usual_log: u8,
    max_log: u8,
}

static KINDS: [Kind; 3] = [
    Kind {
        meaning: |s| {
            const LONG: [(u32, u8); 20] = [
                (16, 1),
                (18, 1),
                (20, 1),
                (22, 1),
                (24, 2),
                (28, 2),
                (32, 3),
                (40, 3),
                (48, 4),
                (64, 6),
                (128, 7),
                (256, 8),
                (512, 9),
                (1024, 10),
                (2048, 11),
                (4096, 12),
                (8192, 13),
                (16384, 14),
                (32768, 15),
                (65536, 16),
            ];
            match s {
                0..16 => Some((s as u32, 0)),
                _ => LONG.get(s - 16).copied(),
            }
        },
        usual: &[
            4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1,
            1, 1, 1, -1, -1, -1, -1,
        ],
        usual_log: 6,
        max_log: 9,
    },
    Kind {
        meaning: |s| (s < 32).then(|| (1 << s, s as u8)),
        usual: &[
            1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1,
            -1,
        ],
        usual_log: 5,
        max_log: 8,
    },
    Kind {
        meaning: |s| {
            const LONG: [(u32, u8); 21] = [
                (35, 1),
                (37, 1),
                (39, 1),
                (41, 1),
                (43, 2),
                (47, 2),
                (51, 3),
                (59, 3),
                (67, 4),
                (83, 4),
                (99, 5),
                (131, 7),
                (259, 8),
                (515, 9),
                (1027, 10),
                (2051, 11),
                (4099, 12),
                (8195, 13),
                (16387, 14),
                (32771, 15),
                (65539, 16),
            ];
            match s {
                0..32 => Some((s as u32 + 3, 0)),
                _ => LONG.get(s - 32).copied(),
            }
        },
        usual: &[
            1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
        ],
        usual_log: 6,
        max_log: 9,
    },
];

/// The symbol for the next `MAX_CODE` bits in the low byte, and the length of its code above.
type Code = Box<[u16; 1 << MAX_CODE]>;

/// Reads the code for literals. Also returns how many bytes it had.
fn read_code(data: &[u8]) -> Result<(Code, usize)> {
    let (&first, rest) = data.split_first().ok_or(EARLY_END)?;
    let mut weights = Vec::with_capacity(256);
    let len = if first >= 128 {
        let n = first as usize - 127;
        let bytes = rest.get(..n.div_ceil(2)).ok_or(EARLY_END)?;
        weights.extend(bytes.iter().flat_map(|b| [b >> 4, b & 15]));
        weights.truncate(n);
        bytes.len()
    } else {
        let packed = rest.get(..first as usize).ok_or(EARLY_END)?;
        read_weights(packed, &mut weights)?;
        packed.len()
    };
    if weights.iter().any(|w| *w as u32 > MAX_CODE) {
        return corrupt("a Zstandard code is too long");
    }
    let share = |w: u8| (1usize << w) >> 1;
    let sum: usize = weights.iter().map(|w| share(*w)).sum();
    // The last symbol gets the rest up to the next power of two.
    let full = (sum + 1).next_power_of_two();
    let last = full - sum;
    if sum == 0 || !last.is_power_of_two() || full > 1 << MAX_CODE {
        return corrupt("impossible Zstandard code");
    }
    weights.push(last.ilog2() as u8 + 1);
    let longest = full.ilog2();
    let mut code = Box::new([0; 1 << MAX_CODE]);
    let mut at = 0;
    for weight in 1..=longest as u8 {
        let n = share(weight) << (MAX_CODE - longest);
        let len = (longest + 1 - weight as u32) as u16;
        for (s, _) in weights.iter().enumerate().filter(|w| *w.1 == weight) {
            code[at..at + n].fill(len << 8 | s as u16);
            at += n;
        }
    }
    Ok((code, 1 + len))
}

fn read_weights(packed: &[u8], weights: &mut Vec<u8>) -> Result<()> {
    let (states, used) = States::read(packed, 6, |s| Some((s as u32, 0)))?;
    let data = [&[0; FRONT], &packed[used..]].concat();
    let (start, mut at) = bits(&data, FRONT, data.len())?;
    let mut read = |n: u8| {
        let v = top(before(&data, at), n);
        at -= n as usize;
        (at >= start).then_some(v)
    };
    let (Some(a), Some(b)) = (read(states.log), read(states.log)) else {
        return Err(EARLY_END);
    };
    // Two states take turns. When there are not enough bits for one, only the other is left.
    let mut turns = [a, b];
    while weights.len() < 255 {
        let s = states.get(turns[0]);
        weights.push(s.value as u8);
        let Some(more) = read(s.bits) else {
            weights.push(states.get(turns[1]).value as u8);
            return Ok(());
        };
        turns = [turns[1], s.next as usize + more];
    }
    corrupt("a Zstandard code has too many symbols")
}

/// Unpacks literals from one or four streams, which are at these places.
fn unpack_literals<const N: usize>(
    code: &Code,
    data: &[u8],
    streams: [(usize, usize); N],
    out: &mut [u8],
) -> Result<()> {
    let mut at = [0; N];
    let mut starts = [0; N];
    for i in 0..N {
        (starts[i], at[i]) = bits(data, streams[i].0, streams[i].1)?;
    }
    let part = out.len().div_ceil(N);
    if (N - 1) * part > out.len() {
        return corrupt("too few Zstandard literals");
    }
    let mut rest = out;
    let outs = [(); N].map(|_| {
        let left = std::mem::take(&mut rest);
        let (now, later) = left.split_at_mut(part.min(left.len()));
        rest = later;
        now
    });
    // Five symbols have 55 bits at most. Working on all streams at once keeps the processor busy.
    let shortest = outs[N - 1].len();
    let mut done = 0;
    while done + 5 <= shortest && (0..N).all(|i| at[i] >= starts[i]) {
        for i in 0..N {
            let mut word = before(data, at[i]);
            let mut used = 0;
            let to: &mut [u8; 5] = (&mut outs[i][done..done + 5]).try_into().expect("5 bytes");
            for b in to {
                let c = code[(word >> (64 - MAX_CODE)) as usize];
                *b = c as u8;
                word <<= c >> 8;
                used += (c >> 8) as usize;
            }
            at[i] -= used;
        }
        done += 5;
    }
    for i in 0..N {
        for b in &mut outs[i][done..] {
            if at[i] < starts[i] {
                break;
            }
            let c = code[(before(data, at[i]) >> (64 - MAX_CODE)) as usize];
            *b = c as u8;
            at[i] -= (c >> 8) as usize;
        }
    }
    if at != starts {
        return corrupt("wrong size of Zstandard literals");
    }
    Ok(())
}

/// Unpacks the blocks of a frame.
struct Blocks<R> {
    input: Input<R>,
    max_block: usize,
    is_last: bool,
    /// The packed data of the current block, behind `FRONT` zeros.
    data: Vec<u8>,
    literals: Vec<u8>,
    /// How many of them were used.
    used: usize,
    /// How many copies from `literals` and from older data are left in the block.
    sequences: usize,
    /// Where these start, and how far they were read back.
    start: usize,
    at: usize,
    current: [usize; 3],
    /// The last distances.
    recent: [u32; 3],
    /// What did not fit into the window: a number of literals, and a match behind them.
    waiting: (usize, usize, usize),
    // The next block can use these again.
    code: Option<Code>,
    states: [Option<States>; 3],
}

impl<R: Read> Blocks<R> {
    fn new(src: R) -> Self {
        Blocks {
            input: Input::new(src),
            max_block: 0,
            is_last: false,
            data: Vec::new(),
            literals: Vec::new(),
            used: 0,
            sequences: 0,
            start: 0,
            at: 0,
            current: [0; 3],
            recent: [1, 4, 8],
            waiting: (0, 0, 0),
            code: None,
            states: [const { None }; 3],
        }
    }

    /// Nothing from another frame can be used again.
    fn start_frame(&mut self, max_block: usize) {
        self.max_block = max_block;
        self.is_last = false;
        self.recent = [1, 4, 8];
        self.code = None;
        self.states = [const { None }; 3];
    }

    fn next_block(&mut self) -> Result<()> {
        let [a, b, c] = self.input.array()?;
        let header = u32::from_le_bytes([a, b, c, 0]);
        let size = (header >> 3) as usize;
        if size > self.max_block {
            return corrupt("a Zstandard block is too large");
        }
        self.is_last = header & 1 != 0;
        self.used = 0;
        match header >> 1 & 3 {
            0 => {
                self.literals.resize(size, 0);
                self.input.exact(&mut self.literals)
            }
            1 => {
                let b = self.input.byte()?;
                self.literals.clear();
                self.literals.resize(size, b);
                Ok(())
            }
            2 => {
                self.data.resize(FRONT + size, 0);
                self.input.exact(&mut self.data[FRONT..])?;
                let at = self.read_literals()?;
                self.read_sequences(at)
            }
            _ => corrupt("unknown kind of Zstandard block"),
        }
    }

    /// Returns where the data behind the literals starts.
    fn read_literals(&mut self) -> Result<usize> {
        let data = &self.data;
        let first = *data.get(FRONT).ok_or(EARLY_END)?;
        let format = first >> 2 & 3;
        let is_packed = first & 2 != 0;
        let header_size = match (is_packed, format) {
            (false, 0 | 2) => 1,
            (false, 1) => 2,
            (false, _) | (true, 0 | 1) => 3,
            (true, 2) => 4,
            (true, _) => 5,
        };
        let mut at = FRONT + header_size;
        let mut header = [0; 8];
        header[..header_size].copy_from_slice(data.get(FRONT..at).ok_or(EARLY_END)?);
        let header = u64::from_le_bytes(header);
        let (size, packed) = if !is_packed {
            let size = header >> if header_size == 1 { 3 } else { 4 };
            (
                size as usize,
                if first & 1 == 0 { size as usize } else { 1 },
            )
        } else {
            let bits = [10, 10, 14, 18][format as usize];
            let mask = (1 << bits) - 1;
            let packed = header >> (4 + bits) & mask;
            ((header >> 4 & mask) as usize, packed as usize)
        };
        if size > MAX_BLOCK {
            return corrupt("a Zstandard block has too many literals");
        }
        let end = at + packed;
        let content = data.get(at..end).ok_or(EARLY_END)?;
        self.literals.resize(size, 0);
        match first & 3 {
            0 => self.literals.copy_from_slice(content),
            1 => self.literals.fill(content[0]),
            kind => {
                if kind == 2 {
                    let (code, len) = read_code(content)?;
                    self.code = Some(code);
                    at += len;
                }
                let Some(code) = &self.code else {
                    return corrupt("Zstandard literals without a code");
                };
                if format == 0 {
                    unpack_literals(code, data, [(at, end)], &mut self.literals)?;
                } else {
                    let sizes = data[at..end].first_chunk::<6>().ok_or(EARLY_END)?;
                    let mut start = at + 6;
                    let mut streams = [(0, end); 4];
                    for (i, s) in streams.iter_mut().enumerate() {
                        s.0 = start;
                        if let Some(size) = sizes.get(2 * i..2 * i + 2) {
                            start += u16::from_le_bytes([size[0], size[1]]) as usize;
                            s.1 = start;
                        }
                    }
                    if start > end {
                        return Err(EARLY_END);
                    }
                    unpack_literals(code, data, streams, &mut self.literals)?;
                }
            }
        }
        Ok(end)
    }

    fn read_sequences(&mut self, mut at: usize) -> Result<()> {
        let data = &self.data;
        let byte = |at: usize| data.get(at).map(|b| *b as usize).ok_or(EARLY_END);
        let first = byte(at)?;
        (self.sequences, at) = match first {
            0..128 => (first, at + 1),
            128..255 => (((first - 128) << 8) + byte(at + 1)?, at + 2),
            _ => (byte(at + 1)? + (byte(at + 2)? << 8) + 0x7F00, at + 3),
        };
        if self.sequences == 0 {
            if at != data.len() {
                return corrupt("a Zstandard block is too long");
            }
            return Ok(());
        }
        let modes = byte(at)?;
        at += 1;
        if modes & 3 != 0 {
            return corrupt("unknown kind of Zstandard table");
        }
        for (i, (states, kind)) in self.states.iter_mut().zip(&KINDS).enumerate() {
            match modes >> (6 - 2 * i) & 3 {
                0 => *states = Some(States::new(kind.usual, kind.usual_log, kind.meaning)?),
                1 => {
                    let Some(symbol) = (kind.meaning)(byte(at)?) else {
                        return corrupt("impossible symbol in Zstandard data");
                    };
                    *states = Some(States::one(symbol));
                    at += 1;
                }
                2 => {
                    let (new, len) = States::read(&data[at..], kind.max_log, kind.meaning)?;
                    *states = Some(new);
                    at += len;
                }
                _ if states.is_none() => return corrupt("a Zstandard table is missing"),
                _ => {}
            }
        }
        (self.start, self.at) = bits(data, at, data.len())?;
        for (state, states) in self.current.iter_mut().zip(&self.states) {
            let log = states.as_ref().map_or(0, |s| s.log);
            *state = top(before(data, self.at), log);
            self.at -= log as usize;
            if self.at < self.start {
                return Err(EARLY_END);
            }
        }
        Ok(())
    }

    /// Copies literals and matches until the window is full, or the block ends.
    fn copy(&mut self, window: &mut Window) -> Result<()> {
        let [Some(literals), Some(places), Some(matches)] = &self.states else {
            return corrupt("a Zstandard table is missing");
        };
        let data = &self.data[..];
        let mut at = self.at;
        let mut current = self.current;
        while self.sequences > 0 && !window.is_full() {
            let (l, p, m) = (
                literals.get(current[0]),
                places.get(current[1]),
                matches.get(current[2]),
            );
            // These have 47 bits at most, and the next ones 42. `FRONT` has enough for that, so it
            // is enough to look for the start after them.
            let word = before(data, at);
            let place = p.value + top(word, p.extra) as u32;
            let len = m.value as usize + top(word << p.extra, m.extra);
            at -= (p.extra + m.extra) as usize;
            let mut word = before(data, at);
            let count = l.value as usize + top(word, l.extra);
            at -= l.extra as usize;
            self.sequences -= 1;
            if self.sequences > 0 {
                word <<= l.extra;
                current[0] = l.next as usize + top(word, l.bits);
                word <<= l.bits;
                current[2] = m.next as usize + top(word, m.bits);
                word <<= m.bits;
                current[1] = p.next as usize + top(word, p.bits);
                at -= (l.bits + m.bits + p.bits) as usize;
            }
            if at < self.start {
                return Err(EARLY_END);
            }
            let [a, b, c] = self.recent;
            let distance = match place + (count == 0 && place <= 3) as u32 {
                _ if place > 3 => {
                    self.recent = [place - 3, a, b];
                    place - 3
                }
                1 => a,
                2 => {
                    self.recent = [b, a, c];
                    b
                }
                3 => {
                    self.recent = [c, a, b];
                    c
                }
                _ => {
                    self.recent = [a - 1, a, b];
                    a - 1
                }
            };
            // A distance of 0 would stay in `recent`, but this is the end then.
            if distance == 0 || count > self.literals.len() - self.used {
                return corrupt("impossible Zstandard sequence");
            }
            if count > window.limit - window.pos {
                self.waiting = (count, distance as usize, len);
                break;
            }
            window.put_from(&self.literals, self.used, count);
            self.used += count;
            window.copy(distance as usize, len)?;
        }
        if self.sequences == 0 && at != self.start {
            return corrupt("a Zstandard block is too long");
        }
        (self.at, self.current) = (at, current);
        Ok(())
    }
}

impl<R: Read> Decode for Blocks<R> {
    fn decode(&mut self, window: &mut Window) -> Result<bool> {
        loop {
            let (count, distance, len) = &mut self.waiting;
            if *count > 0 {
                let now = (window.limit - window.pos).min(*count);
                window.put_from(&self.literals, self.used, now);
                self.used += now;
                *count -= now;
                if *count > 0 {
                    return Ok(false);
                }
            }
            if *len > 0 {
                window.copy(*distance, std::mem::take(len))?;
            }
            if window.is_full() {
                return Ok(false);
            }
            if self.sequences > 0 {
                self.copy(window)?;
            } else if self.used < self.literals.len() {
                *count = self.literals.len() - self.used;
            } else if self.is_last {
                return Ok(true);
            } else {
                self.next_block()?;
            }
        }
    }
}

/// Reads what all frames of a Zstandard file contain.
pub(crate) struct Zstd<R> {
    data: Decoded<Blocks<R>>,
    /// The largest distance that the window has room for.
    window: u64,
    max_memory: u64,
    is_first: bool,
    is_in_frame: bool,
    done: bool,
    checksum: Option<Xxh64>,
    /// How much is missing, if the frame says how long it is.
    left: Option<u64>,
}

impl<R: Read> Zstd<R> {
    pub(crate) fn new(src: R, max_memory: u64) -> Result<Self> {
        Ok(Zstd {
            data: Decoded::new(Blocks::new(src), Window::new(0, max_memory)?),
            window: 0,
            max_memory,
            is_first: true,
            is_in_frame: false,
            done: false,
            checksum: None,
            left: None,
        })
    }

    fn next_frame(&mut self) -> Result<()> {
        let input = &mut self.data.decoder().input;
        while self.is_first || !input.is_at_end()? {
            input.ensure(8)?;
            let start = input.buf[input.pos..input.pos + 8].first_chunk();
            let start: [u8; 8] = *start.expect("8 bytes");
            if start.starts_with(&MAGIC) {
                input.pos += 4;
                return self.start_frame();
            }
            if let Some(mut size) = skippable(start) {
                input.pos += 8;
                input.check()?;
                while size > 0 {
                    if input.is_at_end()? {
                        return Err(EARLY_END);
                    }
                    let n = (input.end - input.pos).min(size as usize);
                    input.pos += n;
                    size -= n as u32;
                }
                continue;
            }
            // Something else can follow, which is not of any use. But if there is another frame in
            // it, the data before that is damaged.
            if self.is_first || input.rest_has(&MAGIC)? {
                return corrupt("not a Zstandard frame");
            }
            break;
        }
        self.done = true;
        Ok(())
    }

    fn start_frame(&mut self) -> Result<()> {
        let input = &mut self.data.decoder().input;
        let flags = input.byte()?;
        if flags & 8 != 0 {
            return unsupported("this kind of Zstandard frame");
        }
        let is_whole = flags & 0x20 != 0;
        let mut window = 0;
        if !is_whole {
            let b = input.byte()?;
            let base = 1u64 << (10 + (b >> 3));
            window = base + base / 8 * (b & 7) as u64;
        }
        let mut number = |size: usize| {
            let mut b = [0; 8];
            input.exact(&mut b[..size])?;
            Ok::<_, Error>(u64::from_le_bytes(b))
        };
        if number([0, 1, 2, 4][flags as usize & 3])? != 0 {
            return unsupported("Zstandard data that needs a dictionary");
        }
        let size = match flags >> 6 {
            0 if !is_whole => None,
            0 => Some(number(1)?),
            1 => Some(number(2)? + 256),
            2 => Some(number(4)?),
            _ => Some(number(8)?),
        };
        if is_whole {
            window = size.unwrap_or(0);
        }
        let max_block = window.min(MAX_BLOCK as u64) as usize;
        self.data.decoder().start_frame(max_block);
        // No distance is longer than the data.
        let window = window.min(size.unwrap_or(u64::MAX));
        if window > self.window {
            self.data
                .restart_with(Window::new(window, self.max_memory)?);
            self.window = window;
        } else {
            self.data.restart();
        }
        self.checksum = (flags & 4 != 0).then(Xxh64::new);
        self.left = size;
        self.is_first = false;
        self.is_in_frame = true;
        Ok(())
    }

    fn end_frame(&mut self) -> Result<()> {
        self.is_in_frame = false;
        if self.left.is_some_and(|n| n > 0) {
            return corrupt("a Zstandard frame is too short");
        }
        if let Some(checksum) = self.checksum.take() {
            let expected = self.data.decoder().input.array()?;
            if u32::from_le_bytes(expected) != checksum.finish() as u32 {
                return Err(Error::Checksum);
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for Zstd<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while !self.done && !out.is_empty() {
            if !self.is_in_frame {
                self.next_frame()?;
                continue;
            }
            let n = self.data.read(out)?;
            if n == 0 {
                self.end_frame()?;
                continue;
            }
            if let Some(left) = &mut self.left {
                *left = left
                    .checked_sub(n as u64)
                    .ok_or(Error::Corrupt("a Zstandard frame is too long"))?;
            }
            if let Some(c) = &mut self.checksum {
                c.update(&out[..n]);
            }
            return Ok(n);
        }
        Ok(0)
    }
}
