//! Unpacks the data in RAR archives: the method of RAR 3 and 4 (called 29 inside), and that of
//! RAR 5 to 7.
//!
//! In a solid archive, a file can refer to the data of the files before it. So one `Unpacker`
//! goes through all of them, and gets a new input for each.

use super::huffman::{Huffman, MsbReader};
use super::input::Input;
use super::ppmd::{Model, RangeRar, RarInput};
use super::window::Window;
use crate::checksum::crc32;
use crate::error::{EARLY_END, Error, Result, corrupt, unsupported};
use std::collections::VecDeque;
use std::io::Read;

const MAX_FILTERS: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FilterKind {
    /// The number of channels.
    Delta(usize),
    /// Targets of calls, and of jumps too if this is true.
    X86 {
        jumps: bool,
        wraps: bool,
    },
    Arm,
    Itanium,
    /// The width of the picture in bytes, and the position of the red byte.
    Rgb(usize, usize),
    Audio(usize),
}

/// A part of the data that was changed to compress better.
#[derive(Debug)]
struct Filter {
    kind: FilterKind,
    /// The position in all data that the unpacker made so far.
    start: u64,
    len: usize,
}

impl Filter {
    /// Restores the original data. `offset` is the position in the file.
    fn apply(&self, data: &mut Vec<u8>, offset: u32) {
        match self.kind {
            FilterKind::Delta(channels) => *data = delta(data, channels),
            FilterKind::X86 { jumps, wraps } => x86(data, offset, jumps, wraps),
            FilterKind::Arm => {
                for (i, b) in data
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .enumerate()
                    .filter(|(_, b)| b[3] == 0xEB)
                {
                    let v = u32::from_le_bytes([b[0], b[1], b[2], 0]);
                    let v = v.wrapping_sub(offset.wrapping_add(4 * i as u32) / 4);
                    b[..3].copy_from_slice(&v.to_le_bytes()[..3]);
                }
            }
            FilterKind::Itanium => itanium(data, offset),
            FilterKind::Rgb(width, red) => *data = rgb(data, width, red),
            FilterKind::Audio(channels) => *data = audio(data, channels),
        }
    }
}

fn delta(data: &[u8], channels: usize) -> Vec<u8> {
    let mut out = vec![0; data.len()];
    let mut from = data.iter();
    for c in 0..channels.min(data.len()) {
        let mut previous = 0u8;
        for (to, d) in out[c..].iter_mut().step_by(channels).zip(&mut from) {
            previous = previous.wrapping_sub(*d);
            *to = previous;
        }
        // `zip` takes one from `to` first, so nothing of `from` is lost.
    }
    out
}

/// `wraps` is whether positions start again after 16 MiB, as from RAR 5 on.
fn x86(data: &mut [u8], offset: u32, jumps: bool, wraps: bool) {
    const FILE_SIZE: u32 = 1 << 24;
    let mut i = 0;
    while i + 4 < data.len() {
        let b = data[i];
        i += 1;
        if b == 0xE8 || (jumps && b == 0xE9) {
            let at = (i as u32).wrapping_add(offset);
            let at = if wraps { at % FILE_SIZE } else { at };
            let operand: &mut [u8; 4] = (&mut data[i..i + 4]).try_into().expect("4 bytes");
            let v = u32::from_le_bytes(*operand);
            if v >> 31 == 1 {
                if v.wrapping_add(at) >> 31 == 0 {
                    *operand = v.wrapping_add(FILE_SIZE).to_le_bytes();
                }
            } else if v < FILE_SIZE {
                *operand = v.wrapping_sub(at).to_le_bytes();
            }
            i += 4;
        }
    }
}

fn itanium(data: &mut [u8], offset: u32) {
    const SLOTS: [u8; 16] = [4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0];
    let bundles = data.len().saturating_sub(21).div_ceil(16);
    for (n, b) in data
        .as_chunks_mut::<16>()
        .0
        .iter_mut()
        .take(bundles)
        .enumerate()
    {
        let kind = b[0] & 31;
        let slots = if kind >= 16 {
            SLOTS[kind as usize - 16]
        } else {
            0
        };
        for slot in (0..3).filter(|s| slots >> s & 1 == 1) {
            let mut v = u128::from_le_bytes(*b);
            let bit = slot * 41 + 5;
            if v >> (bit + 37) & 15 == 5 {
                let mask = 0xF_FFFFu128 << (bit + 13);
                let target = ((v & mask) >> (bit + 13)) as u32;
                let target = target.wrapping_sub((offset >> 4).wrapping_add(n as u32)) & 0xF_FFFF;
                v = v & !mask | (target as u128) << (bit + 13);
                b.copy_from_slice(&v.to_le_bytes());
            }
        }
    }
}

fn rgb(data: &[u8], width: usize, red: usize) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    let mut from = data.iter();
    for c in 0..3 {
        let mut left = 0u8;
        for i in (c..out.len()).step_by(3) {
            let mut predicted = left;
            if i >= width + 3 {
                let (up, corner) = (out[i - width], out[i - width - 3]);
                let sum = left as i32 + up as i32 - corner as i32;
                let far = |x: u8| (sum - x as i32).abs();
                predicted = if far(left) <= far(up) && far(left) <= far(corner) {
                    left
                } else if far(up) <= far(corner) {
                    up
                } else {
                    corner
                };
            }
            left = predicted.wrapping_sub(from.next().copied().unwrap_or(0));
            out[i] = left;
        }
    }
    for i in (red..out.len().saturating_sub(2)).step_by(3) {
        let green = out[i + 1];
        out[i] = out[i].wrapping_add(green);
        out[i + 2] = out[i + 2].wrapping_add(green);
    }
    out
}

fn audio(data: &[u8], channels: usize) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    let mut from = data.iter();
    for c in 0..channels.min(data.len()) {
        let mut previous = 0u8;
        let mut last_delta = 0i32;
        let mut d = [0i32; 3];
        let mut k = [0i32; 3];
        let mut errors = [0u32; 7];
        for (n, i) in (c..out.len()).step_by(channels).enumerate() {
            d = [last_delta, last_delta - d[0], d[1]];
            let sum = 8 * previous as i32 + k[0] * d[0] + k[1] * d[1] + k[2] * d[2];
            let x = from.next().copied().unwrap_or(0);
            let b = ((sum >> 3) as u8).wrapping_sub(x);
            out[i] = b;
            last_delta = b.wrapping_sub(previous) as i8 as i32;
            previous = b;
            let x = (x as i8 as i32) << 3;
            let tries = [
                x,
                x - d[0],
                x + d[0],
                x - d[1],
                x + d[1],
                x - d[2],
                x + d[2],
            ];
            for (e, t) in errors.iter_mut().zip(tries) {
                *e += t.unsigned_abs();
            }
            if n % 32 == 0 {
                // Change the factor that would have helped most.
                let best = (0..7).min_by_key(|&j| (errors[j], j)).unwrap_or(0);
                errors = [0; 7];
                if best > 0 {
                    let k = &mut k[(best - 1) / 2];
                    if best % 2 == 1 {
                        *k -= (*k >= -16) as i32;
                    } else {
                        *k += (*k < 16) as i32;
                    }
                }
            }
        }
    }
    out
}

/// What the methods have in common.
struct Common {
    window: Window,
    /// How many bytes were made in total, up to the current call of `decode`.
    total: u64,
    call_start: usize,
    filters: VecDeque<Filter>,
    distances: [u64; 4],
    last_len: usize,
}

impl Common {
    fn position(&self) -> u64 {
        self.total + (self.window.pos - self.call_start) as u64
    }

    fn add_filter(&mut self, kind: FilterKind, distance: u32, len: usize) -> Result<()> {
        let start = self.position() + distance as u64;
        if self.filters.back().is_some_and(|f| f.start > start) {
            return corrupt("RAR filters in the wrong order");
        }
        if self.filters.len() >= MAX_FILTERS {
            return corrupt("too many RAR filters");
        }
        if len > 0 {
            self.filters.push_back(Filter { kind, start, len });
        }
        Ok(())
    }

    #[inline(always)]
    fn copy(&mut self, distance: u64, len: usize) -> Result<()> {
        self.window
            .copy(usize::try_from(distance).unwrap_or(0), len)
    }

    #[inline(always)]
    fn new_distance(&mut self, distance: u64) {
        self.distances.rotate_right(1);
        self.distances[0] = distance;
    }

    /// Uses one of the last four distances, which gets to the front.
    #[inline(always)]
    fn old_distance(&mut self, i: usize) -> u64 {
        self.distances[..=i].rotate_right(1);
        self.distances[0]
    }
}

trait Method {
    /// Unpacks until the window is full or the file ends, in which case this returns true.
    fn decode<R: Read>(&mut self, input: &mut MsbReader<R>, c: &mut Common) -> Result<bool>;
}

/// The version of the packing method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Version {
    V29,
    V50,
    /// As 50, but with larger distances.
    V70,
}

enum AnyMethod {
    V29(Box<Method29>),
    V50(Box<Method50>),
}

/// Unpacks one file after the other.
pub(crate) struct Unpacker<R> {
    common: Common,
    method: AnyMethod,
    version: Version,
    input: MsbReader<R>,
    done: bool,
    /// Up to where the data in the window was used.
    read: usize,
    /// Data that a filter changes, or has changed.
    held: Vec<u8>,
    held_read: usize,
    is_filtered: bool,
    /// How much of the file was unpacked, and how large it should be.
    file_pos: u64,
    file_size: u64,
}

impl<R: Read> Unpacker<R> {
    pub(crate) fn new(input: R, version: Version, window: Window) -> Self {
        Unpacker {
            common: Common {
                window,
                total: 0,
                call_start: 0,
                filters: VecDeque::new(),
                distances: [0; 4],
                last_len: 0,
            },
            method: match version {
                Version::V29 => AnyMethod::V29(Box::new(Method29::new())),
                _ => AnyMethod::V50(Box::new(Method50::new())),
            },
            version,
            input: MsbReader::new(Input::new(input)),
            done: true,
            read: 0,
            held: Vec::new(),
            held_read: 0,
            is_filtered: false,
            file_pos: 0,
            file_size: 0,
        }
    }

    /// Goes on with another file, which must have the same version if it is solid.
    pub(crate) fn start(&mut self, input: R, version: Version, size: u64) -> Result<()> {
        if version != self.version {
            return corrupt("a solid RAR archive with several versions");
        }
        self.input = MsbReader::new(Input::new(input));
        self.done = false;
        self.held.clear();
        self.held_read = 0;
        self.is_filtered = false;
        self.common.filters.clear();
        self.file_pos = 0;
        self.file_size = size;
        if let AnyMethod::V50(m) = &mut self.method {
            m.version70 = version == Version::V70;
            m.block_end = None;
            m.is_last = false;
        }
        Ok(())
    }

    fn decode(&mut self) -> Result<()> {
        self.common.call_start = self.common.window.advance()?;
        self.read = self.common.call_start;
        let result = match &mut self.method {
            AnyMethod::V29(m) => m.decode(&mut self.input, &mut self.common),
            AnyMethod::V50(m) => m.decode(&mut self.input, &mut self.common),
        };
        let made = self.common.window.pos - self.common.call_start;
        self.common.total += made as u64;
        self.common.call_start = self.common.window.pos;
        match result {
            Ok(done) => self.done = done,
            // The mark for the end can be missing.
            Err(Error::Corrupt(_)) if self.unread_pos() >= self.file_size && made == 0 => {
                self.done = true;
            }
            Err(e) => return Err(e),
        }
        Ok(())
    }

    /// How much of the file is unpacked, with what was not passed on yet.
    fn unread_pos(&self) -> u64 {
        self.file_pos
            + (self.held.len() - self.held_read) as u64
            + (self.common.window.pos - self.read) as u64
    }

    pub(crate) fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.is_filtered {
                if self.held_read < self.held.len() {
                    let n = out.len().min(self.held.len() - self.held_read);
                    out[..n].copy_from_slice(&self.held[self.held_read..self.held_read + n]);
                    self.held_read += n;
                    self.file_pos += n as u64;
                    return Ok(n);
                }
                self.is_filtered = false;
                self.held.clear();
                self.held_read = 0;
            }
            let window = &self.common.window;
            let mut data = &window.buf[self.read..window.pos];
            if data.is_empty() && !self.done {
                self.decode()?;
                continue;
            }
            // The position of `data` in all that was unpacked.
            let pos = self.common.total - data.len() as u64;
            if let Some(f) = self.common.filters.front() {
                let start = pos - self.held.len() as u64;
                if f.start < start {
                    return corrupt("RAR filters in the wrong order");
                }
                if f.start == start && !(data.is_empty() && self.done) {
                    let n = data.len().min(f.len - self.held.len());
                    self.held.extend_from_slice(&data[..n]);
                    self.read += n;
                    if self.held.len() == f.len {
                        self.filter();
                    }
                    continue;
                }
                data = &data[..data
                    .len()
                    .min(usize::try_from(f.start - start).unwrap_or(usize::MAX))];
            }
            if data.is_empty() {
                if self.held.is_empty() {
                    return Ok(0);
                }
                // The file ends before the filter does, so it was not used.
                self.common.filters.clear();
                self.is_filtered = true;
                continue;
            }
            let n = out.len().min(data.len());
            out[..n].copy_from_slice(&data[..n]);
            self.read += n;
            self.file_pos += n as u64;
            return Ok(n);
        }
    }

    /// Applies the next filter, and all others for the same data.
    fn filter(&mut self) {
        let mut start = None;
        while let Some(f) = self.common.filters.front() {
            if start.is_some_and(|s| s != f.start) || f.len != self.held.len() {
                break;
            }
            start = Some(f.start);
            f.apply(&mut self.held, self.file_pos as u32);
            self.common.filters.pop_front();
        }
        self.is_filtered = true;
        self.held_read = 0;
    }
}

/// Reads code lengths of up to 15 bits, which are packed with a Huffman code themselves. For
/// `is_relative` they are differences to what is in `lengths`.
fn read_lengths<R: Read>(
    b: &mut MsbReader<R>,
    lengths: &mut [u8],
    is_relative: bool,
) -> Result<()> {
    let mut first = [0u8; 20];
    let mut i = 0;
    while i < 20 {
        let len = b.take(4)? as u8;
        if len == 15 {
            let zeros = b.take(4)? as usize;
            if zeros > 0 {
                i += zeros + 2;
                continue;
            }
        }
        first[i] = len;
        i += 1;
    }
    let code = Huffman::new(&first)?;
    let mut i = 0;
    while i < lengths.len() {
        b.refill()?;
        let s = b.symbol(&code)?;
        if s < 16 {
            lengths[i] = if is_relative {
                (lengths[i] + s as u8) & 15
            } else {
                s as u8
            };
            i += 1;
            continue;
        }
        let n = if s % 2 == 0 {
            3 + b.bits(3)
        } else {
            11 + b.bits(7)
        } as usize;
        let value = match s {
            16 | 17 if i == 0 => return corrupt("nothing to repeat"),
            16 | 17 => lengths[i - 1],
            _ => 0,
        };
        let end = (i + n).min(lengths.len());
        lengths[i..end].fill(value);
        i = end;
    }
    Ok(())
}

/// The codes of a block.
struct Codes {
    main: Huffman,
    distance: Huffman,
    low: Huffman,
    repeat: Huffman,
}

impl Codes {
    fn new(lengths: &[u8], main: usize, distance: usize, low: usize) -> Result<Self> {
        let (a, rest) = lengths.split_at(main);
        let (b, rest) = rest.split_at(distance);
        let (c, d) = rest.split_at(low);
        Ok(Codes {
            main: Huffman::new(a)?,
            distance: Huffman::new(b)?,
            low: Huffman::new(c)?,
            repeat: Huffman::new(d)?,
        })
    }
}

/// The method of RAR 5 to 7.
struct Method50 {
    codes: Option<Codes>,
    /// The position in bits where the block ends.
    block_end: Option<u64>,
    is_last: bool,
    version70: bool,
}

impl Method50 {
    fn new() -> Self {
        Method50 {
            codes: None,
            block_end: None,
            is_last: false,
            version70: false,
        }
    }

    fn block<R: Read>(&mut self, b: &mut MsbReader<R>) -> Result<()> {
        let input = b.align()?;
        let [flags, sum] = input.array()?;
        let bytes = (flags >> 3 & 3) as usize + 1;
        if bytes == 4 {
            return corrupt("wrong header of a RAR block");
        }
        let mut size = [0; 4];
        input.exact(&mut size[..bytes])?;
        if size.iter().fold(0x5A ^ flags, |s, b| s ^ b) != sum {
            return corrupt("wrong header of a RAR block");
        }
        let size = u32::from_le_bytes(size) as u64;
        let start = input.consumed() * 8;
        self.block_end = Some(start + (size * 8 + (flags & 7) as u64 + 1).saturating_sub(8));
        self.is_last = flags & 0x40 != 0;
        if flags & 0x80 != 0 {
            let distances = if self.version70 { 80 } else { 64 };
            let mut lengths = [0; 306 + 80 + 16 + 44];
            let lengths = &mut lengths[..306 + distances + 16 + 44];
            read_lengths(b, lengths, false)?;
            self.codes = Some(Codes::new(lengths, 306, distances, 16)?);
        }
        Ok(())
    }
}

/// The length that a symbol stands for, with its extra bits.
#[inline(always)]
fn length50<R: Read>(b: &mut MsbReader<R>, slot: usize) -> usize {
    if slot < 8 {
        2 + slot
    } else {
        let extra = slot / 4 - 1;
        2 + ((4 | slot & 3) << extra) + b.bits(extra as u32) as usize
    }
}

fn filter_number50<R: Read>(b: &mut MsbReader<R>) -> Result<u32> {
    let bytes = b.take(2)? + 1;
    let mut v = 0;
    for i in 0..bytes {
        v |= b.take(8)? << (8 * i);
    }
    Ok(v)
}

impl Method for Method50 {
    fn decode<R: Read>(&mut self, b: &mut MsbReader<R>, c: &mut Common) -> Result<bool> {
        while !c.window.is_full() {
            let Some(end) = self.block_end else {
                if self.is_last {
                    return Ok(true);
                }
                self.block(b)?;
                continue;
            };
            let Some(codes) = &self.codes else {
                return corrupt("a RAR block without codes");
            };
            loop {
                if b.position() >= end {
                    self.block_end = None;
                    break;
                }
                if c.window.is_full() {
                    break;
                }
                b.refill()?;
                let s = b.symbol(&codes.main)?;
                if s < 256 {
                    c.window.put(s as u8);
                    continue;
                }
                if s >= 262 {
                    let mut len = length50(b, s - 262);
                    let slot = b.symbol(&codes.distance)?;
                    let mut distance = slot as u64 + 1;
                    if slot >= 4 {
                        let extra = slot as u32 / 2 - 1;
                        distance = ((2 | slot as u64 & 1) << extra) + 1;
                        b.refill()?;
                        if extra < 4 {
                            distance += b.bits(extra) as u64;
                        } else {
                            let high = (extra - 4).saturating_sub(16);
                            let v = (b.bits(high) as u64) << (extra - 4 - high);
                            distance += (v | b.bits(extra - 4 - high) as u64) << 4;
                            distance += b.symbol(&codes.low)? as u64;
                        }
                    }
                    len += (distance > 0x100) as usize
                        + (distance > 0x2000) as usize
                        + (distance > 0x40000) as usize;
                    c.new_distance(distance);
                    c.last_len = len;
                    c.copy(distance, len)?;
                } else if s >= 258 {
                    let distance = c.old_distance(s - 258);
                    let slot = b.symbol(&codes.repeat)?;
                    let len = length50(b, slot);
                    c.last_len = len;
                    c.copy(distance, len)?;
                } else if s == 257 {
                    if c.last_len > 0 {
                        c.copy(c.distances[0], c.last_len)?;
                    }
                } else {
                    let start = filter_number50(b)?;
                    let len = filter_number50(b)?;
                    let kind = match b.take(3)? {
                        0 => FilterKind::Delta(b.take(5)? as usize + 1),
                        1 => FilterKind::X86 {
                            jumps: false,
                            wraps: true,
                        },
                        2 => FilterKind::X86 {
                            jumps: true,
                            wraps: true,
                        },
                        3 => FilterKind::Arm,
                        _ => return unsupported("unknown RAR filter"),
                    };
                    if len > 1 << 22 {
                        return corrupt("a RAR filter for too much data");
                    }
                    c.add_filter(kind, start, len as usize)?;
                }
            }
        }
        Ok(false)
    }
}

const MAIN29: usize = 299;
const DISTANCE29: usize = 60;
const LOW29: usize = 17;
const REPEAT29: usize = 28;

const LENGTHS29: [(u16, u8); REPEAT29] = {
    let mut t = [(0, 0); REPEAT29];
    let (mut i, mut next) = (0, 0);
    while i < REPEAT29 {
        let extra = if i < 8 { 0 } else { i / 4 - 1 };
        t[i] = (next, extra as u8);
        next += 1 << extra;
        i += 1;
    }
    t
};

const DISTANCES29: [(u32, u8); DISTANCE29] = {
    let mut t = [(0, 0); DISTANCE29];
    let (mut i, mut next) = (0, 0);
    while i < DISTANCE29 {
        let extra = match i {
            0..4 => 0,
            4..34 => i / 2 - 1,
            34..48 => 16,
            _ => 18,
        };
        t[i] = (next, extra as u8);
        next += 1 << extra;
        i += 1;
    }
    t
};

const SHORT29: [(u8, u8); 8] = [
    (0, 2),
    (4, 2),
    (8, 3),
    (16, 4),
    (32, 5),
    (64, 6),
    (128, 6),
    (192, 6),
];

/// The method of RAR 3 and 4.
struct Method29 {
    lengths: [u8; MAIN29 + DISTANCE29 + LOW29 + REPEAT29],
    codes: Option<Codes>,
    /// Whether the next block goes on with the codes that are there.
    has_codes: bool,
    needs_block: bool,
    low: u32,
    low_repeat: u32,
    /// PPMd is used in place of the codes, if there is a range decoder.
    range: Option<RangeRar>,
    model: Option<Box<Model>>,
    escape: u8,
    /// The filters of the archive, and the last length that each was used for.
    programs: Vec<(Program, u32)>,
    last_program: usize,
    is_done: bool,
}

/// Filters are programs for a virtual machine. But RAR only ever made these six, so they are
/// recognized by their checksum, and there is no need for the machine.
#[derive(Clone, Copy)]
enum Program {
    X86(bool),
    Itanium,
    Delta,
    Rgb,
    Audio,
}

impl Program {
    fn from_code(code: &[u8]) -> Result<Self> {
        Ok(match (code.len(), crc32(0, code)) {
            (53, 0xAD57_6887) => Program::X86(false),
            (57, 0x3CD7_E57E) => Program::X86(true),
            (120, 0x3769_893F) => Program::Itanium,
            (29, 0x0E06_077D) => Program::Delta,
            (149, 0x1C2C_5DC8) => Program::Rgb,
            (216, 0xBC85_E701) => Program::Audio,
            _ => return unsupported("unknown RAR filter"),
        })
    }
}

/// A number in the description of a filter.
fn filter_number29<R: Read>(b: &mut MsbReader<R>) -> Result<u32> {
    Ok(match b.take(2)? {
        0 => b.take(4)?,
        1 => match b.take(4)? {
            0 => 0xFFFF_FF00 | b.take(8)?,
            high => high << 4 | b.take(4)?,
        },
        2 => b.take(16)?,
        _ => b.take(32)?,
    })
}

impl Method29 {
    fn new() -> Self {
        Method29 {
            lengths: [0; MAIN29 + DISTANCE29 + LOW29 + REPEAT29],
            codes: None,
            has_codes: false,
            needs_block: true,
            low: 0,
            low_repeat: 0,
            range: None,
            model: None,
            escape: 2,
            programs: Vec::new(),
            last_program: 0,
            is_done: true,
        }
    }

    fn block<R: Read>(&mut self, b: &mut MsbReader<R>) -> Result<()> {
        self.needs_block = false;
        let input = b.align()?;
        input.ensure(1)?;
        let first = input.buf[input.pos];
        if first & 0x80 != 0 {
            return self.ppmd_block(b);
        }
        self.range = None;
        if b.take(2)? & 1 == 0 {
            self.lengths.fill(0);
        }
        self.low = 0;
        self.low_repeat = 0;
        read_lengths(b, &mut self.lengths, true)?;
        self.codes = Some(Codes::new(&self.lengths, MAIN29, DISTANCE29, LOW29)?);
        self.has_codes = true;
        Ok(())
    }

    fn ppmd_block<R: Read>(&mut self, b: &mut MsbReader<R>) -> Result<()> {
        let input = b.align()?;
        let flags = input.byte()?;
        let memory = if flags & 0x20 != 0 {
            Some((input.byte()? as u32 + 1) << 20)
        } else {
            None
        };
        if flags & 0x40 != 0 {
            self.escape = input.byte()?;
        }
        self.range = Some(RangeRar::start(input)?);
        if let Some(memory) = memory {
            let mut order = (flags & 0x1F) as usize + 1;
            if order > 16 {
                order = 16 + (order - 16) * 3;
            }
            if order == 1 {
                return corrupt("wrong PPMd properties");
            }
            match &mut self.model {
                Some(m) if m.has_memory(memory) => m.reset(order),
                m => {
                    *m = None;
                    *m = Some(Model::new(order, memory)?);
                }
            }
        } else if self.model.is_none() {
            return corrupt("PPMd data without a start");
        }
        Ok(())
    }

    /// Reads the description of a filter, whose bytes come from `next`.
    fn add_filter(&mut self, c: &mut Common, mut next: impl FnMut() -> Result<u8>) -> Result<()> {
        let flags = next()?;
        let len = match flags & 7 {
            6 => next()? as usize + 7,
            7 => (next()? as usize) << 8 | next()? as usize,
            n => n as usize + 1,
        };
        let mut data = Vec::new();
        for _ in 0..len {
            data.push(next()?);
        }
        let b = &mut MsbReader::new(Input::new(&data[..]));
        let mut index = self.last_program;
        if flags & 0x80 != 0 {
            index = filter_number29(b)? as usize;
            if index == 0 {
                self.programs.clear();
                c.filters.clear();
            } else {
                index -= 1;
            }
        }
        if index > self.programs.len() || index > MAX_FILTERS {
            return corrupt("a RAR filter that does not exist");
        }
        self.last_program = index;
        let mut start = filter_number29(b)?;
        if flags & 0x40 != 0 {
            start = start.wrapping_add(258);
        }
        let len = if flags & 0x20 != 0 {
            filter_number29(b)?
        } else {
            self.programs.get(index).map_or(0, |p| p.1)
        };
        let mut registers = [0u32; 7];
        if flags & 0x10 != 0 {
            let mask = b.take(7)?;
            for (i, r) in registers.iter_mut().enumerate() {
                if mask >> i & 1 == 1 {
                    *r = filter_number29(b)?;
                }
            }
        }
        if index == self.programs.len() {
            let size = filter_number29(b)?;
            if size == 0 || size >= 1 << 16 {
                return corrupt("wrong size of a RAR filter");
            }
            let code = (0..size)
                .map(|_| b.take(8).map(|b| b as u8))
                .collect::<Result<Vec<_>>>()?;
            self.programs.push((Program::from_code(&code)?, 0));
        }
        self.programs[index].1 = len;
        if len > 1 << 18 || start > 1 << 22 {
            return corrupt("a RAR filter for too much data");
        }
        let channels = registers[0] as usize;
        let kind = match self.programs[index].0 {
            Program::X86(jumps) => FilterKind::X86 {
                jumps,
                wraps: false,
            },
            Program::Itanium => FilterKind::Itanium,
            Program::Delta | Program::Audio if channels == 0 || channels > 1024 => {
                return corrupt("a RAR filter with wrong settings");
            }
            Program::Delta => FilterKind::Delta(channels),
            Program::Audio => FilterKind::Audio(channels),
            Program::Rgb => {
                let red = registers[1] as usize;
                match channels.checked_sub(3) {
                    Some(width) if width <= len as usize && red <= 2 => FilterKind::Rgb(width, red),
                    _ => return corrupt("a RAR filter with wrong settings"),
                }
            }
        };
        c.add_filter(kind, start, len as usize)
    }

    fn next_ppmd<R: Read>(&mut self, b: &mut MsbReader<R>) -> Result<u8> {
        let (Some(range), Some(model)) = (&mut self.range, &mut self.model) else {
            return corrupt("PPMd data without a start");
        };
        let mut rc = RarInput(range, &mut b.input);
        model
            .decode(&mut rc)?
            .ok_or(Error::Corrupt("PPMd data ends too early"))
    }

    /// Unpacks a byte or a match.
    fn ppmd<R: Read>(&mut self, b: &mut MsbReader<R>, c: &mut Common) -> Result<()> {
        let x = self.next_ppmd(b)?;
        if x != self.escape {
            c.window.put(x);
            return Ok(());
        }
        match self.next_ppmd(b)? {
            0 => self.needs_block = true,
            2 => self.is_done = true,
            3 => {
                // The bytes come from the same place, so take them out of `self` for a while.
                let mut data = VecDeque::new();
                let flags = self.next_ppmd(b)?;
                data.push_back(flags);
                let mut more = (flags & 7) as usize + 1;
                if more >= 7 {
                    let first = self.next_ppmd(b)?;
                    data.push_back(first);
                    if more == 7 {
                        more = first as usize + 7;
                    } else {
                        let second = self.next_ppmd(b)?;
                        data.push_back(second);
                        more = (first as usize) << 8 | second as usize;
                    }
                }
                for _ in 0..more {
                    data.push_back(self.next_ppmd(b)?);
                }
                self.add_filter(c, || data.pop_front().ok_or(EARLY_END))?;
            }
            4 => {
                let mut distance = 0;
                for _ in 0..3 {
                    distance = distance << 8 | self.next_ppmd(b)? as u64;
                }
                let len = self.next_ppmd(b)? as usize;
                c.copy(distance + 2, len + 32)?;
            }
            5 => {
                let len = self.next_ppmd(b)? as usize;
                c.copy(1, len + 4)?;
            }
            _ => c.window.put(self.escape),
        }
        Ok(())
    }

    /// Unpacks a symbol of the codes.
    #[inline(always)]
    fn symbol<R: Read>(&mut self, b: &mut MsbReader<R>, c: &mut Common) -> Result<()> {
        let Some(codes) = &self.codes else {
            return corrupt("a RAR block without codes");
        };
        b.refill()?;
        let s = b.symbol(&codes.main)?;
        match s {
            0..256 => c.window.put(s as u8),
            271.. => {
                let (base, extra) = LENGTHS29[s - 271];
                let mut len = 3 + base as usize + b.bits(extra as u32) as usize;
                let slot = b.symbol(&codes.distance)?;
                let (base, extra) = DISTANCES29[slot];
                let mut distance = base + 1;
                if slot < 10 {
                    distance += b.bits(extra as u32);
                } else {
                    distance += b.bits(extra as u32 - 4) << 4;
                    if self.low_repeat > 0 {
                        self.low_repeat -= 1;
                    } else {
                        b.refill()?;
                        match b.symbol(&codes.low)? as u32 {
                            16 => self.low_repeat = 15,
                            low => self.low = low,
                        }
                    }
                    distance += self.low;
                }
                len += (distance >= 0x2000) as usize + (distance >= 0x40000) as usize;
                c.new_distance(distance as u64);
                c.last_len = len;
                c.copy(distance as u64, len)?;
            }
            256 => {
                if b.bits(1) == 1 {
                    self.needs_block = true;
                } else {
                    // The file ends. The next bit says if the next one has new codes.
                    self.is_done = true;
                    self.needs_block = b.bits(1) == 1;
                }
                self.has_codes = !self.needs_block;
            }
            257 => self.add_filter(c, || Ok(b.take(8)? as u8))?,
            258 => {
                if c.last_len > 0 {
                    c.copy(c.distances[0], c.last_len)?;
                }
            }
            259..263 => {
                let distance = c.old_distance(s - 259);
                let slot = b.symbol(&codes.repeat)?;
                let (base, extra) = LENGTHS29[slot];
                let len = 2 + base as usize + b.bits(extra as u32) as usize;
                c.last_len = len;
                c.copy(distance, len)?;
            }
            263..271 => {
                let (base, extra) = SHORT29[s - 263];
                let distance = base as u64 + 1 + b.bits(extra as u32) as u64;
                c.new_distance(distance);
                c.last_len = 2;
                c.copy(distance, 2)?;
            }
        }
        Ok(())
    }
}

impl Method for Method29 {
    fn decode<R: Read>(&mut self, b: &mut MsbReader<R>, c: &mut Common) -> Result<bool> {
        if self.is_done {
            // This is a new file. It goes on with the codes of the last one, if that says so.
            self.is_done = false;
            self.needs_block = !self.has_codes;
        }
        while !c.window.is_full() && !self.is_done {
            if self.needs_block {
                self.block(b)?;
            } else if self.range.is_some() {
                self.ppmd(b, c)?;
            } else {
                self.symbol(b, c)?;
            }
        }
        Ok(self.is_done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Behind the first 16 MiB of a file, the two methods differ.
    #[test]
    fn targets_far_into_a_file() {
        let offset = 0x0157_0000;
        for (wraps, target) in [
            (false, 0x40u32.wrapping_sub(offset + 1)),
            (true, 0x40u32.wrapping_sub(0x57_0001)),
        ] {
            let mut data = [0xE8, 0x40, 0, 0, 0, 0];
            x86(&mut data, offset, false, wraps);
            assert_eq!(data[1..5], target.to_le_bytes());
        }
    }
}
