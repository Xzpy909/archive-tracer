//! Filters that programs were passed through to compress better. They turn the relative targets
//! of jumps into absolute ones, and this turns them back.

use std::io::{self, Read};

const SIZE: usize = 1 << 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Branch {
    X86,
    Ppc,
    Ia64,
    Arm,
    ArmThumb,
    Sparc,
    Arm64,
}

pub(crate) enum Filter {
    /// Every byte is the difference to the one this far back.
    Delta { history: Vec<u8>, pos: usize },
    Branch {
        kind: Branch,
        address: u32,
        x86_state: u32,
    },
}

impl Filter {
    pub(crate) fn delta(distance: usize) -> Self {
        Filter::Delta {
            history: vec![0; distance],
            pos: 0,
        }
    }

    pub(crate) fn branch(kind: Branch, address: u32) -> Self {
        Filter::Branch {
            kind,
            address,
            x86_state: 0,
        }
    }

    /// Changes data in place. Returns how much is final. The rest must come again, with more
    /// data behind it, or stay as it is at the end.
    fn apply(&mut self, data: &mut [u8]) -> usize {
        match self {
            Filter::Delta { history, pos } => {
                for b in data.iter_mut() {
                    *b = b.wrapping_add(history[*pos]);
                    history[*pos] = *b;
                    *pos += 1;
                    if *pos == history.len() {
                        *pos = 0;
                    }
                }
                data.len()
            }
            Filter::Branch {
                kind,
                address,
                x86_state,
            } => {
                let n = match kind {
                    Branch::X86 => x86(data, *address, x86_state),
                    Branch::Ppc => ppc(data, *address),
                    Branch::Ia64 => ia64(data, *address),
                    Branch::Arm => arm(data, *address),
                    Branch::ArmThumb => arm_thumb(data, *address),
                    Branch::Sparc => sparc(data, *address),
                    Branch::Arm64 => arm64(data, *address),
                };
                *address = address.wrapping_add(n as u32);
                n
            }
        }
    }
}

/// Passes what it reads through a filter.
pub(crate) struct Filtered<R> {
    src: R,
    filter: Filter,
    buf: Box<[u8]>,
    pos: usize,
    /// Up to here the data was changed.
    ready: usize,
    end: usize,
    eof: bool,
    /// An error to return after the data before it.
    failed: Option<io::Error>,
}

impl<R: Read> Filtered<R> {
    pub(crate) fn new(src: R, filter: Filter) -> Self {
        let buf = vec![0; SIZE].into_boxed_slice();
        Filtered {
            src,
            filter,
            buf,
            pos: 0,
            ready: 0,
            end: 0,
            eof: false,
            failed: None,
        }
    }

    pub(crate) fn into_inner(self) -> R {
        self.src
    }
}

impl<R: Read> Read for Filtered<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.ready && !(self.eof && self.pos == self.end) {
            if let Some(e) = self.failed.take() {
                return Err(e);
            }
            self.buf.copy_within(self.ready..self.end, 0);
            self.end -= self.ready;
            (self.pos, self.ready) = (0, 0);
            while self.end < SIZE && !self.eof && self.failed.is_none() {
                match self.src.read(&mut self.buf[self.end..]) {
                    Ok(0) => self.eof = true,
                    Ok(n) => self.end += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => self.failed = Some(e),
                }
            }
            self.ready = self.filter.apply(&mut self.buf[..self.end]);
            if self.eof {
                self.ready = self.end;
            }
        }
        let n = out.len().min(self.ready - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn x86(data: &mut [u8], address: u32, state: &mut u32) -> usize {
    // Addresses close to a program's own code start with one of these bytes.
    let near = |b: u8| b == 0 || b == 0xFF;
    const BIT: [u32; 8] = [0, 1, 2, 2, 3, 3, 3, 3];
    const ALLOWED: [bool; 8] = [true, true, true, false, true, false, false, false];
    if data.len() < 5 {
        return 0;
    }
    let address = address.wrapping_add(5);
    let limit = data.len() - 4;
    let mut mask = *state;
    let mut pos = 0;
    let mut previous = usize::MAX;
    loop {
        while pos < limit && data[pos] & 0xFE != 0xE8 {
            pos += 1;
        }
        if pos >= limit {
            break;
        }
        let gap = pos.wrapping_sub(previous);
        previous = pos;
        if gap > 3 {
            mask = 0;
        } else {
            mask = (mask << (gap - 1)) & 7;
            if mask != 0 {
                let b = data[pos + 4 - BIT[mask as usize] as usize];
                if !ALLOWED[mask as usize] || near(b) {
                    mask = (mask << 1) & 7 | 1;
                    pos += 1;
                    continue;
                }
            }
        }
        let operand = &mut data[pos + 1..pos + 5];
        if near(operand[3]) {
            let mut src = u32::from_le_bytes([operand[0], operand[1], operand[2], operand[3]]);
            let mut dest;
            loop {
                dest = src.wrapping_sub(address.wrapping_add(pos as u32));
                if mask == 0 {
                    break;
                }
                let index = BIT[mask as usize] * 8;
                if !near((dest >> (24 - index)) as u8) {
                    break;
                }
                src = dest ^ ((1u32 << (32 - index)) - 1);
            }
            let top = (dest >> 24 & 1).wrapping_neg() << 24;
            operand.copy_from_slice(&(dest & 0xFF_FFFF | top).to_le_bytes());
            pos += 5;
        } else {
            mask = (mask << 1) & 7 | 1;
            pos += 1;
        }
    }
    let gap = pos.wrapping_sub(previous);
    *state = if gap > 3 { 0 } else { (mask << (gap - 1)) & 7 };
    pos
}

/// Calls `f` for every full word of 4 bytes, with its address.
fn words(data: &mut [u8], address: u32, mut f: impl FnMut(&mut [u8; 4], u32)) -> usize {
    let mut n = 0;
    for w in data.as_chunks_mut::<4>().0 {
        f(w, address.wrapping_add(n));
        n += 4;
    }
    n as usize
}

fn ppc(data: &mut [u8], address: u32) -> usize {
    words(data, address, |b, address| {
        let v = u32::from_be_bytes(*b);
        if v & 0xFC00_0003 == 0x4800_0001 {
            let dest = (v & 0x03FF_FFFC).wrapping_sub(address);
            *b = (0x4800_0001 | dest & 0x03FF_FFFC).to_be_bytes();
        }
    })
}

fn arm(data: &mut [u8], address: u32) -> usize {
    words(data, address, |b, address| {
        if b[3] == 0xEB {
            let src = u32::from_le_bytes([b[0], b[1], b[2], 0]) << 2;
            let dest = src.wrapping_sub(address.wrapping_add(8)) >> 2;
            b[..3].copy_from_slice(&dest.to_le_bytes()[..3]);
        }
    })
}

fn sparc(data: &mut [u8], address: u32) -> usize {
    words(data, address, |b, address| {
        let v = u32::from_be_bytes(*b);
        if v >> 22 == 0x100 || v >> 22 == 0x1FF {
            let dest = (v << 2).wrapping_sub(address) >> 2;
            let sign = (dest >> 22 & 1).wrapping_neg() << 22 & 0x3FFF_FFFF;
            *b = (sign | dest & 0x3F_FFFF | 0x4000_0000).to_be_bytes();
        }
    })
}

fn arm64(data: &mut [u8], address: u32) -> usize {
    words(data, address, |b, address| {
        let v = u32::from_le_bytes(*b);
        if v >> 26 == 0x25 {
            let dest = v.wrapping_sub(address >> 2);
            *b = (0x9400_0000 | dest & 0x03FF_FFFF).to_le_bytes();
        } else if v & 0x9F00_0000 == 0x9000_0000 {
            let src = v >> 29 & 3 | v >> 3 & 0x1F_FFFC;
            if src.wrapping_add(0x2_0000) & 0x1C_0000 == 0 {
                let dest = src.wrapping_sub(address >> 12);
                let v = v & 0x9000_001F
                    | (dest & 3) << 29
                    | (dest & 0x3_FFFC) << 3
                    | (dest & 0x2_0000).wrapping_neg() & 0xE0_0000;
                *b = v.to_le_bytes();
            }
        }
    })
}

fn arm_thumb(data: &mut [u8], address: u32) -> usize {
    let mut i = 0;
    while i + 4 <= data.len() {
        let b = &mut data[i..i + 4];
        if b[1] & 0xF8 == 0xF0 && b[3] & 0xF8 == 0xF8 {
            let high = u16::from_le_bytes([b[0], b[1]]) as u32 & 0x7FF;
            let low = u16::from_le_bytes([b[2], b[3]]) as u32 & 0x7FF;
            let src = (high << 11 | low) << 1;
            let dest = src.wrapping_sub(address.wrapping_add(i as u32 + 4)) >> 1;
            let high = 0xF000 | (dest >> 11 & 0x7FF) as u16;
            let low = 0xF800 | (dest & 0x7FF) as u16;
            b[..2].copy_from_slice(&high.to_le_bytes());
            b[2..].copy_from_slice(&low.to_le_bytes());
            i += 2;
        }
        i += 2;
    }
    i
}

fn ia64(data: &mut [u8], address: u32) -> usize {
    /// Which of the three instructions of a bundle can be jumps, by its kind.
    const SLOTS: [u8; 32] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4,
        0, 0,
    ];
    let mut done = 0;
    for bundle in data.as_chunks_mut::<16>().0 {
        let slots = SLOTS[(bundle[0] & 31) as usize];
        for slot in (0..3).filter(|s| slots >> s & 1 == 1) {
            let bit = 5 + 41 * slot;
            let place = &mut bundle[bit / 8..bit / 8 + 6];
            let mut all = [0; 8];
            all[..6].copy_from_slice(place);
            let all = u64::from_le_bytes(all);
            let mut v = all >> (bit % 8);
            if v >> 37 & 15 == 5 && v >> 9 & 7 == 0 {
                let src = ((v >> 13 & 0xF_FFFF) | (v >> 36 & 1) << 20) as u32;
                let dest = ((src << 4).wrapping_sub(address.wrapping_add(done as u32)) >> 4) as u64;
                v &= !(0x8F_FFFF << 13);
                v |= (dest & 0xF_FFFF) << 13 | (dest & 0x10_0000) << 16;
                let all = all & ((1 << (bit % 8)) - 1) | v << (bit % 8);
                place.copy_from_slice(&all.to_le_bytes()[..6]);
            }
        }
        done += 16;
    }
    done
}
