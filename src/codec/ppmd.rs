//! Unpacks PPMd, variant H, as 7z and RAR use it.
//!
//! The model predicts each byte from the ones before it. It lives in a block of memory of fixed
//! size with an allocator of its own, and starts again when that is full. As the packer has the
//! same model, everything here has to happen in the same way as there, even which piece of memory
//! gets used.

use super::input::Input;
use super::window::{Decode, Window};
use crate::error::{Error, Result, corrupt};
use std::io::{self, Read};

pub(crate) const MAX_ORDER: usize = 64;
const MAX_FREQ: u32 = 124;
/// All memory is given out in multiples of this.
const UNIT: u32 = 12;
/// The size of a `State`: symbol, frequency, and the context that follows (or, below `text`,
/// where the text goes on).
const STATE: u32 = 6;
const LISTS: usize = 38;
const PERIOD_BITS: u32 = 7;
const BIN_BITS: u32 = 14;

/// How likely a symbol is that did not come yet, for some kinds of contexts.
#[derive(Clone, Copy)]
struct See {
    sum: u16,
    shift: u8,
    count: u8,
}

const DUMMY_SEE: See = See {
    sum: 0,
    shift: PERIOD_BITS as u8,
    count: 64,
};

#[derive(Clone, Copy)]
struct State {
    symbol: u8,
    freq: u8,
    next: u32,
}

/// A range decoder. 7z and RAR have different ones.
pub(crate) trait RangeDecoder {
    fn threshold(&mut self, total: u32) -> u32;
    fn decode(&mut self, start: u32, size: u32) -> Result<()>;
    /// Decodes a bit that is 0 with a probability of `size0 / 2^14`.
    fn bit(&mut self, size0: u32) -> Result<bool>;
}

/// The model. Positions in `mem` are used in place of pointers. A context has 12 bytes:
/// - 0: how many states it has, as 16 bits
/// - 2: the sum of their frequencies, as 16 bits, and at 4 the position of the states
/// - 2: or, if there is only one, the state itself
/// - 8: the context that is one byte shorter, or 0
pub(crate) struct Model {
    mem: Vec<u8>,
    size: u32,
    max_order: u32,
    min_context: u32,
    max_context: u32,
    found: u32,
    order_fall: u32,
    init_esc: u32,
    previous_success: u32,
    high_bits: u32,
    run_length: i32,
    init_run_length: i32,

    glue_count: u32,
    text: u32,
    units_start: u32,
    low_unit: u32,
    high_unit: u32,
    free: [u32; LISTS],
    index_to_units: [u8; LISTS],
    units_to_index: [u8; 128],

    ns_to_index: [u8; 256],
    ns_to_bin: [u8; 256],
    see: [[See; 16]; 25],
    bin: [[u16; 64]; 128],
}

/// The first position that is used, so that 0 can mean none.
const BASE: u32 = 4;

/// Memory that is zero, and that the system only provides once it is used.
#[allow(unsafe_code)]
fn zeroed(len: usize) -> Result<Vec<u8>> {
    let layout = std::alloc::Layout::array::<u8>(len)
        .map_err(|_| Error::Io(io::ErrorKind::OutOfMemory.into()))?;
    assert!(len > 0);
    // `vec![0; len]` would be the same, but ends the program if there is not enough memory, which
    // an archive must not be able to cause.
    // SAFETY: The layout does not have a size of 0. If the pointer is not null, it was allocated
    // by the global allocator with the layout that a `Vec<u8>` of this capacity has, and all
    // `len` bytes have a value.
    unsafe {
        let p = std::alloc::alloc_zeroed(layout);
        if p.is_null() {
            return Err(Error::Io(io::ErrorKind::OutOfMemory.into()));
        }
        Ok(Vec::from_raw_parts(p, len, len))
    }
}

impl Model {
    pub(crate) fn new(order: usize, memory: u32) -> Result<Box<Self>> {
        if !(2..=MAX_ORDER).contains(&order) || !(1 << 11..=u32::MAX - 36).contains(&memory) {
            return corrupt("wrong PPMd properties");
        }
        let mut index_to_units = [0; LISTS];
        let mut units_to_index = [0; 128];
        let mut k = 0;
        for (i, units) in index_to_units.iter_mut().enumerate() {
            let step = if i >= 12 { 4 } else { i / 4 + 1 };
            units_to_index[k..k + step].fill(i as u8);
            k += step;
            *units = k as u8;
        }
        let mut ns_to_bin = [6; 256];
        ns_to_bin[0] = 0;
        ns_to_bin[1] = 2;
        ns_to_bin[2..11].fill(4);
        let mut ns_to_index = [0, 1, 2]
            .iter()
            .copied()
            .cycle()
            .take(256)
            .collect::<Vec<u8>>();
        let (mut m, mut k) = (3, 1);
        for n in &mut ns_to_index[3..] {
            *n = m;
            k -= 1;
            if k == 0 {
                m += 1;
                k = m - 2;
            }
        }
        let mut model = Box::new(Model {
            // One unit more is the head of the list in `glue`.
            mem: zeroed((BASE + memory + UNIT) as usize)?,
            size: memory,
            max_order: order as u32,
            min_context: 0,
            max_context: 0,
            found: 0,
            order_fall: 0,
            init_esc: 0,
            previous_success: 0,
            high_bits: 0,
            run_length: 0,
            init_run_length: 0,
            glue_count: 0,
            text: 0,
            units_start: 0,
            low_unit: 0,
            high_unit: 0,
            free: [0; LISTS],
            index_to_units,
            units_to_index,
            ns_to_index: ns_to_index.try_into().expect("256 bytes"),
            ns_to_bin,
            see: [[DUMMY_SEE; 16]; 25],
            bin: [[0; 64]; 128],
        });
        model.restart();
        Ok(model)
    }

    /// Whether this can be used again after `reset`.
    pub(crate) fn has_memory(&self, memory: u32) -> bool {
        self.size == memory
    }

    pub(crate) fn reset(&mut self, order: usize) {
        self.max_order = order.clamp(2, MAX_ORDER) as u32;
        self.restart();
    }

    fn restart(&mut self) {
        self.free = [0; LISTS];
        self.text = BASE;
        self.high_unit = BASE + self.size;
        self.low_unit = self.high_unit - self.size / 8 / UNIT * 7 * UNIT;
        self.units_start = self.low_unit;
        self.glue_count = 0;

        self.order_fall = self.max_order;
        self.init_run_length = -(self.max_order.min(12) as i32) - 1;
        self.run_length = self.init_run_length;
        self.previous_success = 0;

        self.high_unit -= UNIT;
        let c = self.high_unit;
        self.min_context = c;
        self.max_context = c;
        self.found = self.low_unit;
        self.low_unit += 128 * UNIT;
        self.set16(c, 256);
        self.set16(c + 2, 257);
        self.set32(c + 4, self.found);
        self.set32(c + 8, 0);
        for i in 0..256 {
            self.set_state(
                self.found + i * STATE,
                State {
                    symbol: i as u8,
                    freq: 1,
                    next: 0,
                },
            );
        }

        const INIT_ESCAPE: [u16; 8] = [
            0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
        ];
        for (i, row) in self.bin.iter_mut().enumerate() {
            for (k, p) in row.iter_mut().enumerate() {
                *p = (1 << BIN_BITS) - INIT_ESCAPE[k % 8] / (i as u16 + 2);
            }
        }
        for (i, row) in self.see.iter_mut().enumerate() {
            let shift = PERIOD_BITS - 4;
            row.fill(See {
                sum: (5 * i as u16 + 10) << shift,
                shift: shift as u8,
                count: 4,
            });
        }
    }

    #[inline(always)]
    fn get16(&self, at: u32) -> u32 {
        let at = at as usize;
        u16::from_le_bytes([self.mem[at], self.mem[at + 1]]) as u32
    }

    #[inline(always)]
    fn set16(&mut self, at: u32, v: u32) {
        self.mem[at as usize..at as usize + 2].copy_from_slice(&(v as u16).to_le_bytes());
    }

    #[inline(always)]
    fn get32(&self, at: u32) -> u32 {
        let b = &self.mem[at as usize..at as usize + 4];
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }

    #[inline(always)]
    fn set32(&mut self, at: u32, v: u32) {
        self.mem[at as usize..at as usize + 4].copy_from_slice(&v.to_le_bytes());
    }

    #[inline(always)]
    fn state(&self, at: u32) -> State {
        let b = &self.mem[at as usize..at as usize + 6];
        State {
            symbol: b[0],
            freq: b[1],
            next: u32::from_le_bytes([b[2], b[3], b[4], b[5]]),
        }
    }

    #[inline(always)]
    fn set_state(&mut self, at: u32, s: State) {
        let b = &mut self.mem[at as usize..at as usize + 6];
        b[0] = s.symbol;
        b[1] = s.freq;
        b[2..].copy_from_slice(&s.next.to_le_bytes());
    }

    #[inline(always)]
    fn symbol(&self, state: u32) -> u8 {
        self.mem[state as usize]
    }

    #[inline(always)]
    fn freq(&self, state: u32) -> u32 {
        self.mem[state as usize + 1] as u32
    }

    #[inline(always)]
    fn set_freq(&mut self, state: u32, freq: u32) {
        self.mem[state as usize + 1] = freq as u8;
    }

    #[inline(always)]
    fn count(&self, context: u32) -> u32 {
        self.get16(context)
    }

    #[inline(always)]
    fn sum(&self, context: u32) -> u32 {
        self.get16(context + 2)
    }

    #[inline(always)]
    fn set_sum(&mut self, context: u32, v: u32) {
        self.set16(context + 2, v);
    }

    /// The first state of a context.
    #[inline(always)]
    fn states(&self, context: u32) -> u32 {
        if self.count(context) == 1 {
            context + 2
        } else {
            self.get32(context + 4)
        }
    }

    #[inline(always)]
    fn suffix(&self, context: u32) -> u32 {
        self.get32(context + 8)
    }

    fn find(&self, context: u32, symbol: u8) -> u32 {
        let mut s = self.states(context);
        while self.symbol(s) != symbol {
            s += STATE;
        }
        s
    }

    fn swap(&mut self, a: u32, b: u32) {
        let (x, y) = (self.state(a), self.state(b));
        self.set_state(a, y);
        self.set_state(b, x);
    }

    fn units(&self, index: usize) -> u32 {
        self.index_to_units[index] as u32
    }

    fn index(&self, units: u32) -> usize {
        self.units_to_index[units as usize - 1] as usize
    }

    fn insert(&mut self, node: u32, index: usize) {
        self.set32(node, self.free[index]);
        self.free[index] = node;
    }

    fn remove(&mut self, index: usize) -> u32 {
        let node = self.free[index];
        self.free[index] = self.get32(node);
        node
    }

    /// Puts a piece of any size into the lists, as one or two pieces.
    fn insert_units(&mut self, at: u32, units: u32) {
        let mut i = self.index(units);
        if self.units(i) != units {
            i -= 1;
            let k = self.units(i);
            self.insert(at + k * UNIT, (units - k - 1) as usize);
        }
        self.insert(at, i);
    }

    fn split(&mut self, at: u32, old: usize, new: usize) {
        let units = self.units(new);
        self.insert_units(at + units * UNIT, self.units(old) - units);
    }

    /// Joins free pieces that are next to each other. While this runs, each has a mark at 0 that
    /// is 0 (which is the number of states where contexts are), its size at 2, and the next and
    /// the previous one at 4 and 8.
    fn glue(&mut self) {
        let head = BASE + self.size;
        let mut n = head;
        self.glue_count = 255;
        for i in 0..LISTS {
            let units = self.units(i);
            let mut next = std::mem::take(&mut self.free[i]);
            while next != 0 {
                let node = next;
                next = self.get32(node);
                self.set32(node + 4, n);
                self.set32(n + 8, node);
                n = node;
                self.set16(node, 0);
                self.set16(node + 2, units);
            }
        }
        self.set16(head, 1);
        self.set32(head + 4, n);
        self.set32(n + 8, head);
        if self.low_unit != self.high_unit {
            self.set16(self.low_unit, 1);
        }
        while n != head {
            let mut units = self.get16(n + 2);
            loop {
                let other = n + units * UNIT;
                units += self.get16(other + 2);
                if self.get16(other) != 0 || units >= 1 << 16 {
                    break;
                }
                let (next, previous) = (self.get32(other + 4), self.get32(other + 8));
                self.set32(previous + 4, next);
                self.set32(next + 8, previous);
                self.set16(n + 2, units);
            }
            n = self.get32(n + 4);
        }
        n = self.get32(head + 4);
        while n != head {
            let next = self.get32(n + 4);
            let mut units = self.get16(n + 2);
            while units > 128 {
                self.insert(n, LISTS - 1);
                n += 128 * UNIT;
                units -= 128;
            }
            self.insert_units(n, units);
            n = next;
        }
    }

    fn alloc_rare(&mut self, index: usize) -> Option<u32> {
        if self.glue_count == 0 {
            self.glue();
            if self.free[index] != 0 {
                return Some(self.remove(index));
            }
        }
        match (index + 1..LISTS).find(|i| self.free[*i] != 0) {
            Some(i) => {
                let at = self.remove(i);
                self.split(at, i, index);
                Some(at)
            }
            None => {
                let bytes = self.units(index) * UNIT;
                self.glue_count = self.glue_count.wrapping_sub(1);
                if self.units_start - self.text > bytes {
                    self.units_start -= bytes;
                    Some(self.units_start)
                } else {
                    None
                }
            }
        }
    }

    fn alloc(&mut self, index: usize) -> Option<u32> {
        if self.free[index] != 0 {
            return Some(self.remove(index));
        }
        let bytes = self.units(index) * UNIT;
        if bytes <= self.high_unit - self.low_unit {
            self.low_unit += bytes;
            return Some(self.low_unit - bytes);
        }
        self.alloc_rare(index)
    }

    fn alloc_context(&mut self) -> Option<u32> {
        if self.high_unit != self.low_unit {
            self.high_unit -= UNIT;
            Some(self.high_unit)
        } else if self.free[0] != 0 {
            Some(self.remove(0))
        } else {
            self.alloc_rare(0)
        }
    }

    fn copy_units(&mut self, from: u32, to: u32, units: u32) {
        let from = from as usize;
        self.mem
            .copy_within(from..from + (units * UNIT) as usize, to as usize);
    }

    fn shrink(&mut self, at: u32, old_units: u32, new_units: u32) -> u32 {
        let (old, new) = (self.index(old_units), self.index(new_units));
        if old == new {
            return at;
        }
        if self.free[new] != 0 {
            let to = self.remove(new);
            self.copy_units(at, to, new_units);
            self.insert(at, old);
            return to;
        }
        self.split(at, old, new);
        at
    }

    /// Makes the contexts that are one byte longer. Returns None if there is no memory.
    fn create_successors(&mut self, skip: bool) -> Option<u32> {
        let mut c = self.min_context;
        let found = self.state(self.found);
        let mut path = [0u32; MAX_ORDER + 1];
        let mut n = 0;
        if !skip {
            path[0] = self.found;
            n = 1;
        }
        while self.suffix(c) != 0 {
            c = self.suffix(c);
            let s = self.find(c, found.symbol);
            let next = self.state(s).next;
            if next != found.next {
                c = next;
                if n == 0 {
                    return Some(c);
                }
                break;
            }
            path[n] = s;
            n += 1;
        }
        let symbol = self.mem[found.next as usize];
        let freq = if self.count(c) == 1 {
            self.freq(c + 2)
        } else {
            let cf = self.freq(self.find(c, symbol)) - 1;
            let s0 = self.sum(c) - self.count(c) - cf;
            1 + if 2 * cf <= s0 {
                (5 * cf > s0) as u32
            } else {
                (2 * cf + 3 * s0 - 1) / (2 * s0)
            }
        };
        let state = State {
            symbol,
            freq: freq as u8,
            next: found.next + 1,
        };
        for &s in path[..n].iter().rev() {
            let c1 = self.alloc_context()?;
            self.set16(c1, 1);
            self.set_state(c1 + 2, state);
            self.set32(c1 + 8, c);
            self.set32(s + 2, c1);
            c = c1;
        }
        Some(c)
    }

    fn update(&mut self) {
        if self.try_update().is_none() {
            self.restart();
        }
    }

    /// Adds the symbol that was found to the contexts. Returns None if there is no memory.
    fn try_update(&mut self) -> Option<()> {
        let found = self.state(self.found);
        let min_context = self.min_context;
        if (found.freq as u32) < MAX_FREQ / 4 && self.suffix(min_context) != 0 {
            let c = self.suffix(min_context);
            if self.count(c) == 1 {
                let f = self.freq(c + 2);
                if f < 32 {
                    self.set_freq(c + 2, f + 1);
                }
            } else {
                let mut s = self.find(c, found.symbol);
                if s != self.states(c) && self.freq(s) >= self.freq(s - STATE) {
                    self.swap(s, s - STATE);
                    s -= STATE;
                }
                let f = self.freq(s);
                if f < MAX_FREQ - 9 {
                    self.set_freq(s, f + 2);
                    self.set_sum(c, self.sum(c) + 2);
                }
            }
        }
        if self.order_fall == 0 {
            let c = self.create_successors(true)?;
            self.min_context = c;
            self.max_context = c;
            self.set32(self.found + 2, c);
            return Some(());
        }
        self.mem[self.text as usize] = found.symbol;
        self.text += 1;
        let mut successor = self.text;
        if self.text >= self.units_start {
            return None;
        }
        let mut next = found.next;
        if next != 0 {
            if next <= successor {
                next = self.create_successors(false)?;
            }
            self.order_fall -= 1;
            if self.order_fall == 0 {
                successor = next;
                self.text -= (self.max_context != min_context) as u32;
            }
        } else {
            self.set32(self.found + 2, successor);
            next = min_context;
        }
        let ns = self.count(min_context);
        let s0 = self
            .sum(min_context)
            .wrapping_sub(ns)
            .wrapping_sub(found.freq as u32 - 1);
        let mut c = self.max_context;
        while c != min_context {
            let ns1 = self.count(c);
            let mut sum;
            if ns1 != 1 {
                if ns1.is_multiple_of(2) {
                    let old_units = ns1 / 2;
                    let i = self.index(old_units);
                    if i != self.index(old_units + 1) {
                        let to = self.alloc(i + 1)?;
                        let from = self.states(c);
                        self.copy_units(from, to, old_units);
                        self.insert(from, i);
                        self.set32(c + 4, to);
                    }
                }
                sum = self.sum(c);
                sum += (2 * ns1 < ns) as u32 + 2 * ((4 * ns1 <= ns) && (sum <= 8 * ns1)) as u32;
            } else {
                let to = self.alloc(0)?;
                let mut s = self.state(c + 2);
                let f = s.freq as u32;
                s.freq = if f < MAX_FREQ / 4 - 1 {
                    f * 2
                } else {
                    MAX_FREQ - 4
                } as u8;
                self.set_state(to, s);
                self.set32(c + 4, to);
                sum = s.freq as u32 + self.init_esc + (ns > 3) as u32;
            }
            let mut cf = 2 * found.freq as u32 * (sum + 6);
            let sf = s0.wrapping_add(sum);
            if cf < 6 * sf {
                cf = 1 + (cf > sf) as u32 + (cf >= 4 * sf) as u32;
                sum += 3;
            } else {
                cf = 4 + (cf >= 9 * sf) as u32 + (cf >= 12 * sf) as u32 + (cf >= 15 * sf) as u32;
                sum += cf;
            }
            self.set_sum(c, sum);
            let states = self.get32(c + 4);
            let new = State {
                symbol: found.symbol,
                freq: cf as u8,
                next: successor,
            };
            self.set_state(states + ns1 * STATE, new);
            self.set16(c, ns1 + 1);
            c = self.suffix(c);
        }
        self.max_context = next;
        self.min_context = next;
        Some(())
    }

    /// Halves the frequencies of a context, and forgets states that get to 0.
    fn rescale(&mut self) {
        let c = self.min_context;
        let first = self.states(c);
        let count = self.count(c);
        // Move the state that was found to the front.
        let mut s = self.found;
        let found = self.state(s);
        while s != first {
            self.set_state(s, self.state(s - STATE));
            s -= STATE;
        }
        let mut escape = self.sum(c) - found.freq as u32;
        let adder = (self.order_fall != 0) as u32;
        let freq = (found.freq as u32 + 4 + adder) >> 1;
        self.set_state(
            first,
            State {
                freq: freq as u8,
                ..found
            },
        );
        let mut sum = freq;
        for _ in 1..count {
            s += STATE;
            let mut x = self.state(s);
            escape = escape.wrapping_sub(x.freq as u32);
            x.freq = ((x.freq as u32 + adder) >> 1) as u8;
            sum += x.freq as u32;
            let mut to = s;
            while to != first && x.freq > self.freq(to - STATE) as u8 {
                self.set_state(to, self.state(to - STATE));
                to -= STATE;
            }
            self.set_state(to, x);
        }
        if self.freq(s) == 0 {
            let mut gone = 0;
            while self.freq(s) == 0 {
                gone += 1;
                s -= STATE;
            }
            escape = escape.wrapping_add(gone);
            let left = count - gone;
            self.set16(c, left);
            let old_units = count.div_ceil(2);
            if left == 1 {
                let mut x = self.state(first);
                loop {
                    x.freq -= x.freq >> 1;
                    escape >>= 1;
                    if escape <= 1 {
                        break;
                    }
                }
                self.insert(first, self.index(old_units));
                self.found = c + 2;
                self.set_state(c + 2, x);
                return;
            }
            let new_units = left.div_ceil(2);
            if old_units != new_units {
                let at = self.shrink(first, old_units, new_units);
                self.set32(c + 4, at);
            }
        }
        self.set_sum(c, sum.wrapping_add(escape).wrapping_sub(escape >> 1));
        self.found = self.get32(c + 4);
    }

    fn next_context(&mut self) {
        let next = self.state(self.found).next;
        if self.order_fall == 0 && next > self.text {
            self.min_context = next;
            self.max_context = next;
        } else {
            self.update();
        }
    }

    /// Makes the state that was found more likely.
    fn count_found(&mut self) {
        self.set_sum(self.min_context, self.sum(self.min_context) + 4);
        let f = self.freq(self.found) + 4;
        self.set_freq(self.found, f);
    }

    /// Decodes the next byte. Returns None if the data says that it ends here.
    pub(crate) fn decode(&mut self, rc: &mut impl RangeDecoder) -> Result<Option<u8>> {
        const WRONG: Error = Error::Corrupt("impossible PPMd data");
        const EXP_ESCAPE: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];
        let high = |symbol: u8| if symbol >= 0x40 { 8 } else { 0 };
        let mut masked = [false; 256];
        let c = self.min_context;
        let count = self.count(c);
        if count != 1 {
            let mut s = self.states(c);
            let total = self.sum(c);
            let threshold = rc.threshold(total);
            let mut f = self.freq(s);
            if threshold < f {
                rc.decode(0, f)?;
                self.found = s;
                let symbol = self.symbol(s);
                self.previous_success = (2 * f > total) as u32;
                self.run_length += self.previous_success as i32;
                self.count_found();
                if self.freq(s) > MAX_FREQ {
                    self.rescale();
                }
                self.next_context();
                return Ok(Some(symbol));
            }
            self.previous_success = 0;
            let mut below = f;
            for _ in 1..count {
                s += STATE;
                f = self.freq(s);
                if below + f > threshold {
                    rc.decode(below, f)?;
                    self.found = s;
                    let symbol = self.symbol(s);
                    self.count_found();
                    if self.freq(s) > self.freq(s - STATE) {
                        self.swap(s, s - STATE);
                        self.found = s - STATE;
                        if self.freq(self.found) > MAX_FREQ {
                            self.rescale();
                        }
                    }
                    self.next_context();
                    return Ok(Some(symbol));
                }
                below += f;
            }
            if threshold >= total {
                return Err(WRONG);
            }
            self.high_bits = high(self.symbol(self.found));
            rc.decode(below, total - below)?;
            for _ in 0..count {
                masked[self.symbol(s) as usize] = true;
                s = s.wrapping_sub(STATE);
            }
        } else {
            let s = c + 2;
            let state = self.state(s);
            self.high_bits = high(self.symbol(self.found));
            let suffix_count = self.count(self.suffix(c));
            let column = self.previous_success
                + self.ns_to_bin[suffix_count as usize - 1] as u32
                + self.high_bits
                + 2 * high(state.symbol)
                + (self.run_length >> 26 & 0x20) as u32;
            let p = &mut self.bin[state.freq as usize - 1][column as usize];
            let mean = (*p + (1 << (PERIOD_BITS - 2))) >> PERIOD_BITS;
            if !rc.bit(*p as u32)? {
                *p = *p + 128 - mean;
                self.found = s;
                self.set_freq(s, state.freq as u32 + (state.freq < 128) as u32);
                self.previous_success = 1;
                self.run_length += 1;
                self.next_context();
                return Ok(Some(state.symbol));
            }
            *p -= mean;
            self.init_esc = EXP_ESCAPE[(*p >> 10) as usize] as u32;
            masked[state.symbol as usize] = true;
            self.previous_success = 0;
        }

        // The symbol did not come in this context before. Try shorter ones.
        loop {
            let masked_count = self.count(self.min_context);
            loop {
                self.order_fall += 1;
                self.min_context = self.suffix(self.min_context);
                if self.min_context == 0 {
                    return Ok(None);
                }
                if self.count(self.min_context) != masked_count {
                    break;
                }
            }
            let c = self.min_context;
            let count = self.count(c);
            let left = count - masked_count;
            let states = self.states(c);
            let mut total = 0;
            let mut n = 0;
            let mut candidates = [0u32; 256];
            for i in 0..count {
                let s = states + i * STATE;
                if !masked[self.symbol(s) as usize] {
                    total += self.freq(s);
                    candidates[n] = s;
                    n += 1;
                }
            }
            let mut dummy = DUMMY_SEE;
            let (see, escape) = if count != 256 {
                let wider = self.count(self.suffix(c)).wrapping_sub(count);
                let column = (left < wider) as u32
                    + 2 * (self.sum(c) < 11 * count) as u32
                    + 4 * (masked_count > left) as u32
                    + self.high_bits;
                let row = self.ns_to_index[left as usize - 1];
                let see = &mut self.see[row as usize][column as usize];
                let r = see.sum >> see.shift;
                see.sum -= r;
                (see, r.max(1) as u32)
            } else {
                (&mut dummy, 1)
            };
            let all = total + escape;
            let threshold = rc.threshold(all);
            if threshold < total {
                if (see.shift as u32) < PERIOD_BITS {
                    see.count = see.count.wrapping_sub(1);
                    if see.count == 0 {
                        see.sum <<= 1;
                        see.count = 3 << see.shift;
                        see.shift += 1;
                    }
                }
                let mut below = 0;
                let mut i = 0;
                let mut f = self.freq(candidates[0]);
                while below + f <= threshold {
                    below += f;
                    i += 1;
                    f = self.freq(candidates[i]);
                }
                rc.decode(below, f)?;
                self.found = candidates[i];
                let symbol = self.symbol(self.found);
                self.count_found();
                if self.freq(self.found) > MAX_FREQ {
                    self.rescale();
                }
                self.run_length = self.init_run_length;
                self.update();
                return Ok(Some(symbol));
            }
            if threshold >= all {
                return Err(WRONG);
            }
            see.sum = see.sum.wrapping_add(all as u16);
            rc.decode(total, escape)?;
            for &s in &candidates[..n] {
                masked[self.symbol(s) as usize] = true;
            }
        }
    }
}

/// The range decoder of 7z.
struct Range7z<'a, R> {
    input: &'a mut Input<R>,
    range: u32,
    code: u32,
}

impl<R: Read> Range7z<'_, R> {
    #[inline(always)]
    fn normalize(&mut self) -> Result<()> {
        while self.range < 1 << 24 {
            self.range <<= 8;
            self.code = self.code << 8 | self.input.byte()? as u32;
        }
        Ok(())
    }
}

impl<R: Read> RangeDecoder for Range7z<'_, R> {
    #[inline(always)]
    fn threshold(&mut self, total: u32) -> u32 {
        self.range /= total;
        self.code / self.range
    }

    #[inline(always)]
    fn decode(&mut self, start: u32, size: u32) -> Result<()> {
        self.code = self.code.wrapping_sub(start * self.range);
        self.range *= size;
        self.normalize()
    }

    #[inline(always)]
    fn bit(&mut self, size0: u32) -> Result<bool> {
        let bound = (self.range >> BIN_BITS) * size0;
        let bit = self.code >= bound;
        if bit {
            self.code -= bound;
            self.range -= bound;
        } else {
            self.range = bound;
        }
        self.normalize()?;
        Ok(bit)
    }
}

/// The range decoder of RAR.
pub(crate) struct RangeRar {
    low: u32,
    range: u32,
    code: u32,
}

impl RangeRar {
    pub(crate) fn start<R: Read>(input: &mut Input<R>) -> Result<Self> {
        Ok(RangeRar {
            low: 0,
            range: !0,
            code: u32::from_be_bytes(input.array()?),
        })
    }
}

/// `RangeRar` together with its input.
pub(crate) struct RarInput<'a, R>(pub(crate) &'a mut RangeRar, pub(crate) &'a mut Input<R>);

impl<R: Read> RangeDecoder for RarInput<'_, R> {
    #[inline(always)]
    fn threshold(&mut self, total: u32) -> u32 {
        // Wrong data can make this 0.
        self.0.range = (self.0.range / total).max(1);
        self.0.code / self.0.range
    }

    #[inline(always)]
    fn decode(&mut self, start: u32, size: u32) -> Result<()> {
        const BOTTOM: u32 = 1 << 15;
        let r = &mut *self.0;
        let start = start.wrapping_mul(r.range);
        r.low = r.low.wrapping_add(start);
        r.code = r.code.wrapping_sub(start);
        r.range = r.range.wrapping_mul(size);
        loop {
            if r.low ^ r.low.wrapping_add(r.range) >= 1 << 24 {
                if r.range >= BOTTOM {
                    return Ok(());
                }
                r.range = r.low.wrapping_neg() & (BOTTOM - 1);
            }
            r.code = r.code << 8 | self.1.byte()? as u32;
            r.range <<= 8;
            r.low <<= 8;
        }
    }

    fn bit(&mut self, size0: u32) -> Result<bool> {
        let bit = self.threshold(1 << BIN_BITS) >= size0;
        if bit {
            self.decode(size0, (1 << BIN_BITS) - size0)?;
        } else {
            self.decode(0, size0)?;
        }
        Ok(bit)
    }
}

/// A PPMd stream as in 7z.
pub(crate) struct Ppmd7z<R> {
    input: Input<R>,
    model: Box<Model>,
    range: u32,
    code: u32,
    started: bool,
    left: u64,
}

impl<R: Read> Ppmd7z<R> {
    pub(crate) fn new(src: R, order: usize, memory: u32, size: u64) -> Result<Self> {
        let model = Model::new(order, memory)?;
        Ok(Ppmd7z {
            input: Input::new(src),
            model,
            range: !0,
            code: 0,
            started: false,
            left: size,
        })
    }
}

impl<R: Read> Decode for Ppmd7z<R> {
    fn decode(&mut self, w: &mut Window) -> Result<bool> {
        if !self.started {
            let [first, code @ ..] = self.input.array::<5>()?;
            if first != 0 {
                return corrupt("wrong start of PPMd data");
            }
            self.code = u32::from_be_bytes(code);
            self.started = true;
        }
        let mut rc = Range7z {
            input: &mut self.input,
            range: self.range,
            code: self.code,
        };
        while self.left > 0 && !w.is_full() {
            let Some(b) = self.model.decode(&mut rc)? else {
                return corrupt("PPMd data ends too early");
            };
            w.put(b);
            self.left -= 1;
        }
        (self.range, self.code) = (rc.range, rc.code);
        Ok(self.left == 0)
    }
}
