//! Packs data as DEFLATE.
//!
//! All profiles first turn a block of data into literals and matches, and then write these with
//! the best Huffman codes for them. They differ in how they look for matches:
//! - `Fastest` only looks at one earlier place, and takes what it finds there.
//! - `Fast`, `Normal` and `Small` look at more places, and check if a match that starts a byte or
//!   two later would be better.
//! - `Smallest` finds all matches, and then the cheapest way through them.

use std::io::{self, Write};

/// How much time to spend on making files smaller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Profile {
    /// Do not pack the data at all. This is best for files that are packed already, such as
    /// pictures and videos.
    Stored,
    /// As fast as possible.
    Fastest,
    /// Fast, but smaller than `Fastest`.
    Fast,
    /// Good for most files.
    #[default]
    Normal,
    /// Smaller than `Normal`, for more time.
    Small,
    /// As small as possible, however long it takes. It is no slower to unpack.
    Smallest,
}

const WINDOW: usize = 1 << 15;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const HASH_BITS: u32 = 15;
const HASH3_BITS: u32 = 14;
/// Matches of 3 bytes from further away are not worth it.
const MAX_DISTANCE3: usize = 4096;

/// How hard to look for matches.
#[derive(Clone, Copy)]
struct Effort {
    /// How many places to look at.
    depth: u32,
    /// Do not look further after a match of this length.
    nice: usize,
    /// How many bytes later a better match may start.
    lazy: usize,
}

/// A literal, or a match with the length above 16 bits, and the distance below.
type Token = u32;

fn match_token(len: usize, distance: usize) -> Token {
    // A distance of 32768 fits, and one of 0 marks a literal.
    (len as u32) << 16 | distance as u32
}

const fn length_symbols() -> [u8; MAX_MATCH + 1] {
    let mut t = [0; MAX_MATCH + 1];
    let mut symbol = 0;
    let mut len = MIN_MATCH;
    while len < MAX_MATCH {
        let extra = if symbol < 8 { 0 } else { symbol / 4 - 1 };
        let mut i = 0;
        while i < 1 << extra && len < MAX_MATCH {
            t[len] = symbol as u8;
            len += 1;
            i += 1;
        }
        symbol += 1;
    }
    t[MAX_MATCH] = 28;
    t
}

/// The symbol of each length, less 257.
static LENGTH_SYMBOL: [u8; MAX_MATCH + 1] = length_symbols();

/// The symbol, and the number and value of the extra bits.
#[inline(always)]
fn length_code(len: usize) -> (usize, u32, u32) {
    let s = LENGTH_SYMBOL[len] as usize;
    if s < 8 || s == 28 {
        return (257 + s, 0, 0);
    }
    let extra = s as u32 / 4 - 1;
    (
        257 + s,
        extra,
        (len - MIN_MATCH) as u32 & ((1 << extra) - 1),
    )
}

#[inline(always)]
fn distance_code(distance: usize) -> (usize, u32, u32) {
    let d = distance as u32 - 1;
    if d < 4 {
        return (d as usize, 0, 0);
    }
    let extra = d.ilog2() - 1;
    (
        (2 * extra + (d >> extra)) as usize,
        extra,
        d & ((1 << extra) - 1),
    )
}

struct BitWriter {
    out: Vec<u8>,
    bits: u64,
    count: u32,
}

impl BitWriter {
    /// Adds up to 32 bits.
    #[inline(always)]
    fn put(&mut self, value: u32, n: u32) {
        self.bits |= (value as u64) << self.count;
        self.count += n;
        if self.count >= 32 {
            self.out
                .extend_from_slice(&(self.bits as u32).to_le_bytes());
            self.bits >>= 32;
            self.count -= 32;
        }
    }

    fn align(&mut self) {
        let bytes = self.count.div_ceil(8) as usize;
        self.out
            .extend_from_slice(&self.bits.to_le_bytes()[..bytes]);
        self.bits = 0;
        self.count = 0;
    }
}

/// The best lengths of up to `max` bits for a Huffman code.
fn code_lengths(counts: &[u32], max: usize, lengths: &mut [u8]) {
    lengths.fill(0);
    let mut leaves: Vec<(u64, usize)> = counts
        .iter()
        .enumerate()
        .filter(|(_, c)| **c > 0)
        .map(|(s, c)| (*c as u64, s))
        .collect();
    // Some programs do not accept codes with less than two symbols.
    let mut unused = (0..counts.len()).filter(|s| counts[*s] == 0);
    while leaves.len() < 2 {
        leaves.extend(unused.next().map(|s| (0, s)));
    }
    leaves.sort_unstable();
    let n = leaves.len();
    // This is the package-merge algorithm. Each level has the symbols, and pairs of the level
    // below. Only which ones are symbols matters in the end.
    let mut levels: Vec<Vec<bool>> = Vec::with_capacity(max);
    let mut weights: Vec<u64> = Vec::new();
    for _ in 0..max {
        let mut merged = Vec::with_capacity(2 * n);
        let mut is_leaf = Vec::with_capacity(2 * n);
        let mut pairs = weights
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| p[0] + p[1])
            .peekable();
        for &(w, _) in &leaves {
            while let Some(p) = pairs.next_if(|p| *p < w) {
                merged.push(p);
                is_leaf.push(false);
            }
            merged.push(w);
            is_leaf.push(true);
        }
        for p in pairs {
            merged.push(p);
            is_leaf.push(false);
        }
        weights = merged;
        levels.push(is_leaf);
    }
    let mut take = 2 * n - 2;
    for level in levels.iter().rev() {
        let used = level[..take].iter().filter(|l| **l).count();
        for &(_, s) in &leaves[..used] {
            lengths[s] += 1;
        }
        take = 2 * (take - used);
    }
}

/// The codes for lengths, with the first bit lowest.
fn codes(lengths: &[u8], codes: &mut [u16]) {
    let mut counts = [0u16; 16];
    for &l in lengths {
        counts[l as usize] += 1;
    }
    counts[0] = 0;
    let mut next = [0u16; 16];
    for l in 1..16 {
        next[l] = (next[l - 1] + counts[l - 1]) << 1;
    }
    for (c, &l) in codes.iter_mut().zip(lengths) {
        if l > 0 {
            *c = next[l as usize].reverse_bits() >> (16 - l);
            next[l as usize] += 1;
        }
    }
}

/// The Huffman codes of a block.
struct Codes {
    litlen_lengths: [u8; 288],
    distance_lengths: [u8; 32],
    litlen: [u16; 288],
    distance: [u16; 32],
}

impl Codes {
    fn new(litlen_lengths: [u8; 288], distance_lengths: [u8; 32]) -> Self {
        let mut c = Codes {
            litlen_lengths,
            distance_lengths,
            litlen: [0; 288],
            distance: [0; 32],
        };
        codes(&c.litlen_lengths, &mut c.litlen);
        codes(&c.distance_lengths, &mut c.distance);
        c
    }

    fn fixed() -> Self {
        let mut l = [8; 288];
        l[144..256].fill(9);
        l[256..280].fill(7);
        Self::new(l, [5; 32])
    }
}

/// How often each symbol comes in a block.
struct Counts {
    litlen: [u32; 288],
    distance: [u32; 32],
}

impl Counts {
    fn new() -> Self {
        Counts {
            litlen: [0; 288],
            distance: [0; 32],
        }
    }

    #[inline(always)]
    fn add(&mut self, t: Token) {
        let distance = (t & 0xFFFF) as usize;
        if distance == 0 {
            self.litlen[(t >> 16) as usize] += 1;
        } else {
            self.litlen[length_code((t >> 16) as usize).0] += 1;
            self.distance[distance_code(distance).0] += 1;
        }
    }

    /// The best codes for this, without the header that describes them.
    fn codes(&self) -> Codes {
        let mut litlen = [0; 288];
        let mut distance = [0; 32];
        code_lengths(&self.litlen[..286], 15, &mut litlen[..286]);
        code_lengths(&self.distance[..30], 15, &mut distance[..30]);
        Codes::new(litlen, distance)
    }

    /// The size of the block in bits with these codes.
    fn size(&self, codes: &Codes) -> u64 {
        let mut bits = 0;
        for (s, (&n, &l)) in self.litlen.iter().zip(&codes.litlen_lengths).enumerate() {
            let extra = if (265..285).contains(&s) {
                (s as u64 - 261) / 4
            } else {
                0
            };
            bits += n as u64 * (l as u64 + extra);
        }
        for (s, (&n, &l)) in self
            .distance
            .iter()
            .zip(&codes.distance_lengths)
            .enumerate()
        {
            bits += n as u64 * (l as u64 + (s as u64 / 2).saturating_sub(1));
        }
        bits
    }
}

/// The description of the codes at the start of a block.
struct Header {
    litlens: usize,
    distances: usize,
    /// Symbols, with the number and value of their extra bits.
    symbols: Vec<(u8, u8, u8)>,
    lengths: [u8; 19],
    codes: [u16; 19],
    used: usize,
}

impl Header {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    fn new(c: &Codes) -> Self {
        let used = |l: &[u8], min| {
            l.iter()
                .rposition(|l| *l > 0)
                .map_or(min, |p| (p + 1).max(min))
        };
        let litlens = used(&c.litlen_lengths[..286], 257);
        let distances = used(&c.distance_lengths[..30], 1);
        let all = [
            &c.litlen_lengths[..litlens],
            &c.distance_lengths[..distances],
        ]
        .concat();
        let mut symbols = Vec::new();
        for run in all.chunk_by(|a, b| a == b) {
            let (l, mut n) = (run[0], run.len());
            if l == 0 {
                while n >= 11 {
                    let k = n.min(138);
                    symbols.push((18, 7, (k - 11) as u8));
                    n -= k;
                }
                if n >= 3 {
                    symbols.push((17, 3, (n - 3) as u8));
                    n = 0;
                }
            } else {
                symbols.push((l, 0, 0));
                n -= 1;
                while n >= 3 {
                    let k = n.min(6);
                    symbols.push((16, 2, (k - 3) as u8));
                    n -= k;
                }
            }
            symbols.extend((0..n).map(|_| (l, 0, 0)));
        }
        let mut counts = [0; 19];
        symbols.iter().for_each(|s| counts[s.0 as usize] += 1);
        let mut h = Header {
            litlens,
            distances,
            symbols,
            lengths: [0; 19],
            codes: [0; 19],
            used: 0,
        };
        code_lengths(&counts, 7, &mut h.lengths);
        codes(&h.lengths, &mut h.codes);
        h.used = Self::ORDER
            .iter()
            .rposition(|s| h.lengths[*s] > 0)
            .map_or(4, |p| (p + 1).max(4));
        h
    }

    fn size(&self) -> u64 {
        let symbols = self
            .symbols
            .iter()
            .map(|s| (self.lengths[s.0 as usize] + s.1) as u64);
        14 + 3 * self.used as u64 + symbols.sum::<u64>()
    }

    fn write(&self, w: &mut BitWriter) {
        w.put(self.litlens as u32 - 257, 5);
        w.put(self.distances as u32 - 1, 5);
        w.put(self.used as u32 - 4, 4);
        for s in &Self::ORDER[..self.used] {
            w.put(self.lengths[*s] as u32, 3);
        }
        for &(s, bits, value) in &self.symbols {
            w.put(
                self.codes[s as usize] as u32,
                self.lengths[s as usize] as u32,
            );
            w.put(value as u32, bits as u32);
        }
    }
}

/// Finds out when the kind of data changes, so that a new block with new codes is worth it.
#[derive(Default)]
struct Splitter {
    /// How many literals and matches of a few kinds there were in the block.
    all: [u32; 10],
    /// The same for the last ones, which are not in `all`.
    new: [u32; 10],
    count: u32,
    new_count: u32,
}

impl Splitter {
    const MIN_BLOCK: usize = 5000;
    const MAX_BLOCK: usize = 300_000;

    #[inline(always)]
    fn literal(&mut self, b: u8) {
        self.new[(b >> 5 & 6 | b & 1) as usize] += 1;
        self.new_count += 1;
    }

    #[inline(always)]
    fn matched(&mut self, len: usize) {
        self.new[8 + (len >= 9) as usize] += 1;
        self.new_count += 1;
    }

    /// Whether the block should end here. `left` is how much data still follows.
    #[inline(always)]
    fn should_end(&mut self, block: usize, left: usize) -> bool {
        block >= Self::MAX_BLOCK || (self.new_count >= 512 && self.check(block, left))
    }

    fn check(&mut self, block: usize, left: usize) -> bool {
        // Very small blocks are not worth a header of their own.
        if self.count > 0 && block >= Self::MIN_BLOCK && left >= Self::MIN_BLOCK {
            let (count, new_count) = (self.count as u64, self.new_count as u64);
            let difference = self
                .all
                .iter()
                .zip(&self.new)
                .map(|(&a, &n)| (a as u64 * new_count).abs_diff(n as u64 * count));
            let difference = difference.sum::<u64>();
            let mut limit = new_count * 200 / 512 * count;
            let items = count + new_count;
            if block < 10_000 && items < 8192 {
                limit += limit * (8192 - items) / 8192;
            }
            if difference + block as u64 / 4096 * count >= limit {
                return true;
            }
        }
        self.merge();
        false
    }

    fn merge(&mut self) {
        for (a, n) in self.all.iter_mut().zip(&mut self.new) {
            *a += std::mem::take(n);
        }
        self.count += self.new_count;
        self.new_count = 0;
    }
}

#[inline(always)]
fn read4(d: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]])
}

#[inline(always)]
fn hash4(v: u32) -> usize {
    (v.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
}

#[inline(always)]
fn hash3(v: u32) -> usize {
    ((v << 8).wrapping_mul(0x9E37_79B1) >> (32 - HASH3_BITS)) as usize
}

/// How many bytes are equal from `a` and `b` on, up to `max`, if `len` of them are already.
#[inline(always)]
fn match_len(d: &[u8], a: usize, b: usize, mut len: usize, max: usize) -> usize {
    let (x, y) = (&d[a..a + max], &d[b..b + max]);
    while len + 8 <= max {
        let p = u64::from_le_bytes(x[len..len + 8].try_into().expect("8 bytes"));
        let q = u64::from_le_bytes(y[len..len + 8].try_into().expect("8 bytes"));
        if p != q {
            return len + ((p ^ q).trailing_zeros() / 8) as usize;
        }
        len += 8;
    }
    while len < max && x[len] == y[len] {
        len += 1;
    }
    len
}

/// Tables with the places of earlier data. 0 means none, so the first byte of all is not found.
struct Tables {
    hash4: Vec<u32>,
    hash3: Vec<u32>,
    /// The previous place with the same hash, by the place modulo `WINDOW`. For `Smallest`, these
    /// are two trees, with what is less and what is greater.
    links: Vec<u32>,
}

impl Tables {
    /// Moves all places down.
    fn shift(&mut self, by: usize) {
        for t in [&mut self.hash4, &mut self.hash3, &mut self.links] {
            for p in t {
                *p = p.saturating_sub(by as u32);
            }
        }
    }
}

/// Packs data, and writes it to `out`.
pub(crate) struct Deflate {
    profile: Profile,
    /// Some data that was packed already, and from `start` on new data.
    data: Vec<u8>,
    start: usize,
    capacity: usize,
    tables: Tables,
    tokens: Vec<Token>,
    counts: Counts,
    writer: BitWriter,
    /// For `Smallest`: all matches in a block, and for each position where its matches end.
    matches: Vec<(u16, u16)>,
    ends: Vec<u32>,
    costs: Vec<u32>,
    choices: Vec<Token>,
}

impl Deflate {
    pub(crate) fn new(profile: Profile) -> Self {
        // Less data at a time stays in the cache, but blocks also end where it does.
        let step = if matches!(profile, Profile::Fastest | Profile::Fast) {
            8
        } else {
            32
        };
        let (hash3, links) = match profile {
            Profile::Stored | Profile::Fastest => (0, 0),
            Profile::Smallest => (1 << HASH3_BITS, 2 * WINDOW),
            _ => (1 << HASH3_BITS, WINDOW),
        };
        Deflate {
            profile,
            data: Vec::new(),
            start: 0,
            capacity: (1 + step) * WINDOW,
            tables: Tables {
                hash4: vec![0; 1 << HASH_BITS],
                hash3: vec![0; hash3],
                links: vec![0; links],
            },
            tokens: Vec::new(),
            counts: Counts::new(),
            writer: BitWriter {
                out: Vec::new(),
                bits: 0,
                count: 0,
            },
            matches: Vec::new(),
            ends: Vec::new(),
            costs: Vec::new(),
            choices: Vec::new(),
        }
    }

    /// Prepares for other data.
    pub(crate) fn reset(&mut self) {
        self.data.clear();
        self.start = 0;
        for t in [
            &mut self.tables.hash4,
            &mut self.tables.hash3,
            &mut self.tables.links,
        ] {
            t.fill(0);
        }
        self.writer.align();
        self.writer.out.clear();
    }

    pub(crate) fn write(&mut self, mut data: &[u8], out: &mut impl Write) -> io::Result<()> {
        while !data.is_empty() {
            if self.data.len() == self.capacity {
                self.pack(false);
                out.write_all(&self.writer.out)?;
                self.writer.out.clear();
                // Places have to stay the same modulo `WINDOW`.
                let shift = (self.start - WINDOW) / WINDOW * WINDOW;
                self.data.copy_within(shift.., 0);
                self.data.truncate(self.capacity - shift);
                self.start -= shift;
                self.tables.shift(shift);
            }
            let n = data.len().min(self.capacity - self.data.len());
            self.data.extend_from_slice(&data[..n]);
            data = &data[n..];
        }
        Ok(())
    }

    /// Packs what is left, and ends the data.
    pub(crate) fn finish(&mut self, out: &mut impl Write) -> io::Result<()> {
        self.pack(true);
        self.writer.align();
        out.write_all(&self.writer.out)?;
        self.writer.out.clear();
        Ok(())
    }

    fn pack(&mut self, last: bool) {
        match self.profile {
            Profile::Stored => self.write_stored(self.start, self.data.len(), last),
            Profile::Fastest => self.pack_fastest(last),
            Profile::Fast => self.pack_lazy(
                Effort {
                    depth: 6,
                    nice: 32,
                    lazy: 1,
                },
                last,
            ),
            Profile::Normal => self.pack_lazy(
                Effort {
                    depth: 32,
                    nice: 100,
                    lazy: 1,
                },
                last,
            ),
            Profile::Small => self.pack_lazy(
                Effort {
                    depth: 250,
                    nice: MAX_MATCH,
                    lazy: 2,
                },
                last,
            ),
            Profile::Smallest => self.pack_smallest(last),
        }
    }

    fn pack_fastest(&mut self, last: bool) {
        let data = std::mem::take(&mut self.data);
        let d = &data[..];
        let end = d.len();
        let mut pos = self.start;
        loop {
            let block = pos;
            let mut split = Splitter::default();
            while pos < end && !split.should_end(pos - block, end - pos) {
                if end - pos >= 5 {
                    let v = read4(d, pos);
                    let entry = &mut self.tables.hash4[hash4(v)];
                    let old = std::mem::replace(entry, pos as u32) as usize;
                    if old > 0 && pos - old <= WINDOW && read4(d, old) == v {
                        let len = match_len(d, old, pos, 4, (end - pos).min(MAX_MATCH));
                        split.matched(len);
                        self.token(match_token(len, pos - old));
                        // A few places inside of the match are enough.
                        let next = pos + len;
                        if next + 4 <= end {
                            for p in [pos + 1, next - 2] {
                                self.tables.hash4[hash4(read4(d, p))] = p as u32;
                            }
                        }
                        pos = next;
                        continue;
                    }
                }
                split.literal(d[pos]);
                self.token((d[pos] as u32) << 16);
                pos += 1;
            }
            self.write_block(&d[block..pos], last && pos == end);
            if pos == end {
                break;
            }
        }
        self.start = end;
        self.data = data;
    }

    #[inline(always)]
    fn token(&mut self, t: Token) {
        self.counts.add(t);
        self.tokens.push(t);
    }

    /// Adds a place to the tables. Returns the last places with the same 4 and 3 bytes.
    #[inline(always)]
    fn insert(&mut self, d: &[u8], pos: usize) -> (usize, usize) {
        let v = read4(d, pos);
        let old4 = std::mem::replace(&mut self.tables.hash4[hash4(v)], pos as u32);
        let old3 = std::mem::replace(&mut self.tables.hash3[hash3(v)], pos as u32);
        self.tables.links[pos % WINDOW] = old4;
        (old4 as usize, old3 as usize)
    }

    /// Adds a place, and finds the longest match for it that is longer than `min`.
    #[inline(always)]
    fn find(
        &mut self,
        d: &[u8],
        pos: usize,
        min: usize,
        depth: u32,
        nice: usize,
    ) -> (usize, usize) {
        let max = (d.len() - pos).min(MAX_MATCH);
        if max < 4 {
            return (0, 0);
        }
        let (mut at, at3) = self.insert(d, pos);
        let mut best = (min, 0);
        if min < 3 && at3 > 0 && pos - at3 <= MAX_DISTANCE3 && d[at3..at3 + 3] == d[pos..pos + 3] {
            best = (3, pos - at3);
        }
        for _ in 0..depth {
            if at == 0 || pos - at > WINDOW || best.0 >= max {
                break;
            }
            // Only look closer if this can be longer than the best one.
            let last = best.0.max(3) - 3;
            if read4(d, at + last) == read4(d, pos + last) && read4(d, at) == read4(d, pos) {
                let len = match_len(d, at, pos, 4, max);
                if len > best.0 {
                    best = (len, pos - at);
                    if len >= nice {
                        break;
                    }
                }
            }
            let next = self.tables.links[at % WINDOW] as usize;
            // An entry of a place that is too far away was replaced by a later one.
            if next >= at {
                break;
            }
            at = next;
        }
        if best.1 == 0 { (0, 0) } else { best }
    }

    fn pack_lazy(&mut self, effort: Effort, last: bool) {
        let data = std::mem::take(&mut self.data);
        let d = &data[..];
        let end = d.len();
        let nice = effort.nice;
        let mut pos = self.start;
        loop {
            let block = pos;
            let mut split = Splitter::default();
            while pos < end && !split.should_end(pos - block, end - pos) {
                let (mut len, mut distance) = self.find(d, pos, 2, effort.depth, nice);
                if len == 0 {
                    split.literal(d[pos]);
                    self.token((d[pos] as u32) << 16);
                    pos += 1;
                    continue;
                }
                // How many places from `pos` on are in the tables.
                let mut inserted = 1;
                'better: while len < nice {
                    for later in 1..=effort.lazy {
                        if pos + later + 4 > end {
                            break 'better;
                        }
                        if inserted > later {
                            continue;
                        }
                        let depth = effort.depth >> later;
                        let (l, dist) = self.find(d, pos + later, len - 1, depth, nice);
                        inserted = later + 1;
                        // Each byte is worth about 4 bits, and each factor of 2 in distance one.
                        let gain = 4 * (l as i32 - len as i32) + distance.ilog2() as i32
                            - dist.max(1).ilog2() as i32;
                        if l > 0 && gain > if later == 1 { 2 } else { 6 } {
                            for &b in &d[pos..pos + later] {
                                split.literal(b);
                                self.token((b as u32) << 16);
                            }
                            pos += later;
                            (len, distance) = (l, dist);
                            inserted = 1;
                            continue 'better;
                        }
                    }
                    break;
                }
                split.matched(len);
                self.token(match_token(len, distance));
                for p in pos + inserted..(pos + len).min(end.saturating_sub(3)) {
                    self.insert(d, p);
                }
                pos += len;
            }
            self.write_block(&d[block..pos], last && pos == end);
            if pos == end {
                break;
            }
        }
        self.start = end;
        self.data = data;
    }

    /// Adds a place to the trees, and all matches for it to `matches`, each longer than the last.
    fn find_all(&mut self, d: &[u8], pos: usize, record: bool) {
        const DEPTH: u32 = 300;
        let max = (d.len() - pos).min(MAX_MATCH);
        if max < 4 {
            return;
        }
        let v = read4(d, pos);
        let t = &mut self.tables;
        let at3 = std::mem::replace(&mut t.hash3[hash3(v)], pos as u32) as usize;
        let mut best = 3;
        if record && at3 > 0 && pos - at3 <= WINDOW && d[at3..at3 + 3] == d[pos..pos + 3] {
            self.matches.push((3, (pos - at3) as u16));
        }
        let mut at = std::mem::replace(&mut t.hash4[hash4(v)], pos as u32) as usize;
        // Where to link the next place that is less than this one, and that is greater.
        let mut less = 2 * (pos % WINDOW);
        let mut greater = less + 1;
        let (mut less_len, mut greater_len) = (0, 0);
        let mut depth = DEPTH;
        loop {
            // A place exactly `WINDOW` back has the same entry in `links` as this one.
            if at == 0 || pos - at >= WINDOW || depth == 0 {
                t.links[less] = 0;
                t.links[greater] = 0;
                return;
            }
            depth -= 1;
            let known = less_len.min(greater_len);
            debug_assert!(d[at..at + known] == d[pos..pos + known]);
            let len = match_len(d, at, pos, known, max);
            let node = 2 * (at % WINDOW);
            if len > best {
                best = len;
                if record {
                    self.matches.push((len as u16, (pos - at) as u16));
                }
            }
            if len == max {
                // This place takes over what the other one had.
                t.links[less] = t.links[node];
                t.links[greater] = t.links[node + 1];
                return;
            }
            if d[at + len] < d[pos + len] {
                t.links[less] = at as u32;
                less = node + 1;
                at = t.links[less] as usize;
                less_len = len;
            } else {
                t.links[greater] = at as u32;
                greater = node;
                at = t.links[greater] as usize;
                greater_len = len;
            }
        }
    }

    fn pack_smallest(&mut self, last: bool) {
        let data = std::mem::take(&mut self.data);
        let d = &data[..];
        // The trees are sorted by the next `MAX_MATCH` bytes, so all of these must be known. What
        // is left here comes again with more data behind it.
        let end = if last { d.len() } else { d.len() - MAX_MATCH };
        let mut pos = self.start;
        loop {
            let block = pos;
            let mut split = Splitter::default();
            // For the splitter, act as if always the longest match was taken.
            let mut next = pos;
            self.matches.clear();
            self.ends.clear();
            while pos < end {
                if pos == next && split.should_end(pos - block, end - pos) {
                    break;
                }
                self.find_all(d, pos, true);
                let first = self.ends.last().copied().unwrap_or(0) as usize;
                self.ends.push(self.matches.len() as u32);
                let len = self.matches[first..].last().map_or(0, |m| m.0 as usize);
                if pos == next {
                    if len >= 4 {
                        split.matched(len);
                        next = pos + len;
                    } else {
                        split.literal(d[pos]);
                        next = pos + 1;
                    }
                }
                pos += 1;
                if len == MAX_MATCH {
                    // Nothing is better than this one. Do not spend time on the places inside.
                    for _ in 1..MAX_MATCH.min(end + 1 - pos) {
                        self.find_all(d, pos, false);
                        self.ends.push(self.matches.len() as u32);
                        pos += 1;
                    }
                    next = pos;
                }
            }
            self.cheapest_path(&d[block..pos]);
            self.write_block(&d[block..pos], last && pos == end);
            if pos == end {
                break;
            }
        }
        self.start = end;
        self.data = data;
    }

    /// Chooses the literals and matches that need the fewest bits.
    ///
    /// What they need depends on the codes, which depend on what is chosen. So this starts with a
    /// guess, and then tries again with the codes that fit the last choice.
    fn cheapest_path(&mut self, d: &[u8]) {
        const ROUNDS: usize = 10;
        /// Costs are in parts of a bit.
        const BIT: f32 = 64.0;
        let mut litlen = [0u32; 288];
        let mut distance = [0u32; 32];
        // The first guess for matches is about what they usually cost.
        let mut seen = [0u32; 256];
        d.iter().for_each(|b| seen[*b as usize] += 1);
        for (cost, n) in litlen.iter_mut().zip(seen) {
            let bits = (d.len().max(1) as f32 / n.max(1) as f32)
                .log2()
                .clamp(2.0, 12.0);
            *cost = (bits * BIT) as u32;
        }
        litlen[256..].fill((7.0 * BIT) as u32);
        distance.fill((5.0 * BIT) as u32);

        let mut best: Option<(u64, Vec<Token>)> = None;
        for _ in 0..ROUNDS {
            self.find_path(d, &litlen, &distance);
            let mut counts = Counts::new();
            counts.litlen[256] = 1;
            let mut pos = 0;
            self.tokens.clear();
            while pos < d.len() {
                let t = self.choices[pos];
                self.tokens.push(t);
                counts.add(t);
                pos += if t & 0xFFFF == 0 {
                    1
                } else {
                    (t >> 16) as usize
                };
            }
            let codes = counts.codes();
            let size = counts.size(&codes) + Header::new(&codes).size();
            let old_size = best.as_ref().map_or(u64::MAX, |b| b.0);
            if size < old_size {
                best = Some((size, self.tokens.clone()));
            }
            // It never gets much better after a round without much gain.
            if size > old_size - old_size / 10_000 {
                break;
            }
            // Use the real information content, as code lengths are only whole bits. Symbols that
            // did not come get a cost too, so that they have a chance.
            let update = |costs: &mut [u32], counts: &[u32]| {
                let total = counts.iter().sum::<u32>().max(1) as f32;
                for (c, &n) in costs.iter_mut().zip(counts) {
                    let bits = if n > 0 {
                        (total / n as f32).log2()
                    } else {
                        total.log2() + 1.0
                    };
                    *c = (bits.clamp(1.0, 15.0) * BIT) as u32;
                }
            };
            update(&mut litlen, &counts.litlen);
            update(&mut distance, &counts.distance);
        }
        let tokens = best.map(|b| b.1).unwrap_or_default();
        self.tokens.clear();
        tokens.iter().for_each(|t| self.token(*t));
    }

    /// Sets `choices` for given costs, from the end to the start.
    fn find_path(&mut self, d: &[u8], litlen: &[u32; 288], distance: &[u32; 32]) {
        let mut len_costs = [0u32; MAX_MATCH + 1];
        for (len, c) in len_costs.iter_mut().enumerate().skip(MIN_MATCH) {
            let (s, extra, _) = length_code(len);
            *c = litlen[s] + extra * 64;
        }
        let n = d.len();
        self.costs.clear();
        self.costs.resize(n + 1, 0);
        self.choices.clear();
        self.choices.resize(n, 0);
        for pos in (0..n).rev() {
            let mut best = litlen[d[pos] as usize] + self.costs[pos + 1];
            let mut choice = (d[pos] as u32) << 16;
            let first = if pos == 0 {
                0
            } else {
                self.ends[pos - 1] as usize
            };
            let mut from = MIN_MATCH;
            for &(len, dist) in &self.matches[first..self.ends[pos] as usize] {
                let (s, extra, _) = distance_code(dist as usize);
                let base = distance[s] + extra * 64;
                // The match can also be used for a shorter one. Blocks end where it does not
                // have to, so it can be too long.
                let to = (len as usize).min(n - pos);
                if from <= to {
                    let costs = &self.costs[pos + from..=pos + to];
                    for (i, (&after, &c)) in costs.iter().zip(&len_costs[from..=to]).enumerate() {
                        let cost = base + c + after;
                        if cost < best {
                            best = cost;
                            choice = match_token(from + i, dist as usize);
                        }
                    }
                }
                from = from.max(to + 1);
            }
            self.costs[pos] = best;
            self.choices[pos] = choice;
        }
    }

    /// Writes the tokens as a block, in the way that is the smallest. `d` is the same data.
    fn write_block(&mut self, d: &[u8], last: bool) {
        self.counts.litlen[256] = 1;
        let dynamic = self.counts.codes();
        let header = Header::new(&dynamic);
        let fixed = Codes::fixed();
        let dynamic_size = self.counts.size(&dynamic) + header.size();
        let fixed_size = self.counts.size(&fixed);
        // Up to 7 bits to get to a full byte are not counted.
        let stored_size = d.len() as u64 * 8 + 32 * (d.len() as u64).div_ceil(0xFFFF).max(1);
        let w = &mut self.writer;
        if stored_size <= dynamic_size.min(fixed_size) {
            stored(w, d, last);
        } else {
            let codes = if fixed_size <= dynamic_size {
                &fixed
            } else {
                &dynamic
            };
            w.put(last as u32, 1);
            if fixed_size <= dynamic_size {
                w.put(1, 2);
            } else {
                w.put(2, 2);
                header.write(w);
            }
            for &t in &self.tokens {
                let dist = (t & 0xFFFF) as usize;
                let value = (t >> 16) as usize;
                if dist == 0 {
                    w.put(
                        codes.litlen[value] as u32,
                        codes.litlen_lengths[value] as u32,
                    );
                } else {
                    let (s, extra, bits) = length_code(value);
                    let len = codes.litlen_lengths[s] as u32;
                    w.put(codes.litlen[s] as u32 | bits << len, len + extra);
                    let (s, extra, bits) = distance_code(dist);
                    let len = codes.distance_lengths[s] as u32;
                    w.put(codes.distance[s] as u32 | bits << len, len + extra);
                }
            }
            w.put(codes.litlen[256] as u32, codes.litlen_lengths[256] as u32);
        }
        self.tokens.clear();
        self.counts = Counts::new();
    }

    fn write_stored(&mut self, from: usize, to: usize, last: bool) {
        stored(&mut self.writer, &self.data[from..to], last);
        self.start = to;
    }
}

/// Writes blocks without packing.
fn stored(w: &mut BitWriter, d: &[u8], last: bool) {
    let mut chunks = d.chunks(0xFFFF).peekable();
    loop {
        let chunk = chunks.next().unwrap_or(&[]);
        let is_end = chunks.peek().is_none();
        w.put((last && is_end) as u32, 1);
        w.put(0, 2);
        w.align();
        w.out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        w.out
            .extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
        w.out.extend_from_slice(chunk);
        if is_end {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::inflate::Inflate;
    use crate::codec::window::Decoded;
    use std::io::Read;

    const ALL: [Profile; 6] = [
        Profile::Stored,
        Profile::Fastest,
        Profile::Fast,
        Profile::Normal,
        Profile::Small,
        Profile::Smallest,
    ];

    fn round_trip(data: &[u8], profile: Profile, step: usize) -> usize {
        // The end of the buffer is where most can go wrong, so also try one that ends often.
        pack_and_unpack(
            data,
            Deflate {
                capacity: 3 * WINDOW,
                ..Deflate::new(profile)
            },
            step,
        );
        pack_and_unpack(data, Deflate::new(profile), step)
    }

    fn pack_and_unpack(data: &[u8], mut d: Deflate, step: usize) -> usize {
        let mut packed = Vec::new();
        for part in data.chunks(step) {
            d.write(part, &mut packed).unwrap();
        }
        d.finish(&mut packed).unwrap();
        let window = Inflate::<&[u8]>::window().unwrap();
        let mut out = Vec::new();
        Decoded::new(Inflate::new(&packed[..], false), window)
            .read_to_end(&mut out)
            .unwrap();
        assert!(out == data, "{:?} with {} bytes", d.profile, data.len());
        packed.len()
    }

    /// Data with repeats at many distances and of many lengths.
    fn sample(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed;
        let mut random = move |n: usize| {
            x = x
                .wrapping_mul(0x5851_F42D_4C95_7F2D)
                .wrapping_add(0x1405_7B7E_F767_814F);
            (x >> 33) as usize % n
        };
        let mut d: Vec<u8> = Vec::new();
        while d.len() < len {
            let bits = random(17);
            let distance = 1 + random(1 << bits);
            if distance <= d.len() && random(3) > 0 {
                let bits = random(10);
                for _ in 0..1 + random(1 << bits) {
                    d.push(d[d.len() - distance]);
                }
            } else {
                let letters = 1 + random(256);
                (0..random(20)).for_each(|_| d.push(random(letters) as u8));
            }
        }
        d.truncate(len);
        d
    }

    #[test]
    fn round_trips() {
        for p in ALL {
            for len in [
                0, 1, 2, 3, 4, 5, 8, 257, 258, 259, 300, 32_768, 65_535, 65_536, 200_000,
            ] {
                round_trip(&vec![7; len], p, 1 << 16);
                round_trip(&sample(len, len as u64), p, 1000);
            }
            // More than one buffer.
            round_trip(&sample(2_500_000, 1), p, 99_999);
            // Something like text, with phrases that are the same for a while.
            let words: Vec<Vec<u8>> = (0..300).map(|i| sample(2 + i % 9, i as u64)).collect();
            let order = sample(700_000, 5);
            let long = order
                .iter()
                .flat_map(|i| words[*i as usize].clone())
                .collect::<Vec<_>>();
            round_trip(&long, p, 1 << 16);
            round_trip(&vec![0; 2_500_000], p, usize::MAX);
        }
    }

    #[test]
    fn slower_profiles_are_smaller() {
        let data: Vec<u8> = (0..60_000u32)
            .flat_map(|i| format!("{} Calypso {}\n", i * i % 977, i % 13).into_bytes())
            .collect();
        let sizes = ALL.map(|p| round_trip(&data, p, 1 << 16));
        assert!(sizes.is_sorted_by(|a, b| a >= b), "{sizes:?}");
    }

    #[test]
    fn length_limited_codes() {
        // Fibonacci numbers make the longest codes.
        let mut counts = [1u32; 40];
        for i in 2..40 {
            counts[i] = counts[i - 1] + counts[i - 2];
        }
        for max in [6, 7, 15] {
            let mut lengths = [0; 40];
            code_lengths(&counts, max, &mut lengths);
            assert!(lengths.iter().all(|l| (1..=max as u8).contains(l)));
            assert_eq!(
                lengths.iter().map(|l| 1 << (max as u8 - l)).sum::<u32>(),
                1 << max
            );
        }
    }
}
