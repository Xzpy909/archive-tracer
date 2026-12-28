//! The checksums that archives contain.

use crate::crypto::rar::hidden_checksum;

const fn crc32_tables() -> [[u32; 256]; 16] {
    let mut t = [[0u32; 256]; 16];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg());
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut n = 1;
    while n < 16 {
        let mut i = 0;
        while i < 256 {
            let c = t[n - 1][i];
            t[n][i] = (c >> 8) ^ t[0][(c & 255) as usize];
            i += 1;
        }
        n += 1;
    }
    t
}

const fn crc64_tables() -> [[u64; 256]; 8] {
    let mut t = [[0u64; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u64;
        let mut k = 0;
        while k < 8 {
            c = (c >> 1) ^ (0xC96C_5795_D787_0F42 & (c & 1).wrapping_neg());
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut n = 1;
    while n < 8 {
        let mut i = 0;
        while i < 256 {
            let c = t[n - 1][i];
            t[n][i] = (c >> 8) ^ t[0][(c & 255) as usize];
            i += 1;
        }
        n += 1;
    }
    t
}

static CRC32: [[u32; 256]; 16] = crc32_tables();
static CRC64: [[u64; 256]; 8] = crc64_tables();

/// CRC-32 as in ZIP, gzip, 7z and RAR. Start with 0 and pass the previous result to continue.
pub(crate) fn crc32(crc: u32, data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    if data.len() >= 128
        && is_x86_feature_detected!("pclmulqdq")
        && is_x86_feature_detected!("sse4.1")
    {
        let (blocks, rest) = data.split_at(data.len() / 16 * 16);
        // SAFETY: The processor has the features, as was just checked.
        #[allow(unsafe_code)]
        let c = unsafe { crc32_clmul(!crc, blocks) };
        return crc32_table(!c, rest);
    }
    crc32_table(crc, data)
}

/// Works on 64 bytes at a time, with multiplications without carry. The method is described in
/// "Fast CRC Computation for Generic Polynomials Using PCLMULQDQ Instruction" by Intel.
///
/// In measurements, this made it 1.2 times as fast to unpack a ZIP archive with text, and almost 3
/// times if the archive was not packed.
///
/// `crc` and the result are inverted. `data` must be at least 64 bytes long, and a multiple of 16.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq,sse4.1")]
#[allow(unsafe_code)]
fn crc32_clmul(crc: u32, data: &[u8]) -> u32 {
    use std::arch::x86_64::*;
    let load = |b: &[u8; 16]| {
        // SAFETY: The reference is to 16 bytes, and this load does not need them to be aligned.
        unsafe { _mm_loadu_si128(b.as_ptr().cast()) }
    };
    // Multiplies both halves by a power of x, which moves them over the data that follows.
    let fold = |x, by, next| {
        let low = _mm_clmulepi64_si128(x, by, 0x00);
        let high = _mm_clmulepi64_si128(x, by, 0x11);
        _mm_xor_si128(_mm_xor_si128(low, high), next)
    };
    let by64 = _mm_set_epi64x(0x1_C6E4_1596, 0x1_5444_2BD4);
    let by16 = _mm_set_epi64x(0x0_CCAA_009E, 0x1_7519_97D0);
    let by8 = _mm_set_epi64x(0, 0x1_63CD_6124);
    let polynomial = _mm_set_epi64x(0x1_F701_1641, 0x1_DB71_0641);
    let low_halves = _mm_setr_epi32(!0, 0, !0, 0);

    let (blocks, _) = data.as_chunks::<16>();
    let (first, blocks) = blocks
        .split_first_chunk::<4>()
        .expect("there are at least 64 bytes");
    let mut x = first.each_ref().map(load);
    x[0] = _mm_xor_si128(x[0], _mm_cvtsi32_si128(crc as i32));
    let (blocks, rest) = blocks.as_chunks::<4>();
    for b in blocks {
        x[0] = fold(x[0], by64, load(&b[0]));
        x[1] = fold(x[1], by64, load(&b[1]));
        x[2] = fold(x[2], by64, load(&b[2]));
        x[3] = fold(x[3], by64, load(&b[3]));
    }
    let mut v = x[0];
    for next in x[1..].iter().copied().chain(rest.iter().map(load)) {
        v = fold(v, by16, next);
    }
    // From 128 bits to 64, and then to 32.
    v = _mm_xor_si128(_mm_srli_si128(v, 8), _mm_clmulepi64_si128(v, by16, 0x10));
    let low = _mm_clmulepi64_si128(_mm_and_si128(v, low_halves), by8, 0x00);
    v = _mm_xor_si128(_mm_srli_si128(v, 4), low);
    let q = _mm_clmulepi64_si128(_mm_and_si128(v, low_halves), polynomial, 0x10);
    let q = _mm_clmulepi64_si128(_mm_and_si128(q, low_halves), polynomial, 0x00);
    _mm_extract_epi32(_mm_xor_si128(v, q), 1) as u32
}

/// Adds a single byte. Unlike in `crc32`, `crc` and the result are inverted.
pub(crate) fn crc32_byte(crc: u32, b: u8) -> u32 {
    (crc >> 8) ^ CRC32[0][(crc as u8 ^ b) as usize]
}

fn crc32_table(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    let (blocks, rest) = data.as_chunks::<16>();
    for b in blocks {
        let first = c ^ u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let mut next = 0;
        for (i, &x) in first.to_le_bytes().iter().enumerate() {
            next ^= CRC32[15 - i][x as usize];
        }
        for i in 4..16 {
            next ^= CRC32[15 - i][b[i] as usize];
        }
        c = next;
    }
    for &x in rest {
        c = (c >> 8) ^ CRC32[0][((c ^ x as u32) & 255) as usize];
    }
    !c
}

/// CRC-64 as in xz.
pub(crate) fn crc64(crc: u64, data: &[u8]) -> u64 {
    let mut c = !crc;
    let (blocks, rest) = data.as_chunks::<8>();
    for b in blocks {
        let x = (c ^ u64::from_le_bytes(*b)).to_le_bytes();
        let mut next = 0;
        for i in 0..8 {
            next ^= CRC64[7 - i][x[i] as usize];
        }
        c = next;
    }
    for &x in rest {
        c = (c >> 8) ^ CRC64[0][((c ^ x as u64) & 255) as usize];
    }
    !c
}

/// Collects a stream into blocks, for the hashes that work on 64 bytes at a time.
#[derive(Clone)]
struct Blocks {
    buf: [u8; 64],
    len: usize,
    total: u64,
}

impl Blocks {
    fn new() -> Self {
        Blocks {
            buf: [0; 64],
            len: 0,
            total: 0,
        }
    }

    /// Passes on full blocks. With `keep_last`, a full block stays here until more data comes,
    /// because the last block is treated in a special way.
    fn push(&mut self, mut data: &[u8], keep_last: bool, mut f: impl FnMut(&[u8; 64], u64)) {
        while !data.is_empty() {
            if self.len == 64 {
                f(&self.buf, self.total);
                self.len = 0;
            }
            let n = data.len().min(64 - self.len);
            self.buf[self.len..self.len + n].copy_from_slice(&data[..n]);
            self.len += n;
            self.total += n as u64;
            data = &data[n..];
            if self.len == 64 && !keep_last {
                f(&self.buf, self.total);
                self.len = 0;
            }
        }
    }
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// The first words of both SHA-256 and BLAKE2s.
const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// SHA-1, which old kinds of encryption use.
#[derive(Clone)]
pub(crate) struct Sha1 {
    h: [u32; 5],
    blocks: Blocks,
}

impl Sha1 {
    pub(crate) fn new() -> Self {
        Sha1 {
            h: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
            blocks: Blocks::new(),
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        let h = &mut self.h;
        self.blocks.push(data, false, |b, _| {
            Self::compress(h, b);
        });
    }

    /// Like `update`, but leaves something else in those blocks of `data` that did not have to be
    /// joined with earlier data. Old versions of RAR depend on it.
    pub(crate) fn update_and_spoil(&mut self, data: &mut [u8]) {
        let first = data.len().min(64 - self.blocks.len);
        let (first, rest) = data.split_at_mut(first);
        self.update(first);
        let (blocks, rest) = rest.as_chunks_mut::<64>();
        for b in blocks {
            let w = Self::compress(&mut self.h, b);
            for (b, w) in b.as_chunks_mut().0.iter_mut().zip(w) {
                *b = w.to_le_bytes();
            }
            self.blocks.total += 64;
        }
        self.update(rest);
    }

    pub(crate) fn finish(mut self) -> [u8; 20] {
        let bits = self.blocks.total.wrapping_mul(8);
        self.update(&[0x80]);
        let zeros = (120 - self.blocks.len) % 64;
        self.update(&[0; 64][..zeros]);
        self.update(&bits.to_be_bytes());
        let mut out = [0; 20];
        for (o, h) in out.as_chunks_mut().0.iter_mut().zip(self.h) {
            *o = h.to_be_bytes();
        }
        out
    }

    /// Returns the last 16 words that were made from the block.
    fn compress(h: &mut [u32; 5], block: &[u8; 64]) -> [u32; 16] {
        let mut w = [0u32; 16];
        for (w, b) in w.iter_mut().zip(block.as_chunks().0) {
            *w = u32::from_be_bytes(*b);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *h;
        for i in 0..80 {
            if i >= 16 {
                let x = w[(i + 13) % 16] ^ w[(i + 8) % 16] ^ w[(i + 2) % 16] ^ w[i % 16];
                w[i % 16] = x.rotate_left(1);
            }
            let (f, k) = match i / 20 {
                0 => (d ^ (b & (c ^ d)), 0x5A827999),
                1 => (b ^ c ^ d, 0x6ED9EBA1),
                2 => ((b & c) | (d & (b | c)), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i % 16]);
            (a, b, c, d, e) = (next, a, b.rotate_left(30), c, d);
        }
        for (h, v) in h.iter_mut().zip([a, b, c, d, e]) {
            *h = h.wrapping_add(v);
        }
        w
    }
}

/// SHA-256, which xz and several kinds of encryption use.
#[derive(Clone)]
pub(crate) struct Sha256 {
    h: [u32; 8],
    blocks: Blocks,
}

impl Sha256 {
    pub(crate) fn new() -> Self {
        Sha256 {
            h: IV,
            blocks: Blocks::new(),
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        let h = &mut self.h;
        self.blocks.push(data, false, |b, _| Self::compress(h, b));
    }

    pub(crate) fn finish(mut self) -> [u8; 32] {
        let bits = self.blocks.total.wrapping_mul(8);
        self.update(&[0x80]);
        let zeros = (120 - self.blocks.len) % 64;
        self.update(&[0; 64][..zeros]);
        self.update(&bits.to_be_bytes());
        let mut out = [0; 32];
        for (o, h) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.h) {
            o.copy_from_slice(&h.to_be_bytes());
        }
        out
    }

    fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (w, b) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *w = u32::from_be_bytes(*b);
        }
        for i in 16..64 {
            let a = w[i - 15];
            let b = w[i - 2];
            let s0 = a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3);
            let s1 = b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = *h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            v.rotate_right(1);
            v[4] = v[4].wrapping_add(t1);
            v[0] = t1.wrapping_add(s0).wrapping_add(maj);
        }
        for (h, v) in h.iter_mut().zip(v) {
            *h = h.wrapping_add(v);
        }
    }
}

const SIGMA: [[u8; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// One node of the BLAKE2sp tree.
#[derive(Clone)]
struct Blake2s {
    h: [u32; 8],
    blocks: Blocks,
    last_node: bool,
}

impl Blake2s {
    /// A node of a tree with 8 leaves and a depth of 2, with 32 byte hashes.
    fn node(offset: u32, depth: u32, last_node: bool) -> Self {
        let mut h = IV;
        h[0] ^= 0x0208_0020;
        h[2] ^= offset;
        h[3] ^= depth << 16 | 32 << 24;
        Blake2s {
            h,
            blocks: Blocks::new(),
            last_node,
        }
    }

    fn update(&mut self, data: &[u8]) {
        let h = &mut self.h;
        self.blocks
            .push(data, true, |b, total| Self::compress(h, b, total, 0, 0));
    }

    fn finish(mut self) -> [u8; 32] {
        let len = self.blocks.len;
        self.blocks.buf[len..].fill(0);
        let f1 = if self.last_node { !0 } else { 0 };
        Self::compress(&mut self.h, &self.blocks.buf, self.blocks.total, !0, f1);
        let mut out = [0; 32];
        for (o, h) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.h) {
            o.copy_from_slice(&h.to_le_bytes());
        }
        out
    }

    fn compress(h: &mut [u32; 8], block: &[u8; 64], total: u64, f0: u32, f1: u32) {
        let mut m = [0u32; 16];
        for (m, b) in m.iter_mut().zip(block.as_chunks::<4>().0) {
            *m = u32::from_le_bytes(*b);
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= total as u32;
        v[13] ^= (total >> 32) as u32;
        v[14] ^= f0;
        v[15] ^= f1;
        const LANES: [[usize; 4]; 8] = [
            [0, 4, 8, 12],
            [1, 5, 9, 13],
            [2, 6, 10, 14],
            [3, 7, 11, 15],
            [0, 5, 10, 15],
            [1, 6, 11, 12],
            [2, 7, 8, 13],
            [3, 4, 9, 14],
        ];
        for s in &SIGMA {
            for (i, &[a, b, c, d]) in LANES.iter().enumerate() {
                let x = m[s[2 * i] as usize];
                let y = m[s[2 * i + 1] as usize];
                v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
                v[d] = (v[d] ^ v[a]).rotate_right(16);
                v[c] = v[c].wrapping_add(v[d]);
                v[b] = (v[b] ^ v[c]).rotate_right(12);
                v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
                v[d] = (v[d] ^ v[a]).rotate_right(8);
                v[c] = v[c].wrapping_add(v[d]);
                v[b] = (v[b] ^ v[c]).rotate_right(7);
            }
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }
}

/// BLAKE2sp, which RAR can use.
#[derive(Clone)]
pub(crate) struct Blake2sp {
    leaves: [Blake2s; 8],
    pos: usize,
}

impl Blake2sp {
    pub(crate) fn new() -> Self {
        Blake2sp {
            leaves: std::array::from_fn(|i| Blake2s::node(i as u32, 0, i == 7)),
            pos: 0,
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let n = data.len().min(64 - self.pos % 64);
            self.leaves[self.pos / 64].update(&data[..n]);
            self.pos = (self.pos + n) % 512;
            data = &data[n..];
        }
    }

    pub(crate) fn finish(self) -> [u8; 32] {
        let mut root = Blake2s::node(0, 1, true);
        for leaf in self.leaves {
            root.update(&leaf.finish());
        }
        root.finish()
    }
}

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

/// XXH64 with a seed of 0, which Zstandard uses.
pub(crate) struct Xxh64 {
    lanes: [u64; 4],
    /// The start of a block that is not complete.
    rest: [u8; 32],
    len: u64,
}

impl Xxh64 {
    pub(crate) fn new() -> Self {
        Xxh64 {
            lanes: [P1.wrapping_add(P2), P2, 0, P1.wrapping_neg()],
            rest: [0; 32],
            len: 0,
        }
    }

    fn round(lane: u64, word: u64) -> u64 {
        lane.wrapping_add(word.wrapping_mul(P2))
            .rotate_left(31)
            .wrapping_mul(P1)
    }

    fn block(lanes: &mut [u64; 4], block: &[u8; 32]) {
        for (lane, word) in lanes.iter_mut().zip(block.as_chunks::<8>().0) {
            *lane = Self::round(*lane, u64::from_le_bytes(*word));
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        let used = (self.len % 32) as usize;
        self.len += data.len() as u64;
        if used > 0 {
            let n = data.len().min(32 - used);
            self.rest[used..used + n].copy_from_slice(&data[..n]);
            data = &data[n..];
            if used + n < 32 {
                return;
            }
            Self::block(&mut self.lanes, &self.rest);
        }
        let (blocks, rest) = data.as_chunks::<32>();
        let mut lanes = self.lanes;
        for b in blocks {
            Self::block(&mut lanes, b);
        }
        self.lanes = lanes;
        self.rest[..rest.len()].copy_from_slice(rest);
    }

    pub(crate) fn finish(&self) -> u64 {
        let [a, b, c, d] = self.lanes;
        let mut h = if self.len < 32 {
            P5
        } else {
            let sum = a
                .rotate_left(1)
                .wrapping_add(b.rotate_left(7))
                .wrapping_add(c.rotate_left(12))
                .wrapping_add(d.rotate_left(18));
            self.lanes.iter().fold(sum, |h, lane| {
                (h ^ Self::round(0, *lane))
                    .wrapping_mul(P1)
                    .wrapping_add(P4)
            })
        };
        h = h.wrapping_add(self.len);
        let (words, rest) = self.rest[..(self.len % 32) as usize].as_chunks::<8>();
        for w in words {
            h ^= Self::round(0, u64::from_le_bytes(*w));
            h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        }
        let (words, rest) = rest.as_chunks::<4>();
        for w in words {
            h ^= (u32::from_le_bytes(*w) as u64).wrapping_mul(P1);
            h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        }
        for b in rest {
            h ^= (*b as u64).wrapping_mul(P5);
            h = h.rotate_left(11).wrapping_mul(P1);
        }
        h = (h ^ h >> 33).wrapping_mul(P2);
        h = (h ^ h >> 29).wrapping_mul(P3);
        h ^ h >> 32
    }
}

/// A checksum to compare the unpacked data with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Expected {
    Crc32(u32),
    Blake2sp([u8; 32]),
}

/// Calculates the checksum that is expected.
pub(crate) struct Verifier {
    state: State,
    expected: Option<Expected>,
    /// RAR can change the checksum with a key, so that it says nothing about the data.
    key: Option<[u8; 32]>,
}

enum State {
    None,
    Crc32(u32),
    Blake2sp(Box<Blake2sp>),
}

impl Verifier {
    pub(crate) fn new(expected: Option<Expected>, key: Option<[u8; 32]>) -> Self {
        Verifier {
            state: match expected {
                None => State::None,
                Some(Expected::Crc32(_)) => State::Crc32(0),
                Some(Expected::Blake2sp(_)) => State::Blake2sp(Box::new(Blake2sp::new())),
            },
            expected,
            key,
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        match &mut self.state {
            State::None => {}
            State::Crc32(c) => *c = crc32(*c, data),
            State::Blake2sp(b) => b.update(data),
        }
    }

    pub(crate) fn is_right(&self) -> bool {
        let found = match &self.state {
            State::None => return true,
            State::Crc32(c) => Expected::Crc32(*c),
            State::Blake2sp(b) => Expected::Blake2sp(b.as_ref().clone().finish()),
        };
        let found = match &self.key {
            Some(key) => hidden_checksum(key, found),
            None => found,
        };
        Some(found) == self.expected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn known_values() {
        let long: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        assert_eq!(crc32(0, b"123456789"), 0xCBF4_3926);
        assert_eq!(crc64(0, b"123456789"), 0x995D_C9BB_DF19_39FA);
        assert_eq!(crc32(crc32(0, &long[..77]), &long[77..]), crc32(0, &long));
        // The fast way gives the same as the tables.
        for start in 0..20 {
            for len in (0..300u32).chain(900..980) {
                let d = &long[start..start + len as usize];
                let crc = len.wrapping_mul(0x0123_4567);
                assert_eq!(crc32(crc, d), crc32_table(crc, d));
            }
        }
        assert_eq!(crc64(crc64(0, &long[..77]), &long[77..]), crc64(0, &long));
        let sha = |parts: &[&[u8]]| {
            let mut s = Sha256::new();
            parts.iter().for_each(|p| s.update(p));
            hex(&s.finish())
        };
        assert_eq!(
            sha(&[b"abc"]),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let sha1 = |parts: &[&[u8]]| {
            let mut s = Sha1::new();
            parts.iter().for_each(|p| s.update(p));
            hex(&s.finish())
        };
        assert_eq!(sha1(&[b"abc"]), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(sha1(&[&long[..63], &long[63..]]), sha1(&[&long]));
        assert_eq!(sha(&[&long[..63], &long[63..]]), sha(&[&long]));
        assert_eq!(
            hex(&Blake2sp::new().finish()),
            "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f"
        );
        let xxh = |parts: &[&[u8]]| {
            let mut x = Xxh64::new();
            parts.iter().for_each(|p| x.update(p));
            x.finish()
        };
        assert_eq!(xxh(&[]), 0xEF46_DB37_51D8_E999);
        assert_eq!(xxh(&[b"abc"]), 0x44BC_2CF5_AD77_0999);
        assert_eq!(xxh(&[&long[..63], &long[63..]]), xxh(&[&long]));
    }
}
