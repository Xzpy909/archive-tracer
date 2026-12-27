//! The checksums that archives contain.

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
    let mut c = !crc;
    let (blocks, rest) = data.as_chunks_compat::<16>();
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
    let (blocks, rest) = data.as_chunks_compat::<8>();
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

/// Splits a slice into arrays and the rest. `slice::as_chunks` needs a newer Rust than this
/// library asks for.
trait Chunks {
    fn as_chunks_compat<const N: usize>(&self) -> (impl Iterator<Item = &[u8; N]>, &[u8]);
}

impl Chunks for [u8] {
    fn as_chunks_compat<const N: usize>(&self) -> (impl Iterator<Item = &[u8; N]>, &[u8]) {
        let it = self.chunks_exact(N);
        let rest = it.remainder();
        (it.map(|c| c.try_into().expect("chunks have this size")), rest)
    }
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
        Blocks { buf: [0; 64], len: 0, total: 0 }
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

/// SHA-256, which xz can use.
#[derive(Clone)]
pub(crate) struct Sha256 {
    h: [u32; 8],
    blocks: Blocks,
}

impl Sha256 {
    pub(crate) fn new() -> Self {
        Sha256 { h: IV, blocks: Blocks::new() }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        let h = &mut self.h;
        self.blocks.push(data, false, |b, _| Self::compress(h, b));
    }

    pub(crate) fn finish(mut self) -> [u8; 32] {
        let bits = self.blocks.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.blocks.len != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_be_bytes());
        let mut out = [0; 32];
        for (o, h) in out.chunks_exact_mut(4).zip(self.h) {
            o.copy_from_slice(&h.to_be_bytes());
        }
        out
    }

    fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (w, b) in w.iter_mut().zip(block.chunks_exact(4)) {
            *w = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..64 {
            let a = w[i - 15];
            let b = w[i - 2];
            let s0 = a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3);
            let s1 = b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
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
        Blake2s { h, blocks: Blocks::new(), last_node }
    }

    fn update(&mut self, data: &[u8]) {
        let h = &mut self.h;
        self.blocks.push(data, true, |b, total| Self::compress(h, b, total, 0, 0));
    }

    fn finish(mut self) -> [u8; 32] {
        let len = self.blocks.len;
        self.blocks.buf[len..].fill(0);
        let f1 = if self.last_node { !0 } else { 0 };
        Self::compress(&mut self.h, &self.blocks.buf, self.blocks.total, !0, f1);
        let mut out = [0; 32];
        for (o, h) in out.chunks_exact_mut(4).zip(self.h) {
            o.copy_from_slice(&h.to_le_bytes());
        }
        out
    }

    fn compress(h: &mut [u32; 8], block: &[u8; 64], total: u64, f0: u32, f1: u32) {
        let mut m = [0u32; 16];
        for (m, b) in m.iter_mut().zip(block.chunks_exact(4)) {
            *m = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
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

/// A checksum to compare the unpacked data with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Expected {
    Crc32(u32),
    Blake2sp([u8; 32]),
}

/// Calculates the checksum that is expected.
pub(crate) enum Verifier {
    None,
    Crc32(u32, u32),
    Blake2sp(Box<Blake2sp>, [u8; 32]),
}

impl Verifier {
    pub(crate) fn new(expected: Option<Expected>) -> Self {
        match expected {
            None => Verifier::None,
            Some(Expected::Crc32(c)) => Verifier::Crc32(0, c),
            Some(Expected::Blake2sp(h)) => Verifier::Blake2sp(Box::new(Blake2sp::new()), h),
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Verifier::None => {}
            Verifier::Crc32(c, _) => *c = crc32(*c, data),
            Verifier::Blake2sp(b, _) => b.update(data),
        }
    }

    pub(crate) fn is_right(&self) -> bool {
        match self {
            Verifier::None => true,
            Verifier::Crc32(c, expected) => c == expected,
            Verifier::Blake2sp(b, expected) => b.as_ref().clone().finish() == *expected,
        }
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
        assert_eq!(sha(&[&long[..63], &long[63..]]), sha(&[&long]));
        assert_eq!(
            hex(&Blake2sp::new().finish()),
            "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f"
        );
    }
}
