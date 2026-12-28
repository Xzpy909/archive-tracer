//! AES, only as far as archives need it: decrypting in CBC mode, and counter mode as in ZIP.
//!
//! The version without special instructions uses tables, so how long it takes depends a little on
//! the key. That does not matter here, as nobody can measure it from outside while a program
//! unpacks a file. It would matter for a server.

use crate::error::{Result, corrupt};
use std::io::{self, Read};

pub(crate) type Block = [u8; 16];

/// Multiplies by x.
const fn double(a: u8) -> u8 {
    (a << 1) ^ (0x1B & (a >> 7).wrapping_neg())
}

const fn times(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0;
    while b != 0 {
        if b & 1 == 1 {
            p ^= a;
        }
        a = double(a);
        b >>= 1;
    }
    p
}

const fn sbox() -> [u8; 256] {
    let mut t = [0x63; 256];
    // `p` goes over all numbers but 0, and `q` is always its inverse.
    let (mut p, mut q) = (1u8, 1u8);
    loop {
        p = times(p, 3);
        q = times(q, 0xF6);
        t[p as usize] =
            q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4) ^ 0x63;
        if p == 1 {
            return t;
        }
    }
}

const fn inverse_sbox() -> [u8; 256] {
    let mut t = [0; 256];
    let mut i = 0;
    while i < 256 {
        t[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    t
}

/// For each byte, what it becomes in the S-box, multiplied by the first column of a matrix.
const fn table(sbox: &[u8; 256], column: [u8; 4]) -> [u32; 256] {
    let mut t = [0; 256];
    let mut i = 0;
    while i < 256 {
        let s = sbox[i];
        t[i] = u32::from_le_bytes([
            times(s, column[0]),
            times(s, column[1]),
            times(s, column[2]),
            times(s, column[3]),
        ]);
        i += 1;
    }
    t
}

static SBOX: [u8; 256] = sbox();
static INVERSE_SBOX: [u8; 256] = inverse_sbox();
static ENCRYPT: [u32; 256] = table(&SBOX, [2, 1, 1, 3]);
static DECRYPT: [u32; 256] = table(&INVERSE_SBOX, [14, 9, 13, 11]);

/// Replaces each byte of a word.
fn substitute(w: u32) -> u32 {
    u32::from_le_bytes(w.to_le_bytes().map(|b| SBOX[b as usize]))
}

/// One round but the last, for either direction. `step` is from which column the next row comes.
fn round(table: &[u32; 256], s: [u32; 4], key: &[u32; 4], step: usize) -> [u32; 4] {
    std::array::from_fn(|i| {
        (0..4).fold(key[i], |v, row| {
            let b = s[(i + row * step) % 4].to_le_bytes()[row];
            v ^ table[b as usize].rotate_left(8 * row as u32)
        })
    })
}

fn last_round(sbox: &[u8; 256], s: [u32; 4], key: &[u32; 4], step: usize) -> [u32; 4] {
    std::array::from_fn(|i| {
        let b =
            std::array::from_fn(|row| sbox[s[(i + row * step) % 4].to_le_bytes()[row] as usize]);
        u32::from_le_bytes(b) ^ key[i]
    })
}

/// An AES key of 128, 192 or 256 bits, made ready for use.
#[derive(Clone)]
pub(crate) struct Aes {
    encrypt: [[u32; 4]; 15],
    decrypt: [[u32; 4]; 15],
    rounds: usize,
}

impl Aes {
    /// `key` must have 16, 24 or 32 bytes.
    pub(crate) fn new(key: &[u8]) -> Self {
        assert!(matches!(key.len(), 16 | 24 | 32), "wrong size of a key");
        let n = key.len() / 4;
        let rounds = n + 6;
        let mut w = [0u32; 60];
        for (w, b) in w.iter_mut().zip(key.as_chunks::<4>().0) {
            *w = u32::from_le_bytes(*b);
        }
        let mut constant = 1;
        for i in n..4 * (rounds + 1) {
            let mut t = w[i - 1];
            if i % n == 0 {
                t = substitute(t.rotate_right(8)) ^ constant as u32;
                constant = double(constant);
            } else if n == 8 && i % n == 4 {
                t = substitute(t);
            }
            w[i] = w[i - n] ^ t;
        }
        let mut encrypt = [[0; 4]; 15];
        encrypt.copy_from_slice(w.as_chunks::<4>().0);
        // For decrypting, the order is the opposite one, and all but the outer keys are changed so
        // that the steps of a round can have the same order.
        let mut decrypt = [[0; 4]; 15];
        for i in 0..=rounds {
            decrypt[i] = encrypt[rounds - i];
            if i != 0 && i != rounds {
                decrypt[i] = decrypt[i].map(|w| {
                    let b = w.to_le_bytes();
                    (0..4).fold(0, |v, row| {
                        v ^ DECRYPT[SBOX[b[row] as usize] as usize].rotate_left(8 * row as u32)
                    })
                });
            }
        }
        Aes {
            encrypt,
            decrypt,
            rounds,
        }
    }

    fn block(&self, b: &Block, encrypt: bool) -> Block {
        let (keys, table, sbox, step) = if encrypt {
            (&self.encrypt, &ENCRYPT, &SBOX, 1)
        } else {
            (&self.decrypt, &DECRYPT, &INVERSE_SBOX, 3)
        };
        let words = b.as_chunks::<4>().0;
        let mut s = std::array::from_fn(|i| u32::from_le_bytes(words[i]) ^ keys[0][i]);
        for key in &keys[1..self.rounds] {
            s = round(table, s, key, step);
        }
        s = last_round(sbox, s, &keys[self.rounds], step);
        let mut out = [0; 16];
        for (o, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(s) {
            *o = w.to_le_bytes();
        }
        out
    }

    /// Decrypts in CBC mode. `iv` becomes that for the data that follows.
    pub(crate) fn decrypt_cbc(&self, iv: &mut Block, data: &mut [Block]) {
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("aes") {
            // SAFETY: The processor has the feature, as was just checked.
            #[allow(unsafe_code)]
            unsafe {
                self.decrypt_cbc_ni(iv, data)
            };
            return;
        }
        self.decrypt_cbc_table(iv, data);
    }

    fn decrypt_cbc_table(&self, iv: &mut Block, data: &mut [Block]) {
        for b in data {
            let before = std::mem::replace(iv, *b);
            *b = self.block(b, false);
            b.iter_mut().zip(before).for_each(|(b, i)| *b ^= i);
        }
    }

    /// Encrypts or decrypts, which is the same, with a counter that starts with its lowest byte.
    pub(crate) fn count(&self, counter: &mut u128, data: &mut [Block]) {
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("aes") {
            // SAFETY: The processor has the feature, as was just checked.
            #[allow(unsafe_code)]
            unsafe {
                self.count_ni(counter, data)
            };
            return;
        }
        self.count_table(counter, data);
    }

    fn count_table(&self, counter: &mut u128, data: &mut [Block]) {
        for b in data {
            let key = self.block(&counter.to_le_bytes(), true);
            b.iter_mut().zip(key).for_each(|(b, k)| *b ^= k);
            *counter = counter.wrapping_add(1);
        }
    }

    /// Works on 8 blocks at a time, as the processor can start a round before the last one is done.
    ///
    /// In measurements, this made it 4 times as fast to unpack a 7z archive that was encrypted but not
    /// packed, and 1.1 times with LZMA.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "aes")]
    fn decrypt_cbc_ni(&self, iv: &mut Block, data: &mut [Block]) {
        use std::arch::x86_64::*;
        let keys = self.decrypt.each_ref().map(|k| load(as_block(k)));
        let mut before = load(iv);
        let mut run = |blocks: &mut [Block]| {
            let mut x = [_mm_setzero_si128(); 8];
            let mut next = before;
            let mut ivs = x;
            for ((x, iv), b) in x.iter_mut().zip(&mut ivs).zip(&*blocks) {
                *iv = std::mem::replace(&mut next, load(b));
                *x = _mm_xor_si128(next, keys[0]);
            }
            before = next;
            for k in &keys[1..self.rounds] {
                for x in &mut x {
                    *x = _mm_aesdec_si128(*x, *k);
                }
            }
            for ((b, x), iv) in blocks.iter_mut().zip(x).zip(ivs) {
                let x = _mm_aesdeclast_si128(x, keys[self.rounds]);
                store(b, _mm_xor_si128(x, iv));
            }
        };
        data.chunks_mut(8).for_each(&mut run);
        store(iv, before);
    }

    /// As `decrypt_cbc_ni`. In measurements, this made it 1.8 times as fast to unpack an encrypted ZIP
    /// archive.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "aes")]
    fn count_ni(&self, counter: &mut u128, data: &mut [Block]) {
        use std::arch::x86_64::*;
        let keys = self.encrypt.each_ref().map(|k| load(as_block(k)));
        for blocks in data.chunks_mut(8) {
            let mut x: [_; 8] = std::array::from_fn(|i| {
                let c = counter.wrapping_add(i as u128).to_le_bytes();
                _mm_xor_si128(load(&c), keys[0])
            });
            for k in &keys[1..self.rounds] {
                for x in &mut x {
                    *x = _mm_aesenc_si128(*x, *k);
                }
            }
            for (b, x) in blocks.iter_mut().zip(x) {
                let x = _mm_aesenclast_si128(x, keys[self.rounds]);
                store(b, _mm_xor_si128(load(b), x));
            }
            *counter = counter.wrapping_add(blocks.len() as u128);
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn as_block(words: &[u32; 4]) -> &Block {
    // SAFETY: Both have 16 bytes, all values of which are valid, and bytes need no alignment.
    #[allow(unsafe_code)]
    unsafe {
        &*words.as_ptr().cast()
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn load(b: &Block) -> std::arch::x86_64::__m128i {
    // SAFETY: The reference is to 16 bytes, and this load does not need them to be aligned. All
    // processors of this architecture have SSE2.
    #[allow(unsafe_code)]
    unsafe {
        std::arch::x86_64::_mm_loadu_si128(b.as_ptr().cast())
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn store(to: &mut Block, x: std::arch::x86_64::__m128i) {
    // SAFETY: As in `load`.
    #[allow(unsafe_code)]
    unsafe {
        std::arch::x86_64::_mm_storeu_si128(to.as_mut_ptr().cast(), x);
    }
}

/// Decrypts what it reads, in CBC mode.
pub(crate) struct Cbc<R> {
    src: R,
    aes: Aes,
    iv: Block,
    buf: Vec<Block>,
    /// The bytes in `buf` that were not passed on yet.
    pos: usize,
    end: usize,
}

impl<R: Read> Cbc<R> {
    const BLOCKS: usize = 1 << 10;

    pub(crate) fn new(src: R, key: &[u8], iv: Block) -> Self {
        Cbc {
            src,
            aes: Aes::new(key),
            iv,
            buf: Vec::new(),
            pos: 0,
            end: 0,
        }
    }

    /// Reads no more than `wanted` bytes need, as only a header may be of interest.
    fn fill(&mut self, wanted: usize) -> Result<()> {
        let blocks = wanted.div_ceil(16).min(Self::BLOCKS);
        if self.buf.len() < blocks {
            self.buf.resize(blocks, [0; 16]);
        }
        let bytes = self.buf[..blocks].as_flattened_mut();
        (self.pos, self.end) = (0, 0);
        let mut n = 0;
        while n < bytes.len() {
            match self.src.read(&mut bytes[n..]) {
                Ok(0) => break,
                Ok(more) => n += more,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        if n % 16 != 0 {
            return corrupt("encrypted data with a wrong size");
        }
        self.aes.decrypt_cbc(&mut self.iv, &mut self.buf[..n / 16]);
        self.end = n;
        Ok(())
    }
}

impl<R: Read> Read for Cbc<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos == self.end && !out.is_empty() {
            self.fill(out.len())?;
        }
        let n = out.len().min(self.end - self.pos);
        out[..n].copy_from_slice(&self.buf.as_flattened()[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The examples of FIPS 197.
    #[test]
    fn known_values() {
        let key: Vec<u8> = (0..32).collect();
        let plain: Block = std::array::from_fn(|i| i as u8 * 0x11);
        for (size, expected) in [
            (16, 0x69c4e0d86a7b0430d8cdb78070b4c55a_u128),
            (24, 0xdda97ca4864cdfe06eaf70a0ec0d7191),
            (32, 0x8ea2b7ca516745bfeafc49904b496089),
        ] {
            let aes = Aes::new(&key[..size]);
            let secret = aes.block(&plain, true);
            assert_eq!(u128::from_be_bytes(secret), expected);
            assert_eq!(aes.block(&secret, false), plain);
        }
    }

    /// The special instructions give the same as the tables.
    #[test]
    fn both_ways() {
        let key: Vec<u8> = (0..32).map(|i| i * 7 + 1).collect();
        for size in [16, 24, 32] {
            let aes = Aes::new(&key[..size]);
            for n in 0..20 {
                let data: Vec<Block> = (0..n).map(|i| [i as u8 * 13; 16]).collect();
                let (mut a, mut b) = (data.clone(), data.clone());
                let (mut iv_a, mut iv_b) = ([9; 16], [9; 16]);
                aes.decrypt_cbc(&mut iv_a, &mut a);
                aes.decrypt_cbc_table(&mut iv_b, &mut b);
                assert_eq!((a, iv_a), (b, iv_b));
                let (mut a, mut b) = (data.clone(), data);
                let (mut c_a, mut c_b) = (u64::MAX as u128 - 3, u64::MAX as u128 - 3);
                aes.count(&mut c_a, &mut a);
                aes.count_table(&mut c_b, &mut b);
                assert_eq!((a, c_a), (b, c_b));
            }
        }
    }

    #[test]
    fn wrong_size() {
        let mut out = Vec::new();
        assert!(
            Cbc::new(&[0; 40][..], &[0; 16], [0; 16])
                .read_to_end(&mut out)
                .is_err()
        );
    }
}
