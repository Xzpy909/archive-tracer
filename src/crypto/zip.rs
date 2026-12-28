//! The two kinds of encryption in ZIP: the old one, which is weak, and AES as WinZip does it.

use super::aes::{Aes, Block};
use super::{Hmac, Pbkdf2, Secret};
use crate::checksum::{Sha1, crc32_byte};
use crate::error::{Error, Result, corrupt};
use std::io::{self, Read};
use std::sync::{Arc, Mutex, MutexGuard};

impl Secret {
    /// All forms of the password to try.
    fn zip_forms(&self) -> impl Iterator<Item = &[u8]> {
        let p = &self.password;
        std::iter::once(p.text.as_bytes()).chain(p.zip_bytes.iter().map(|b| &b[..]))
    }
}

#[derive(Clone)]
struct Keys([u32; 3]);

impl Keys {
    fn new(password: &[u8]) -> Self {
        let mut k = Keys([0x1234_5678, 0x2345_6789, 0x3456_7890]);
        password.iter().for_each(|b| k.update(*b));
        k
    }

    fn update(&mut self, plain: u8) {
        let k = &mut self.0;
        k[0] = crc32_byte(k[0], plain);
        k[1] = k[1]
            .wrapping_add(k[0] & 0xFF)
            .wrapping_mul(0x0808_8405)
            .wrapping_add(1);
        k[2] = crc32_byte(k[2], (k[1] >> 24) as u8);
    }

    fn decrypt(&mut self, data: &mut [u8]) {
        for b in data {
            let t = self.0[2] & 0xFFFF | 2;
            *b ^= (t.wrapping_mul(t ^ 1) >> 8) as u8;
            self.update(*b);
        }
    }
}

/// Decrypts the old kind of encryption.
pub(crate) struct ZipCrypto<R> {
    src: R,
    keys: Keys,
}

impl<R: Read> ZipCrypto<R> {
    /// `check` is what the last byte of the header has to be. One in 256 wrong passwords gives that
    /// too.
    pub(crate) fn new(mut src: R, secret: &Secret, check: u8) -> Result<Self> {
        let mut header = [0; 12];
        src.read_exact(&mut header)?;
        for form in secret.zip_forms() {
            let mut keys = Keys::new(form);
            let mut h = header;
            keys.decrypt(&mut h);
            if h[11] == check {
                return Ok(ZipCrypto { src, keys });
            }
        }
        Err(Error::WrongPassword)
    }
}

impl<R: Read> Read for ZipCrypto<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.src.read(out)?;
        self.keys.decrypt(&mut out[..n]);
        Ok(n)
    }
}

/// Decrypts AES, and verifies the checksum of the encrypted data. A decoder and the one that
/// looks at the checksum in the end can share this.
#[derive(Clone)]
pub(crate) struct ZipAes(Arc<Mutex<State>>);

struct State {
    src: Box<dyn Read + Send>,
    /// How much encrypted data is left.
    left: u64,
    aes: Aes,
    counter: u128,
    hmac: Hmac<Sha1>,
    /// Bytes of the key stream that were not used yet are at the end.
    key: Block,
    unused: usize,
}

impl ZipAes {
    const CHECKSUM: u64 = 10;

    /// `strength` is 1 to 3, and `packed` is the size of all that `src` has.
    pub(crate) fn new(
        mut src: Box<dyn Read + Send>,
        packed: u64,
        secret: &Secret,
        strength: u8,
    ) -> Result<Self> {
        let key_size = 8 + 8 * strength as usize;
        let mut header = [0; 18];
        let header = &mut header[..key_size / 2 + 2];
        let Some(left) = packed.checked_sub(header.len() as u64 + Self::CHECKSUM) else {
            return corrupt("an encrypted entry is too short");
        };
        src.read_exact(header)?;
        let (salt, check) = header.split_at(key_size / 2);
        for form in secret.zip_forms() {
            let password = Hmac::<Sha1>::new(form);
            let mut keys = [0; 80];
            for (i, k) in keys[..2 * key_size + 2].chunks_mut(20).enumerate() {
                let block = Pbkdf2::new(&password, salt, i as u32 + 1).rounds(999);
                k.copy_from_slice(&block[..k.len()]);
            }
            if keys[2 * key_size..][..2] == *check {
                return Ok(ZipAes(Arc::new(Mutex::new(State {
                    src,
                    left,
                    aes: Aes::new(&keys[..key_size]),
                    counter: 1,
                    hmac: Hmac::new(&keys[key_size..2 * key_size]),
                    key: [0; 16],
                    unused: 0,
                }))));
            }
        }
        Err(Error::WrongPassword)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reads what is left, and verifies the checksum.
    pub(crate) fn finish(mut self) -> Result<()> {
        io::copy(&mut self, &mut io::sink())?;
        let mut s = self.state();
        let mut expected = [0; Self::CHECKSUM as usize];
        s.src.read_exact(&mut expected)?;
        if s.hmac.clone().finish()[..expected.len()] == expected {
            Ok(())
        } else {
            Err(Error::Checksum)
        }
    }
}

impl Read for ZipAes {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let s = &mut *self.state();
        let max = usize::try_from(s.left).unwrap_or(usize::MAX).min(out.len());
        let n = s.src.read(&mut out[..max])?;
        if n == 0 && max > 0 {
            return Err(crate::error::EARLY_END.into());
        }
        s.left -= n as u64;
        s.hmac.update(&out[..n]);
        // First what is left of the last block, then whole blocks, then a part of one.
        let (old, new) = out[..n].split_at_mut(n.min(s.unused));
        old.iter_mut()
            .zip(&s.key[16 - s.unused..])
            .for_each(|(b, k)| *b ^= k);
        s.unused -= old.len();
        let (blocks, rest) = new.as_chunks_mut();
        s.aes.count(&mut s.counter, blocks);
        if !rest.is_empty() {
            let mut key = [[0; 16]];
            s.aes.count(&mut s.counter, &mut key);
            [s.key] = key;
            rest.iter_mut().zip(s.key).for_each(|(b, k)| *b ^= k);
            s.unused = 16 - rest.len();
        }
        Ok(n)
    }
}
