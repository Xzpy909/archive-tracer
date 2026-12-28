//! The encryption of RAR: AES with 128 bits in RAR 3 and 4, and with 256 bits from RAR 5 on.

use super::aes::{Block, Cbc};
use super::{Hmac, Pbkdf2, Secret};
use crate::checksum::{Expected, Sha1, Sha256};
use crate::error::{Error, Result};
use std::io::Read;

/// RAR ignores what comes after so many characters.
const MAX_PASSWORD: usize = 127;

#[derive(Clone)]
pub(crate) struct Key4 {
    key: [u8; 16],
    iv: Block,
}

/// Decrypts data of RAR 3 and 4. Nothing in it says whether the password is right.
pub(crate) fn decrypt4<R: Read>(src: R, secret: &Secret, salt: Option<[u8; 8]>) -> Cbc<R> {
    let k = secret.rar4.get(salt, || key4(secret, salt));
    Cbc::new(src, &k.key, k.iv)
}

fn key4(secret: &Secret, salt: Option<[u8; 8]>) -> Key4 {
    const ROUNDS: u32 = 1 << 18;
    let mut data = secret.utf16(MAX_PASSWORD);
    data.extend(salt.into_iter().flatten());
    let mut h = Sha1::new();
    let mut iv = [0; 16];
    for i in 0..ROUNDS {
        // RAR changes a long password in memory here, by mistake, so this has to do the same.
        h.update_and_spoil(&mut data);
        h.update(&i.to_le_bytes()[..3]);
        if i % (ROUNDS / 16) == 0 {
            iv[(i / (ROUNDS / 16)) as usize] = h.clone().finish()[19];
        }
    }
    let mut key = [0; 16];
    let hash = h.finish();
    for (k, h) in key.as_chunks_mut().0.iter_mut().zip(hash.as_chunks().0) {
        *k = u32::from_be_bytes(*h).to_le_bytes();
    }
    Key4 { key, iv }
}

#[derive(Clone)]
pub(crate) struct Key5 {
    key: [u8; 32],
    /// The key for the checksums of the data.
    pub(crate) for_checksum: [u8; 32],
    check: [u8; 8],
}

/// How a file, or all headers, are encrypted in RAR 5.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Crypt5 {
    /// How many rounds make the key, as a power of 2.
    power: u8,
    salt: [u8; 16],
    /// To find out whether a password is right.
    check: Option<[u8; 8]>,
}

impl Crypt5 {
    /// RAR has the same limit.
    pub(crate) const MAX_POWER: u8 = 24;

    /// `check` has a checksum of its own at the end. If that is wrong, it is damaged, and says
    /// nothing about the password.
    pub(crate) fn new(power: u8, salt: [u8; 16], check: Option<[u8; 12]>) -> Self {
        let check = check.and_then(|c| {
            let (value, sum) = c.split_first_chunk::<8>()?;
            let mut h = Sha256::new();
            h.update(value);
            (h.finish()[..4] == *sum).then_some(*value)
        });
        Crypt5 { power, salt, check }
    }

    /// Whether `key` finds out by itself that a password is wrong.
    pub(crate) fn has_check(&self) -> bool {
        self.check.is_some()
    }

    pub(crate) fn key(&self, secret: &Secret) -> Result<Key5> {
        let k = secret.rar5.get((self.power, self.salt), || {
            let text: String = secret.password.text.chars().take(MAX_PASSWORD).collect();
            let password = Hmac::<Sha256>::new(text.as_bytes());
            let mut p = Pbkdf2::new(&password, &self.salt, 1);
            let key = p.rounds((1 << self.power) - 1);
            let for_checksum = p.rounds(16);
            let mut check = [0; 8];
            for (i, b) in p.rounds(16).iter().enumerate() {
                check[i % 8] ^= b;
            }
            Key5 {
                key,
                for_checksum,
                check,
            }
        });
        if self.check.is_some_and(|c| c != k.check) {
            return Err(Error::WrongPassword);
        }
        Ok(k)
    }
}

impl Key5 {
    pub(crate) fn decrypt<R: Read>(&self, src: R, iv: Block) -> Cbc<R> {
        Cbc::new(src, &self.key, iv)
    }
}

/// Encrypted files can have checksums that say nothing about the data without the password. This
/// makes one from the normal checksum.
pub(crate) fn hidden_checksum(key: &[u8; 32], normal: Expected) -> Expected {
    let mut h = Hmac::<Sha256>::new(key);
    match normal {
        Expected::Crc32(c) => {
            h.update(&c.to_le_bytes());
            let words = h.finish();
            let words = words.as_chunks().0.iter();
            Expected::Crc32(words.fold(0, |c, w| c ^ u32::from_le_bytes(*w)))
        }
        Expected::Blake2sp(b) => {
            h.update(&b);
            Expected::Blake2sp(h.finish())
        }
    }
}
