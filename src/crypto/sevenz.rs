//! The encryption of 7z: AES with 256 bits.

use super::Secret;
use super::aes::Block;
use crate::checksum::Sha256;
use crate::error::{Error, Result, unsupported};

/// The properties of the coder.
pub(crate) struct Properties {
    /// How many rounds make the key, as a power of 2.
    power: u8,
    salt: Vec<u8>,
    pub(crate) iv: Block,
}

impl Properties {
    /// Means that the password is the key.
    const NO_ROUNDS: u8 = 63;
    /// 7-Zip has the same limit.
    const MAX_POWER: u8 = 24;

    pub(crate) fn new(p: &[u8]) -> Result<Self> {
        let wrong = || Error::Corrupt("wrong properties of a 7z coder");
        let (&first, rest) = p.split_first().ok_or_else(wrong)?;
        let (mut salt, mut iv_part) = (&[][..], &[][..]);
        if first & 0xC0 != 0 {
            let (&second, rest) = rest.split_first().ok_or_else(wrong)?;
            let salt_len = (first >> 7) as usize + (second >> 4) as usize;
            let iv_len = (first >> 6 & 1) as usize + (second & 15) as usize;
            if rest.len() != salt_len + iv_len {
                return Err(wrong());
            }
            (salt, iv_part) = rest.split_at(salt_len);
        }
        let power = first & 63;
        if power > Self::MAX_POWER && power != Self::NO_ROUNDS {
            return unsupported("a 7z key that takes too long to make");
        }
        let mut iv = [0; 16];
        iv[..iv_part.len()].copy_from_slice(iv_part);
        Ok(Properties {
            power,
            salt: salt.to_vec(),
            iv,
        })
    }

    pub(crate) fn key(&self, secret: &Secret) -> [u8; 32] {
        secret.sevenz.get((self.power, self.salt.clone()), || {
            let mut data = self.salt.clone();
            data.extend(secret.utf16(usize::MAX));
            if self.power == Self::NO_ROUNDS {
                data.resize(32, 0);
                return data[..].try_into().expect("32 bytes");
            }
            let mut h = Sha256::new();
            let len = data.len();
            data.extend([0; 8]);
            for i in 0..1u64 << self.power {
                data[len..].copy_from_slice(&i.to_le_bytes());
                h.update(&data);
            }
            h.finish()
        })
    }
}
