//! Everything for archives with a password. This only decrypts, so there are no random numbers
//! and no secrets of the program itself here.

pub(crate) mod aes;
pub(crate) mod rar;
pub(crate) mod sevenz;
pub(crate) mod zip;

use crate::checksum::{Sha1, Sha256};
use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

/// A password for an archive.
///
/// It can be made from a [`String`] or a `&str`. `{:?}` does not show it, so that it does not get
/// into a log by accident.
#[derive(Clone, PartialEq, Eq)]
pub struct Password {
    text: String,
    zip_bytes: Vec<Vec<u8>>,
}

impl Password {
    /// A password as the user typed it.
    pub fn new(text: impl Into<String>) -> Self {
        Password {
            text: text.into(),
            zip_bytes: Vec::new(),
        }
    }

    /// Adds another form of the password for ZIP archives, which is tried if UTF-8 is wrong.
    ///
    /// ZIP does not say in which encoding a password is. Programs on Windows often use an old one
    /// that depends on the language of the system, which this library cannot know. This only
    /// matters for passwords with characters outside of ASCII, and has no effect on other formats.
    pub fn or_zip_bytes(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.zip_bytes.push(bytes.into());
        self
    }
}

impl<T: Into<String>> From<T> for Password {
    fn from(text: T) -> Self {
        Password::new(text)
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(..)")
    }
}

/// The password of an open archive, and what was found out with it.
pub(crate) struct Secret {
    password: Password,
    is_proven: AtomicBool,
    sevenz: Cache<(u8, Vec<u8>), [u8; 32]>,
    rar4: Cache<Option<[u8; 8]>, rar::Key4>,
    rar5: Cache<(u8, [u8; 16]), rar::Key5>,
}

impl Secret {
    pub(crate) fn new(password: Password) -> Self {
        Secret {
            password,
            is_proven: AtomicBool::new(false),
            sevenz: Cache::default(),
            rar4: Cache::default(),
            rar5: Cache::default(),
        }
    }

    /// Whether the list of entries was encrypted, and could be read. Programs use the same password
    /// for the data then, so if that makes no sense, it must be damaged.
    pub(crate) fn is_proven(&self) -> bool {
        self.is_proven.load(Ordering::Relaxed)
    }

    pub(crate) fn set_proven(&self) {
        self.is_proven.store(true, Ordering::Relaxed);
    }

    /// The password in UTF-16, as 7z and RAR 4 use it.
    fn utf16(&self, max: usize) -> Vec<u8> {
        let units = self.password.text.encode_utf16().take(max);
        units.flat_map(u16::to_le_bytes).collect()
    }
}

/// Keys that were used before. To make one is slow on purpose, and most archives have only one.
struct Cache<I, K>(Mutex<Vec<(I, K)>>);

impl<I, K> Default for Cache<I, K> {
    fn default() -> Self {
        Cache(Mutex::new(Vec::new()))
    }
}

impl<I: PartialEq, K: Clone> Cache<I, K> {
    const MAX: usize = 8;

    fn get(&self, id: I, make: impl FnOnce() -> K) -> K {
        let mut keys = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, key)) = keys.iter().find(|k| k.0 == id) {
            return key.clone();
        }
        if keys.len() == Self::MAX {
            keys.remove(0);
        }
        let key = make();
        keys.push((id, key.clone()));
        key
    }
}

/// A hash that works on 64 bytes at a time.
pub(crate) trait Hash: Clone {
    type Out: AsRef<[u8]> + AsMut<[u8]> + Copy;
    fn new() -> Self;
    fn update(&mut self, data: &[u8]);
    fn finish(self) -> Self::Out;
}

macro_rules! hash {
    ($name:ty, $size:literal) => {
        impl Hash for $name {
            type Out = [u8; $size];
            fn new() -> Self {
                <$name>::new()
            }
            fn update(&mut self, data: &[u8]) {
                self.update(data)
            }
            fn finish(self) -> Self::Out {
                self.finish()
            }
        }
    };
}
hash!(Sha1, 20);
hash!(Sha256, 32);

/// A checksum that needs a key.
#[derive(Clone)]
pub(crate) struct Hmac<H> {
    inner: H,
    outer: H,
}

impl<H: Hash> Hmac<H> {
    pub(crate) fn new(key: &[u8]) -> Self {
        let mut block = [0; 64];
        if key.len() > 64 {
            let mut h = H::new();
            h.update(key);
            let short = h.finish();
            block[..short.as_ref().len()].copy_from_slice(short.as_ref());
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let with = |x: u8| {
            let mut h = H::new();
            h.update(&block.map(|b| b ^ x));
            h
        };
        Hmac {
            inner: with(0x36),
            outer: with(0x5C),
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub(crate) fn finish(mut self) -> H::Out {
        self.outer.update(self.inner.finish().as_ref());
        self.outer.finish()
    }
}

/// Makes one block of a key from a password with PBKDF2. RAR stops in between and goes on.
struct Pbkdf2<H: Hash> {
    hmac: Hmac<H>,
    last: H::Out,
    sum: H::Out,
}

impl<H: Hash> Pbkdf2<H> {
    /// Does the first round. `number` is that of the block, from 1 on.
    fn new(password: &Hmac<H>, salt: &[u8], number: u32) -> Self {
        let mut h = password.clone();
        h.update(salt);
        h.update(&number.to_be_bytes());
        let last = h.finish();
        Pbkdf2 {
            hmac: password.clone(),
            last,
            sum: last,
        }
    }

    fn rounds(&mut self, n: u32) -> H::Out {
        for _ in 0..n {
            let mut h = self.hmac.clone();
            h.update(self.last.as_ref());
            self.last = h.finish();
            let sum = self.sum.as_mut().iter_mut();
            sum.zip(self.last.as_ref()).for_each(|(s, l)| *s ^= l);
        }
        self.sum
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// From RFC 2202, RFC 4231 and RFC 6070.
    #[test]
    fn known_values() {
        let mut h = Hmac::<Sha1>::new(b"Jefe");
        h.update(b"what do ya want for nothing?");
        assert_eq!(hex(&h.finish()), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
        let mut h = Hmac::<Sha256>::new(b"Jefe");
        h.update(b"what do ya want for nothing?");
        assert_eq!(
            hex(&h.finish()),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        let mut h = Hmac::<Sha1>::new(&[0xAA; 80]);
        h.update(b"Test Using Larger Than Block-Size Key - Hash Key First");
        assert_eq!(hex(&h.finish()), "aa4ae5e15272d00e95705637ce8a3b55ed402112");
        let mut p = Pbkdf2::<Sha1>::new(&Hmac::new(b"password"), b"salt", 1);
        assert_eq!(
            hex(&p.rounds(4095)),
            "4b007901b765489abead49d926f721d065a429c1"
        );
    }

    #[test]
    fn debug_does_not_show_it() {
        assert_eq!(format!("{:?}", Password::new("Calypso")), "Password(..)");
    }
}
