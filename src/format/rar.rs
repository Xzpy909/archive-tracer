//! RAR archives, from version 3 on.

use super::{Checked, Cursor, DynRead, Fields, proves_little, text};
use crate::checksum::{Expected, crc32};
use crate::codec::rar::{Unpacker, Version};
use crate::codec::window::Window;
use crate::crypto::aes::Block;
use crate::crypto::rar::{Crypt5, decrypt4};
use crate::entry::{Entry, EntryKind, dos_time, unix_time, windows_time};
use crate::error::{AFTER_ERROR, EARLY_END, Error, Result, corrupt, unsupported};
use crate::names::Names;
use crate::source::{Budget, Limited, ListMemory, Section, Source};
use std::collections::VecDeque;
use std::io::{self, Read};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

pub(crate) const MAGIC4: [u8; 7] = *b"Rar!\x1A\x07\0";
pub(crate) const MAGIC5: [u8; 8] = *b"Rar!\x1A\x07\x01\0";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Method {
    Stored,
    Packed(Version),
    Unknown(u32),
}

/// How a file is encrypted.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Crypt {
    None,
    /// As in RAR 3 and 4, with a salt.
    V4(Option<[u8; 8]>),
    /// As from RAR 5 on. The checksum of the data can need the key too.
    V5 {
        crypt: Crypt5,
        iv: Block,
        has_hidden_checksum: bool,
    },
    Unknown,
}

struct RarEntry {
    entry: Entry,
    /// Where the packed data is, and how long. In a split archive, it can have several parts.
    parts: Vec<(u64, u64)>,
    /// The size of all parts.
    packed: u64,
    checksum: Option<Expected>,
    method: Method,
    crypt: Crypt,
    dictionary: u64,
    /// Whether this needs the data of the files before it.
    is_solid: bool,
    /// Whether the data goes on in the next file of a split archive.
    goes_on: bool,
    /// Whether the data starts in another file, which was not there.
    has_no_start: bool,
}

impl RarEntry {
    /// Whether some of the data is in a file that is missing.
    fn is_incomplete(&self) -> bool {
        self.goes_on || self.has_no_start
    }
}

pub(crate) struct RarIndex(Vec<RarEntry>);

impl RarIndex {
    pub(crate) fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.0.iter().map(|e| &e.entry)
    }

    pub(crate) fn entries_mut(&mut self) -> impl Iterator<Item = &mut Entry> {
        self.0.iter_mut().map(|e| &mut e.entry)
    }

    /// The encrypted file that a password can be tried on in the shortest time.
    pub(crate) fn easiest_encrypted(&self) -> Option<usize> {
        let entries = self.0.iter().enumerate();
        entries
            .filter(|(_, e)| {
                !matches!(e.crypt, Crypt::None | Crypt::Unknown)
                    && !matches!(e.method, Method::Unknown(_))
                    && e.packed > 0
                    && !e.is_incomplete()
            })
            .min_by_key(|(_, e)| {
                let has_check = matches!(e.crypt, Crypt::V5 { crypt, .. } if crypt.has_check());
                // Files that are solid need all those before them.
                let size = e.entry.size.unwrap_or(e.packed);
                (!has_check, proves_little(size), e.is_solid, e.packed)
            })
            .map(|(i, _)| i)
    }
}

/// Counts the memory for an entry. The list for the caller has it once more.
fn spend(memory: &mut ListMemory, e: &RarEntry) -> Result<()> {
    memory.spend_for::<RarEntry>(1)?;
    memory.spend_for::<(u64, u64)>(1)?;
    memory.spend(2 * e.entry.memory())
}

/// Reads the headers of all entries. If only a part of them can be read, this also returns why.
/// Whether an archive starts here. The checksum of the first header shows that it is not only the
/// text to look for in a program that works with archives.
pub(crate) fn is_start(data: &[u8]) -> bool {
    if let Some(h) = data.strip_prefix(&MAGIC4) {
        let size = h.get(5..7).map_or(0, |s| u16::from_le_bytes([s[0], s[1]]));
        let header = h.get(2..size as usize);
        return header.is_some_and(|b| b[0] == 0x73 && h[..2] == crc32(0, b).to_le_bytes()[..2]);
    }
    let Some(h) = data.strip_prefix(&MAGIC5) else {
        return false;
    };
    let mut f = Fields(h.get(4..).unwrap_or_default());
    let size = number(&mut f).unwrap_or(0) as usize;
    let end = (h.len() - f.0.len()).saturating_add(size);
    let header = h.get(4..end).filter(|_| size > 0);
    header.is_some_and(|b| h[..4] == crc32(0, b).to_le_bytes())
}

pub(crate) fn read_index(
    source: &Source,
    memory: &mut ListMemory,
    names: &mut Names,
) -> Result<(RarIndex, Option<Error>)> {
    let mut entries = Vec::new();
    let result = read_volumes(source, memory, names, &mut entries);
    let damage = super::damage(result, &entries)?;
    Ok((RarIndex(entries), damage))
}

/// Goes over all files of a split archive. If it is not split, there is only one.
fn read_volumes(
    source: &Source,
    memory: &mut ListMemory,
    names: &mut Names,
    entries: &mut Vec<RarEntry>,
) -> Result<()> {
    for number in 0.. {
        let Some((start, volume)) = source.volume(number) else {
            return Err(source.missing_volume());
        };
        let magic = volume.array::<8>(start)?;
        let goes_on = if magic == MAGIC5 {
            read_index5(&volume, start, memory, entries)?
        } else if magic.starts_with(&MAGIC4) {
            read_index4(&volume, start, memory, names, entries)?
        } else {
            return corrupt("a part of the RAR archive is something else");
        };
        if !goes_on {
            break;
        }
    }
    Ok(())
}

/// Adds an entry, or puts its data behind that of the last one if it goes on from there.
fn add(memory: &mut ListMemory, entries: &mut Vec<RarEntry>, e: RarEntry) -> Result<()> {
    if e.has_no_start
        && let Some(last) = entries.last_mut().filter(|l| l.goes_on)
    {
        if last.entry.path != e.entry.path || last.method != e.method {
            return corrupt("the parts of a RAR archive do not belong together");
        }
        memory.spend_for::<(u64, u64)>(e.parts.len())?;
        last.parts.extend(e.parts);
        last.packed = last.packed.saturating_add(e.packed);
        last.entry.packed_size = Some(last.packed);
        // Before the last part, this is only for the data in one file.
        last.checksum = e.checksum;
        if let (
            Crypt::V5 {
                has_hidden_checksum,
                ..
            },
            Crypt::V5 {
                has_hidden_checksum: is_hidden,
                ..
            },
        ) = (&mut last.crypt, e.crypt)
        {
            *has_hidden_checksum = is_hidden;
        }
        last.goes_on = e.goes_on;
        return Ok(());
    }
    spend(memory, &e)?;
    entries.push(e);
    Ok(())
}

/// Reads the headers of an archive, which can be encrypted.
struct Headers<'a> {
    source: &'a Source,
    pos: u64,
    crypt: Crypt,
    /// Whether errors can come from a wrong password.
    is_unsure: bool,
}

impl Headers<'_> {
    /// Everything from now on is encrypted.
    fn encrypt(&mut self, crypt: Crypt) -> Result<()> {
        self.crypt = crypt;
        self.is_unsure = is_unsure(crypt, self.source)?;
        Ok(())
    }

    /// Reads the next header, and goes to its end. `size` finds out the size of a header from its
    /// first 7 bytes, or fewer at the end of the file, and `is_right` says whether it is one.
    fn next(
        &mut self,
        size: impl FnOnce(&[u8]) -> Result<u64>,
        is_right: impl FnOnce(&[u8]) -> bool,
    ) -> Result<Vec<u8>> {
        let result = self.read(size, is_right);
        if !self.is_unsure {
            return result;
        }
        if result.is_ok() {
            // The checksum was right, so the password is.
            self.source.secret()?.set_proven();
            self.is_unsure = false;
        }
        result.map_err(Error::or_wrong_password)
    }

    fn read(
        &mut self,
        size: impl FnOnce(&[u8]) -> Result<u64>,
        is_right: impl FnOnce(&[u8]) -> bool,
    ) -> Result<Vec<u8>> {
        let source = self.source;
        let rest = |at| source.section(at, source.len);
        // Each encrypted header has something in front of it that makes it different.
        let (before, mut data): (_, DynRead) = match self.crypt {
            Crypt::None | Crypt::Unknown => (0, Box::new(rest(self.pos))),
            Crypt::V4(_) => {
                let salt = source.array(self.pos)?;
                let data = decrypt4(rest(self.pos + 8), source.secret()?, Some(salt));
                (8, Box::new(data))
            }
            Crypt::V5 { crypt, .. } => {
                let iv = source.array(self.pos)?;
                let key = crypt.key(source.secret()?)?;
                (16, Box::new(key.decrypt(rest(self.pos + 16), iv)))
            }
        };
        let mut header = Vec::new();
        data.by_ref().take(7).read_to_end(&mut header)?;
        let size = size(&header)?;
        let missing = size.saturating_sub(header.len() as u64);
        data.take(missing).read_to_end(&mut header)?;
        if (header.len() as u64) < size {
            return Err(EARLY_END);
        }
        header.truncate(size as usize);
        if !is_right(&header) {
            return corrupt("wrong checksum of a RAR header");
        }
        let size = if before > 0 {
            size.next_multiple_of(16)
        } else {
            size
        };
        self.pos += before + size;
        Ok(header)
    }

    fn skip(&mut self, data: u64) -> Result<()> {
        self.pos = self.pos.checked_add(data).ok_or(EARLY_END)?;
        Ok(())
    }
}

/// Whether errors in something that is encrypted in this way can come from a wrong password.
fn is_unsure(crypt: Crypt, source: &Source) -> Result<bool> {
    Ok(match crypt {
        Crypt::None | Crypt::Unknown => false,
        Crypt::V4(_) => !source.secret()?.is_proven(),
        Crypt::V5 { crypt, .. } => !crypt.has_check() && !source.secret()?.is_proven(),
    })
}

/// Reads the headers in one file. Returns whether another file has to follow.
fn read_index4(
    source: &Source,
    start: u64,
    memory: &mut ListMemory,
    names: &mut Names,
    entries: &mut Vec<RarEntry>,
) -> Result<bool> {
    // Before version 3, archives had no mark at their end.
    let mut may_end = true;
    let mut headers = Headers {
        source,
        pos: start + MAGIC4.len() as u64,
        crypt: Crypt::None,
        is_unsure: false,
    };
    while headers.pos < source.len {
        let size = |start: &[u8]| match Fields(start.get(5..).ok_or(EARLY_END)?).u16()? {
            0..7 => corrupt("wrong RAR header"),
            size => Ok(size as u64),
        };
        let header = headers.next(size, |h| {
            // A comment inside of the main header is not part of the checksum.
            let has_comment = h[2] == 0x73 && h[3] & 2 != 0;
            has_comment || crc32(0, &h[2..]) as u16 == u16::from_le_bytes([h[0], h[1]])
        })?;
        let mut f = Fields(&header[2..]);
        let (kind, flags, _) = (f.u8()?, f.u16()?, f.u16()?);
        let mut data_size = if flags & 0x8000 != 0 {
            f.clone().u32()? as u64
        } else {
            0
        };
        match kind {
            0x73 if flags & 0x80 != 0 => headers.encrypt(Crypt::V4(None))?,
            // A file, or something else with the same header, such as a comment.
            0x74 | 0x7A => {
                let e = entry4(&mut f, flags, headers.pos, names)?;
                data_size = e.packed;
                if kind == 0x74 {
                    may_end &= !matches!(e.method, Method::Packed(_));
                    add(memory, entries, e)?;
                }
            }
            0x7B => return Ok(flags & 1 != 0),
            _ => {}
        }
        headers.skip(data_size)?;
    }
    if may_end && headers.pos <= source.len {
        Ok(entries.last().is_some_and(|e| e.goes_on))
    } else {
        Err(EARLY_END)
    }
}

fn entry4(f: &mut Fields, flags: u16, start: u64, names: &mut Names) -> Result<RarEntry> {
    let mut packed = f.u32()? as u64;
    let mut size = f.u32()? as u64;
    let system = f.u8()?;
    let crc = f.u32()?;
    let time = f.u32()?;
    let version = f.u8()?;
    let method = f.u8()?;
    let name_len = f.u16()? as usize;
    let attributes = f.u32()?;
    if flags & 0x100 != 0 {
        packed |= (f.u32()? as u64) << 32;
        size |= (f.u32()? as u64) << 32;
    }
    let name = f.bytes(name_len)?;
    let name = if flags & 0x200 != 0 {
        unicode_name(name)
    } else {
        names.decode(name)
    };
    let is_dir = flags & 0xE0 == 0xE0;
    let mut e = Entry::new(
        name.replace('\\', "/"),
        if is_dir {
            EntryKind::Directory
        } else {
            EntryKind::File
        },
    );
    let is_unix = system == 3;
    if is_unix {
        e.set_unix_mode(attributes);
    } else if attributes & 0x10 != 0 && system <= 2 {
        e.kind = EntryKind::Directory;
    }
    let salt = if flags & 0x400 != 0 {
        Some(f.array()?)
    } else {
        None
    };
    e.modified = dos_time(time);
    if flags & 0x1000 != 0 {
        more_exact_times(f, &mut e);
    }
    if is_unix {
        // RAR stores when the file was last changed in any way there.
        e.created = None;
    }
    e.local_time = e.modified.is_some();
    // MS-DOS, OS/2 and Windows.
    if system <= 2 {
        e.set_attributes(attributes);
    }
    e.size = Some(size);
    e.packed_size = Some(packed);
    e.encrypted = flags & 4 != 0;
    Ok(RarEntry {
        entry: e,
        parts: vec![(start, packed)],
        packed,
        checksum: Some(Expected::Crc32(crc)),
        method: match (method, version) {
            (0x30, _) => Method::Stored,
            (_, 29 | 36) => Method::Packed(Version::V29),
            _ => Method::Unknown(version as u32),
        },
        crypt: match version {
            _ if flags & 4 == 0 => Crypt::None,
            29 | 36 => Crypt::V4(salt),
            // Older versions had their own kinds of encryption.
            _ => Crypt::Unknown,
        },
        // The largest one there is. Headers can say less, but this does not cost anything.
        dictionary: 1 << 22,
        is_solid: flags & 0x10 != 0,
        goes_on: flags & 2 != 0,
        has_no_start: flags & 1 != 0,
    })
}

/// Reads more digits for the time of modification, which has steps of 2 s, and other times.
fn more_exact_times(f: &mut Fields, e: &mut Entry) {
    let Ok(flags) = f.u16() else {
        return;
    };
    // Four bits for each: when it was modified, made, and last read, and when it was packed.
    let mut next = |shift: u32, start: Option<SystemTime>| -> Option<SystemTime> {
        let flags = flags >> shift & 15;
        if flags & 8 == 0 {
            return None;
        }
        let start = start.or_else(|| dos_time(f.u32().ok()?));
        let mut steps = 0;
        for _ in 0..flags & 3 {
            steps = steps >> 8 | (f.u8().ok()? as u64) << 16;
        }
        let more = steps * 100 + (flags as u64 >> 2 & 1) * 1_000_000_000;
        start?.checked_add(Duration::from_nanos(more))
    };
    if e.modified.is_some() {
        e.modified = next(12, e.modified).or(e.modified);
        e.created = next(8, None);
    }
}

/// Names with other characters are stored twice: in an old encoding, and then as what to change
/// in that to get UTF-16.
fn unicode_name(name: &[u8]) -> String {
    let Some(zero) = name.iter().position(|b| *b == 0) else {
        return text(name);
    };
    let (old, rest) = (&name[..zero], &name[zero + 1..]);
    let mut out: Vec<u16> = Vec::new();
    let mut rest = rest.iter().map(|&b| b as u16);
    let mut decode = || -> Option<()> {
        let high = rest.next()? << 8;
        loop {
            let flags = rest.next()?;
            for shift in [6, 4, 2, 0] {
                match flags >> shift & 3 {
                    0 => out.push(rest.next()?),
                    1 => out.push(rest.next()? | high),
                    2 => out.push(rest.next()? | rest.next()? << 8),
                    _ => {
                        let n = rest.next()?;
                        let add = if n & 0x80 != 0 {
                            Some(rest.next()?)
                        } else {
                            None
                        };
                        for _ in 0..(n & 0x7F) + 2 {
                            let b = *old.get(out.len())? as u16;
                            out.push(add.map_or(b, |a| (b + a) & 0xFF | high));
                        }
                    }
                }
            }
        }
    };
    decode();
    String::from_utf16_lossy(&out)
}

/// Reads a number of variable length.
fn number(f: &mut Fields) -> Result<u64> {
    let mut v = 0;
    for i in 0..10 {
        let b = f.u8()?;
        v |= (b as u64 & 127).checked_shl(7 * i).unwrap_or(0);
        if b < 128 {
            return Ok(v);
        }
    }
    corrupt("impossible number in a RAR header")
}

/// Reads the headers in one file. Returns whether another file has to follow.
fn read_index5(
    source: &Source,
    start: u64,
    memory: &mut ListMemory,
    entries: &mut Vec<RarEntry>,
) -> Result<bool> {
    let mut headers = Headers {
        source,
        pos: start + MAGIC5.len() as u64,
        crypt: Crypt::None,
        is_unsure: false,
    };
    while headers.pos < source.len {
        let size = |start: &[u8]| {
            let mut f = Fields(start);
            f.u32()?;
            let size = number(&mut f)?;
            if size == 0 || size > 1 << 21 {
                return corrupt("wrong RAR header");
            }
            Ok((start.len() - f.0.len()) as u64 + size)
        };
        let header = headers.next(size, |h| crc32(0, &h[4..]).to_le_bytes() == h[..4])?;
        let mut f = Fields(&header[4..]);
        number(&mut f)?;
        let kind = number(&mut f)?;
        let flags = number(&mut f)?;
        let extra_size = if flags & 1 != 0 { number(&mut f)? } else { 0 };
        let data_size = if flags & 2 != 0 { number(&mut f)? } else { 0 };
        let Some(own_size) = (f.0.len() as u64).checked_sub(extra_size) else {
            return corrupt("wrong RAR header");
        };
        let extra = Fields(&f.0[own_size as usize..]);
        f.0 = &f.0[..own_size as usize];
        match kind {
            2 => {
                let e = entry5(f, extra, flags, headers.pos, data_size)?;
                add(memory, entries, e)?;
            }
            4 => {
                let Some(crypt) = crypt5(&mut f, false)? else {
                    return unsupported("this kind of RAR encryption");
                };
                headers.encrypt(crypt)?;
            }
            5 => return Ok(number(&mut f)? & 1 != 0),
            _ => {}
        }
        headers.skip(data_size)?;
    }
    // There always is a header for the end.
    Err(EARLY_END)
}

/// Reads how a file or the headers are encrypted. Returns None for unknown kinds.
fn crypt5(f: &mut Fields, has_iv: bool) -> Result<Option<Crypt>> {
    let version = number(f)?;
    let flags = number(f)?;
    let power = f.u8()?;
    if version != 0 || power > Crypt5::MAX_POWER {
        return Ok(None);
    }
    let salt = f.array()?;
    let iv = if has_iv { f.array()? } else { [0; 16] };
    let check = if flags & 1 != 0 {
        Some(f.array()?)
    } else {
        None
    };
    Ok(Some(Crypt::V5 {
        crypt: Crypt5::new(power, salt, check),
        iv,
        has_hidden_checksum: has_iv && flags & 2 != 0,
    }))
}

fn entry5(
    mut f: Fields,
    mut extra: Fields,
    header_flags: u64,
    start: u64,
    packed: u64,
) -> Result<RarEntry> {
    let flags = number(&mut f)?;
    let size = number(&mut f)?;
    let attributes = number(&mut f)?;
    let modified = if flags & 2 != 0 {
        unix_time(f.u32()? as i64, 0)
    } else {
        None
    };
    let mut checksum = if flags & 4 != 0 {
        Some(Expected::Crc32(f.u32()?))
    } else {
        None
    };
    let compression = number(&mut f)?;
    let system = number(&mut f)?;
    let name_len = number(&mut f)?;
    let name = f.bytes(usize::try_from(name_len).unwrap_or(usize::MAX))?;

    let is_dir = flags & 1 != 0;
    let mut e = Entry::new(
        text(name),
        if is_dir {
            EntryKind::Directory
        } else {
            EntryKind::File
        },
    );
    if system == 1 {
        e.set_unix_mode(attributes as u32);
    } else {
        e.set_attributes(attributes as u32);
    }
    e.modified = modified;
    e.size = if flags & 8 != 0 { None } else { Some(size) };
    e.packed_size = Some(packed);

    let mut crypt = Crypt::None;
    while !extra.0.is_empty() {
        let size = number(&mut extra)?;
        let mut x = Fields(extra.bytes(usize::try_from(size).unwrap_or(usize::MAX))?);
        match number(&mut x)? {
            1 => {
                e.encrypted = true;
                crypt = crypt5(&mut x, true)?.unwrap_or(Crypt::Unknown);
            }
            2 => {
                if number(&mut x)? == 0 {
                    let hash = x.bytes(32)?.try_into().expect("32 bytes");
                    checksum = Some(Expected::Blake2sp(hash));
                }
            }
            3 => {
                let (modified, created) = exact_times5(x)?;
                e.modified = modified.or(e.modified);
                // On Unix, RAR stores when the file was last changed in any way instead.
                e.created = created.filter(|_| system != 1);
            }
            5 => {
                e.kind = match number(&mut x)? {
                    1..=3 => EntryKind::Symlink,
                    4 => EntryKind::HardLink,
                    5 => EntryKind::Copy,
                    _ => EntryKind::Other,
                };
                number(&mut x)?;
                let len = number(&mut x)?;
                let target = x.bytes(usize::try_from(len).unwrap_or(usize::MAX))?;
                e.link_target = Some(text(target).replace('\\', "/"));
            }
            _ => {}
        }
    }

    let size_bits = compression >> 10;
    let (version, dictionary) = match compression & 63 {
        0 => (Some(Version::V50), (1u64 << 17) << (size_bits & 15)),
        1 => {
            let base = 1u64 << 17 << (size_bits & 31);
            // This can be a file that only uses the older method, in an archive with the newer.
            let is_old = compression >> 20 & 1 == 1;
            let version = if is_old { Version::V50 } else { Version::V70 };
            (Some(version), base + base / 32 * (compression >> 15 & 31))
        }
        _ => (None, 0),
    };
    Ok(RarEntry {
        entry: e,
        parts: vec![(start, packed)],
        packed,
        checksum,
        method: match version {
            _ if compression >> 7 & 7 == 0 => Method::Stored,
            Some(v) => Method::Packed(v),
            None => Method::Unknown(50 + (compression & 63) as u32),
        },
        crypt,
        dictionary,
        is_solid: compression & 0x40 != 0,
        goes_on: header_flags & 0x10 != 0,
        has_no_start: header_flags & 8 != 0,
    })
}

/// When a file was modified, and when it was made.
fn exact_times5(mut x: Fields) -> Result<(Option<SystemTime>, Option<SystemTime>)> {
    let flags = number(&mut x)?;
    // The third one is when it was last read.
    let has = [2, 4, 8].map(|bit| flags & bit != 0);
    let mut times = [None; 3];
    if flags & 1 == 0 {
        for (t, _) in times.iter_mut().zip(has).filter(|(_, has)| *has) {
            *t = windows_time(x.u64()?);
        }
        return Ok((times[0], times[1]));
    }
    let mut seconds = [0; 3];
    for (s, _) in seconds.iter_mut().zip(has).filter(|(_, has)| *has) {
        *s = x.u32()? as i64;
    }
    for i in (0..3).filter(|i| has[*i]) {
        // The parts of a second come behind all of the seconds.
        let nanos = if flags & 0x10 != 0 {
            x.u32()? & 0x3FFF_FFFF
        } else {
            0
        };
        times[i] = unix_time(seconds[i], nanos.min(999_999_999));
    }
    Ok((times[0], times[1]))
}

/// The data of a file, from several files of a split archive.
struct Parts(VecDeque<Section>);

impl Read for Parts {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while let Some(first) = self.0.front_mut() {
            let n = first.read(out)?;
            if n > 0 || out.is_empty() {
                return Ok(n);
            }
            self.0.pop_front();
        }
        Ok(0)
    }
}

/// Where the data of the current file comes from.
enum Data {
    Closed,
    Stored(Limited<DynRead>, Checked),
    /// Comes from the unpacker.
    Packed(Option<Checked>),
}

pub(crate) struct RarCursor {
    source: Source,
    index: Arc<RarIndex>,
    next: usize,
    data: Data,
    /// The unpacker, and the number of the entry that it is at. That is None after an error.
    unpacker: Option<(Unpacker<DynRead>, Option<usize>)>,
    budget: Budget,
    max_memory: u64,
}

impl RarCursor {
    pub(crate) fn new(
        source: Source,
        index: Arc<RarIndex>,
        budget: Budget,
        max_memory: u64,
    ) -> Self {
        RarCursor {
            source,
            index,
            next: 0,
            data: Data::Closed,
            unpacker: None,
            budget,
            max_memory,
        }
    }

    /// The packed data of an entry, without its encryption.
    fn input(&self, e: &RarEntry) -> Result<DynRead> {
        let parts = e.parts.iter();
        let parts = parts.map(|p| self.source.exact_section(p.0, p.1));
        let mut parts = parts.collect::<Result<VecDeque<_>>>()?;
        let data: DynRead = match parts.len() {
            1 => Box::new(parts.remove(0).expect("there is one")),
            _ => Box::new(Parts(parts)),
        };
        Ok(match e.crypt {
            Crypt::None => data,
            Crypt::V4(salt) => Box::new(decrypt4(data, self.source.secret()?, salt)),
            Crypt::V5 { crypt, iv, .. } => {
                let key = crypt.key(self.source.secret()?)?;
                Box::new(key.decrypt(data, iv))
            }
            Crypt::Unknown => return unsupported("this kind of RAR encryption"),
        })
    }

    /// Makes the unpacker ready for an entry, after going through all others that this needs.
    fn unpack(&mut self, entry: usize) -> Result<()> {
        let index = self.index.clone();
        let entries = &index.0;
        let is_packed =
            |i: &usize| matches!(entries[*i].method, Method::Packed(_)) && entries[*i].packed > 0;
        // Go back to the first file, or to the one that the unpacker is at.
        let current = self.unpacker.as_ref().and_then(|u| u.1);
        if current.is_none() {
            self.unpacker = None;
        }
        let mut todo = Vec::new();
        for i in (0..=entry).rev().filter(is_packed) {
            if current == Some(i) {
                break;
            }
            todo.push(i);
            if !entries[i].is_solid {
                self.unpacker = None;
                break;
            }
        }
        if let Some((u, i @ Some(_))) = &mut self.unpacker {
            // Finish the file that it is at.
            let number = i.take();
            drain(u, &self.budget)?;
            *i = number;
        }
        while let Some(i) = todo.pop() {
            let e = &entries[i];
            if e.is_incomplete() {
                return Err(self.source.missing_volume());
            }
            let Method::Packed(version) = e.method else {
                return corrupt("wrong method of a RAR entry");
            };
            let input = self.input(e)?;
            let (u, number) = match &mut self.unpacker {
                Some(u) => u,
                u => {
                    // The files that follow could need more than the first one.
                    let solid = entries[i + 1..]
                        .iter()
                        .take_while(|e| e.is_solid || e.entry.size == Some(0));
                    let size = solid.map(|e| e.dictionary).fold(e.dictionary, u64::max);
                    let window = Window::new(size, self.max_memory)?;
                    u.insert((Unpacker::new(Box::new(io::empty()), version, window), None))
                }
            };
            *number = None;
            u.start(input, version, e.entry.size.unwrap_or(u64::MAX))?;
            if i != entry {
                drain(u, &self.budget)?;
            }
            *number = Some(i);
        }
        Ok(())
    }

    fn open(&mut self, number: usize) -> Result<()> {
        let index = self.index.clone();
        let e = &index.0[number];
        if e.is_incomplete() {
            return Err(self.source.missing_volume());
        }
        let key = match e.crypt {
            Crypt::V5 {
                crypt,
                has_hidden_checksum: true,
                ..
            } if e.packed > 0 => Some(crypt.key(self.source.secret()?)?.for_checksum),
            _ => None,
        };
        let checked = |size| Checked::with_key(size, e.checksum, key);
        self.data = match e.method {
            _ if e.packed == 0 => {
                let nothing: DynRead = Box::new(io::empty());
                Data::Stored(
                    self.budget.limit(nothing),
                    Checked::new(e.entry.size.unwrap_or(0), None),
                )
            }
            Method::Stored => {
                let data = self.input(e)?;
                let checked = checked(e.entry.size.unwrap_or(e.packed));
                Data::Stored(self.budget.limit(data), checked)
            }
            Method::Packed(_) => {
                let is_unsure = is_unsure(e.crypt, &self.source)?;
                self.unpack(number).map_err(|err| {
                    if is_unsure {
                        err.or_wrong_password_at_start()
                    } else {
                        err
                    }
                })?;
                Data::Packed(e.entry.size.map(checked))
            }
            Method::Unknown(v) => {
                return unsupported(format!("version {}.{} of RAR compression", v / 10, v % 10));
            }
        };
        Ok(())
    }

    /// Whether errors in the data of the current entry can come from a wrong password.
    fn is_unsure(&self) -> Result<bool> {
        let entry = self.next.checked_sub(1).and_then(|i| self.index.0.get(i));
        entry.map_or(Ok(false), |e| is_unsure(e.crypt, &self.source))
    }

    /// Opens the data of the current entry. Returns whether there is any.
    fn open_current(&mut self) -> Result<bool> {
        let Some(number) = self.next.checked_sub(1).filter(|i| *i < self.index.0.len()) else {
            return Ok(false);
        };
        if self.index.0[number].entry.link_target.is_some() {
            return Ok(false);
        }
        if let Data::Closed = self.data {
            self.open(number)?;
        }
        Ok(true)
    }

    fn read_data(&mut self, out: &mut [u8]) -> Result<usize> {
        match &mut self.data {
            Data::Closed => Ok(0),
            Data::Stored(data, checked) => Ok(checked.read(data, out)?),
            Data::Packed(checked) => {
                let Some((u, number)) = &mut self.unpacker else {
                    return Err(AFTER_ERROR);
                };
                // After an error, there is no number, so the unpacker is not used any more.
                let current = number.take().ok_or(AFTER_ERROR)?;
                let mut data = Unpacked {
                    unpacker: u,
                    budget: &self.budget,
                };
                let n = match checked {
                    Some(c) => c.read(&mut data, out)?,
                    None => data.read(out)?,
                };
                *number = Some(current);
                Ok(n)
            }
        }
    }
}

struct Unpacked<'a> {
    unpacker: &'a mut Unpacker<DynRead>,
    budget: &'a Budget,
}

impl Read for Unpacked<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.unpacker.read(out)?;
        self.budget.spend(n as u64)?;
        Ok(n)
    }
}

/// Unpacks the rest of a file.
fn drain(unpacker: &mut Unpacker<DynRead>, budget: &Budget) -> Result<()> {
    io::copy(&mut Unpacked { unpacker, budget }, &mut io::sink())?;
    Ok(())
}

impl Cursor for RarCursor {
    fn next(&mut self) -> Result<Option<Entry>> {
        self.data = Data::Closed;
        let entry = self.index.0.get(self.next).map(|e| e.entry.clone());
        self.next = (self.next + 1).min(self.index.0.len() + 1);
        Ok(entry)
    }

    fn go_to(&mut self, index: usize) -> Result<Option<Entry>> {
        self.next = index.min(self.index.0.len());
        self.next()
    }

    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if !self.open_current()? {
            return Ok(0);
        }
        match self.read_data(out) {
            // Without a password, this does not get here.
            Err(e) if self.is_unsure().unwrap_or(false) => Err(e.or_wrong_password().into()),
            result => Ok(result?),
        }
    }

    fn open_encrypted(&mut self) -> Result<bool> {
        self.open_current()?;
        Ok(!self.is_unsure()?)
    }
}
