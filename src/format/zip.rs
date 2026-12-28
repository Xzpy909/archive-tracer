//! ZIP archives.

use super::{Checked, Cursor, DynRead, Fields, proves_little};
use crate::checksum::{Expected, crc32};
use crate::codec::bzip2::Bzip2;
use crate::codec::inflate::Inflate;
use crate::codec::input::Input;
use crate::codec::lzma::{LzmaDecoder, Properties};
use crate::codec::window::{Decoded, Window};
use crate::codec::xz::Xz;
use crate::crypto::zip::{ZipAes, ZipCrypto};
use crate::entry::{Entry, EntryKind, dos_time, unix_time, windows_time};
use crate::error::{Error, Result, corrupt, unsupported};
use crate::names::Names;
use crate::source::{Budget, ListMemory, Source, read_vec};
use std::io::{self, Read};
use std::sync::Arc;
use std::time::SystemTime;

pub(crate) const LOCAL: u32 = 0x0403_4B50;
pub(crate) const CENTRAL: u32 = 0x0201_4B50;
pub(crate) const END: u32 = 0x0605_4B50;
pub(crate) const END64: u32 = 0x0606_4B50;
pub(crate) const END64_LOCATOR: u32 = 0x0706_4B50;

/// How an entry is encrypted.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Crypt {
    None,
    /// The old way. The byte is there to notice most wrong passwords.
    Old(u8),
    /// AES, with a strength of 1 to 3.
    Aes(u8),
    /// What PKZIP does, which can also use certificates. Hardly any other program has it.
    Unknown,
}

pub(crate) struct ZipEntry {
    pub(crate) entry: Entry,
    method: u16,
    flags: u16,
    /// None if there is another checksum, for the encrypted data.
    crc: Option<u32>,
    crypt: Crypt,
    packed: u64,
    size: u64,
    /// Where its local header is in the file.
    start: u64,
}

/// What the end of the archive says about the list of entries.
struct Directory {
    start: u64,
    size: u64,
    /// How many entries there are.
    count: u64,
    /// How many bytes are in the file before the archive starts.
    base: u64,
}

/// Whether there is an end of an archive, for files that start with something else.
pub(crate) fn has_end(source: &Source) -> bool {
    find_directory(source).is_ok()
}

fn find_directory(source: &Source) -> Result<Directory> {
    const SIZE: usize = 22;
    // A comment can follow the last header, and could contain what looks like a header.
    let len = source.len.min((SIZE + 0xFFFF) as u64);
    let tail_start = source.len - len;
    let tail = read_vec(source.section(tail_start, len), len)?;
    let mut place = None;
    for i in (0..(tail.len() + 1).saturating_sub(SIZE)).rev() {
        if tail[i..i + 4] == END.to_le_bytes() {
            let end = i + SIZE + u16::from_le_bytes([tail[i + 20], tail[i + 21]]) as usize;
            if end == tail.len() {
                place = Some(i);
                break;
            }
            // There may be something behind the archive.
            if end < tail.len() && place.is_none() {
                place = Some(i);
            }
        }
    }
    let Some(i) = place else {
        return corrupt("a ZIP archive without an end");
    };
    let mut f = Fields(&tail[i + 4..]);
    let disks = (f.u16()?, f.u16()?);
    let (_, mut count) = (f.u16()?, f.u16()? as u64);
    let mut size = f.u32()? as u64;
    let mut offset = f.u32()? as u64;
    let end = tail_start + i as u64;
    let mut directory_end = end;

    let mut split = disks != (0, 0) && disks != (0xFFFF, 0xFFFF);
    if (count == 0xFFFF || size == 0xFFFF_FFFF || offset == 0xFFFF_FFFF)
        && let Some((at, h)) = find_end64(source, end)?
    {
        let mut f = Fields(&h[16..]);
        split = (f.u32()?, f.u32()?) != (0, 0);
        f.bytes(8)?;
        count = f.u64()?;
        size = f.u64()?;
        offset = f.u64()?;
        directory_end = at;
    }
    if split {
        return unsupported("ZIP archives in several files");
    }
    let Some(start) = directory_end.checked_sub(size) else {
        return corrupt("wrong size of the list of entries");
    };
    let is_there = |at| size == 0 || source.array(at).is_ok_and(|b| b == CENTRAL.to_le_bytes());
    if start >= offset && is_there(start) {
        Ok(Directory {
            start,
            size,
            count,
            base: start - offset,
        })
    } else if is_there(offset) {
        Ok(Directory {
            start: offset,
            size,
            count,
            base: 0,
        })
    } else {
        corrupt("the list of entries is not where it should be")
    }
}

/// Finds the end header with 64 bit numbers, which has its place before the normal one.
fn find_end64(source: &Source, end: u64) -> Result<Option<(u64, [u8; 56])>> {
    let Some(locator_at) = end.checked_sub(20) else {
        return Ok(None);
    };
    let locator = source.array::<20>(locator_at)?;
    if locator[..4] != END64_LOCATOR.to_le_bytes() {
        return Ok(None);
    }
    let offset = u64::from_le_bytes(locator[8..16].try_into().expect("8 bytes"));
    for at in [Some(offset), locator_at.checked_sub(56)]
        .into_iter()
        .flatten()
    {
        if at.checked_add(56).is_some_and(|e| e <= source.len) {
            let h = source.array::<56>(at)?;
            if h[..4] == END64.to_le_bytes() {
                return Ok(Some((at, h)));
            }
        }
    }
    corrupt("the end of the ZIP archive is not where it should be")
}

/// Reads the list of entries. If only a part of it can be read, this also returns why.
pub(crate) fn read_index(
    source: &Source,
    memory: &mut ListMemory,
    names: &mut Names,
) -> Result<(Vec<ZipEntry>, Option<Error>)> {
    let d = find_directory(source)?;
    let mut entries = Vec::new();
    let result = read_entries(source, &d, memory, names, &mut entries);
    let damage = super::damage(result, &entries)?;
    Ok((entries, damage))
}

fn read_entries(
    source: &Source,
    d: &Directory,
    memory: &mut ListMemory,
    names: &mut Names,
    entries: &mut Vec<ZipEntry>,
) -> Result<()> {
    let mut input = Input::new(source.exact_section(d.start, d.size)?);
    while !input.is_at_end()? {
        let start = input.array::<46>();
        // Some programs only store the lower bits of the number, if there are too many entries.
        let n = entries.len() as u64;
        let has_all = n == d.count || n & 0xFFFF == d.count;
        let h = match start {
            Ok(h) if h[..4] == CENTRAL.to_le_bytes() => h,
            // A signature can follow the entries.
            Ok(_) | Err(Error::Corrupt(_)) if has_all => return Ok(()),
            Ok(_) => return corrupt("not a header of a ZIP entry"),
            Err(e) => return Err(e),
        };
        let len = |at: usize| u16::from_le_bytes([h[at], h[at + 1]]) as usize;
        let mut rest = vec![0; len(28) + len(30) + len(32)];
        input.exact(&mut rest)?;
        let (name, rest) = rest.split_at(len(28));
        let e = entry(&h, name, &rest[..len(30)], d.base, names)?;
        // The list for the caller has it once more.
        memory.spend_for::<ZipEntry>(1)?;
        memory.spend(2 * e.entry.memory())?;
        entries.push(e);
    }
    if (entries.len() as u64) < d.count {
        return corrupt("the list of entries is not complete");
    }
    Ok(())
}

fn entry(
    h: &[u8; 46],
    name: &[u8],
    extra: &[u8],
    base: u64,
    names: &mut Names,
) -> Result<ZipEntry> {
    let mut f = Fields(&h[4..]);
    let made_by = f.u16()?;
    let _needed = f.u16()?;
    let flags = f.u16()?;
    let mut method = f.u16()?;
    let time = f.u32()?;
    let crc = f.u32()?;
    let mut packed = f.u32()? as u64;
    let mut size = f.u32()? as u64;
    f.bytes(6)?;
    let mut disk = f.u16()? as u32;
    let _internal = f.u16()?;
    let attributes = f.u32()?;
    let mut start = f.u32()? as u64;

    let mut path = if flags & 0x800 != 0 {
        super::text(name)
    } else {
        names.decode(name)
    };
    let mut modified = dos_time(time);
    let mut crypt = match flags & 0x41 {
        // With a data descriptor, the checksum was not known yet.
        1 if flags & 8 != 0 => Crypt::Old((time >> 8) as u8),
        1 => Crypt::Old((crc >> 24) as u8),
        0 | 0x40 => Crypt::None,
        _ => Crypt::Unknown,
    };
    let mut has_crc = true;
    let mut created = None;
    let mut local_time = modified.is_some();
    let mut extra = Fields(extra);
    // Some programs leave a few bytes at the end, which do not matter.
    while let (Ok(id), Ok(len)) = (extra.u16(), extra.u16()) {
        let Ok(data) = extra.bytes(len as usize) else {
            break;
        };
        let mut x = Fields(data);
        match id {
            // Numbers that need 64 bits, but only those.
            1 => {
                for v in [&mut size, &mut packed, &mut start] {
                    if *v == 0xFFFF_FFFF {
                        *v = x.u64()?;
                    }
                }
                if disk == 0xFFFF {
                    disk = x.u32()?;
                }
            }
            0x5455 => {
                if x.u8().is_ok_and(|flags| flags & 1 == 1)
                    && let Ok(t) = x.u32()
                {
                    modified = unix_time(t as i32 as i64, 0);
                    local_time = false;
                }
            }
            0x000A => {
                if let Some((m, c)) = times_from_ntfs(data) {
                    (modified, created, local_time) = (Some(m), c, false);
                }
            }
            0x9901 if method == 99 && matches!(crypt, Crypt::Old(_)) => {
                let version = x.u16()?;
                x.bytes(2)?;
                let strength = x.u8()?;
                method = x.u16()?;
                crypt = match (version, strength) {
                    (1 | 2, 1..=3) => Crypt::Aes(strength),
                    _ => Crypt::Unknown,
                };
                // In version 2, the field for it is 0.
                has_crc = version == 1;
            }
            0x7075 => {
                // The name in UTF-8, if it belongs to the other one.
                if x.u8().is_ok_and(|v| v == 1)
                    && x.u32().is_ok_and(|c| c == crc32(0, name))
                    && let Ok(s) = std::str::from_utf8(x.0)
                {
                    path = s.to_owned();
                }
            }
            _ => {}
        }
    }
    if disk != 0 && disk != 0xFFFF {
        return unsupported("ZIP archives in several files");
    }

    let system = made_by >> 8;
    if system == 0 {
        // Windows does not allow this in names, but some programs use it to separate folders.
        path = path.replace('\\', "/");
    }
    let is_dir = path.ends_with('/') || (system == 0 && attributes & 0x10 != 0);
    let mut e = Entry::new(
        path,
        if is_dir {
            EntryKind::Directory
        } else {
            EntryKind::File
        },
    );
    if matches!(system, 3 | 19) && attributes >> 16 != 0 {
        e.set_unix_mode(attributes >> 16);
        if is_dir {
            e.kind = EntryKind::Directory;
        }
    }
    e.size = Some(size);
    e.packed_size = Some(packed);
    (e.modified, e.created, e.local_time) = (modified, created, local_time);
    // MS-DOS, and two file systems of Windows.
    if matches!(system, 0 | 10 | 14) {
        e.set_attributes(attributes);
    }
    e.encrypted = flags & 1 != 0;
    let start = start
        .checked_add(base)
        .ok_or(Error::Corrupt("impossible place of an entry"))?;
    Ok(ZipEntry {
        entry: e,
        method,
        flags,
        crc: has_crc.then_some(crc),
        crypt,
        packed,
        size,
        start,
    })
}

/// When the file was modified, and when it was made.
fn times_from_ntfs(data: &[u8]) -> Option<(SystemTime, Option<SystemTime>)> {
    let mut f = Fields(data.get(4..)?);
    while let (Ok(tag), Ok(len)) = (f.u16(), f.u16()) {
        let data = f.bytes(len as usize).ok()?;
        if tag == 1 {
            let mut f = Fields(data);
            let modified = windows_time(f.u64().ok()?)?;
            let _last_read = f.u64();
            let created = f.u64().ok().filter(|t| *t != 0).and_then(windows_time);
            return Some((modified, created));
        }
    }
    None
}

/// The smallest entry that a password can be tried on.
pub(crate) fn easiest_encrypted(entries: &[ZipEntry]) -> Option<usize> {
    let entries = entries.iter().enumerate();
    entries
        .filter(|(_, e)| matches!(e.crypt, Crypt::Old(_) | Crypt::Aes(_)) && has_method(e.method))
        .min_by_key(|(_, e)| (proves_little(e.size), e.size))
        .map(|(i, _)| i)
}

fn has_method(method: u16) -> bool {
    matches!(method, 0 | 8 | 9 | 12 | 14 | 95)
}

/// The data of the current entry.
struct Data {
    data: DynRead,
    checked: Checked,
    /// Verifies the encrypted data in the end.
    aes: Option<ZipAes>,
    /// Whether errors can come from a wrong password.
    is_unsure: bool,
}

impl Data {
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        let n = self.checked.read(&mut self.data, out)?;
        if n == 0 && !out.is_empty() {
            if self.data.read(&mut [0])? != 0 {
                return corrupt("an entry has more data than it says");
            }
            if let Some(aes) = &self.aes {
                aes.clone().finish()?;
                self.aes = None;
            }
        }
        Ok(n)
    }
}

pub(crate) struct ZipCursor {
    source: Source,
    entries: Arc<Vec<ZipEntry>>,
    /// The number of the next entry.
    next: usize,
    data: Option<Data>,
    budget: Budget,
    max_memory: u64,
}

impl ZipCursor {
    pub(crate) fn new(
        source: Source,
        entries: Arc<Vec<ZipEntry>>,
        budget: Budget,
        max_memory: u64,
    ) -> Self {
        ZipCursor {
            source,
            entries,
            next: 0,
            data: None,
            budget,
            max_memory,
        }
    }

    fn open(&self, e: &ZipEntry) -> Result<Data> {
        if !has_method(e.method) {
            return unsupported(format!("ZIP compression method {}", e.method));
        }
        if e.crypt == Crypt::Unknown {
            return unsupported("this kind of ZIP encryption");
        }
        if e.crypt != Crypt::None {
            self.source.secret()?;
        }
        let h = self.source.array::<30>(e.start)?;
        if h[..4] != LOCAL.to_le_bytes() {
            return corrupt("a ZIP entry is not where it should be");
        }
        let len = |at: usize| u16::from_le_bytes([h[at], h[at + 1]]) as u64;
        let data = self
            .source
            .exact_section(e.start + 30 + len(26) + len(28), e.packed)?;
        let mut aes = None;
        let is_unsure = matches!(e.crypt, Crypt::Old(_));
        let data: DynRead = match e.crypt {
            Crypt::None | Crypt::Unknown => Box::new(data),
            Crypt::Old(check) => Box::new(ZipCrypto::new(data, self.source.secret()?, check)?),
            Crypt::Aes(strength) => {
                let secret = self.source.secret()?;
                let data = ZipAes::new(Box::new(data), e.packed, secret, strength)?;
                aes = Some(data.clone());
                Box::new(data)
            }
        };
        let data = self.unpack(e, data).map_err(|err| {
            if is_unsure {
                err.or_wrong_password()
            } else {
                err
            }
        })?;
        Ok(Data {
            data: Box::new(self.budget.limit(data)),
            checked: Checked::new(e.size, e.crc.map(Expected::Crc32)),
            aes,
            is_unsure,
        })
    }

    fn unpack(&self, e: &ZipEntry, mut data: DynRead) -> Result<DynRead> {
        Ok(match e.method {
            0 => data,
            8 | 9 => {
                let window = Inflate::<DynRead>::window()?;
                Box::new(Decoded::new(Inflate::new(data, e.method == 9), window))
            }
            12 => Box::new(Bzip2::new(data)),
            14 => {
                // Two bytes for the version of the program, then the size of the properties.
                let mut h = [0; 9];
                data.read_exact(&mut h)?;
                if h[2..4] != [5, 0] {
                    return corrupt("wrong LZMA properties");
                }
                let dictionary = u32::from_le_bytes([h[5], h[6], h[7], h[8]]) as u64;
                let window = Window::new(dictionary.min(e.size), self.max_memory)?;
                let has_marker = e.flags & 2 != 0;
                let size = if has_marker { None } else { Some(e.size) };
                let p = Properties::from_byte(h[4])?;
                Box::new(Decoded::new(LzmaDecoder::new(data, p, size), window))
            }
            95 => Box::new(Xz::new(data, self.max_memory)),
            m => return unsupported(format!("ZIP compression method {m}")),
        })
    }
}

impl Cursor for ZipCursor {
    fn next(&mut self) -> Result<Option<Entry>> {
        self.data = None;
        let entry = self.entries.get(self.next).map(|e| e.entry.clone());
        // Stay one behind the end, so that `read` gives nothing there.
        self.next = (self.next + 1).min(self.entries.len() + 1);
        Ok(entry)
    }

    fn go_to(&mut self, index: usize) -> Result<Option<Entry>> {
        self.next = index.min(self.entries.len());
        self.next()
    }

    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.data.is_none() {
            let entries = self.entries.clone();
            let Some(e) = self.next.checked_sub(1).and_then(|i| entries.get(i)) else {
                return Ok(0);
            };
            self.data = Some(self.open(e)?);
        }
        let Some(data) = &mut self.data else {
            return Ok(0);
        };
        match data.read(out) {
            Err(e) if data.is_unsure => Err(e.or_wrong_password().into()),
            result => Ok(result?),
        }
    }

    fn open_encrypted(&mut self) -> Result<bool> {
        // With no space for data, this only opens the entry.
        self.read(&mut [])?;
        Ok(self.data.as_ref().is_none_or(|d| !d.is_unsure))
    }
}
