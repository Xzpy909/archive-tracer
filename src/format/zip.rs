//! ZIP archives.

use super::{Checked, Cursor, DynRead, Fields, proves_little};
use crate::checksum::{Expected, crc32};
use crate::codec::bzip2::Bzip2;
use crate::codec::inflate::Inflate;
use crate::codec::input::Input;
use crate::codec::lzma::{LzmaDecoder, Properties};
use crate::codec::window::{Decoded, Window};
use crate::codec::xz::Xz;
use crate::codec::zstd::Zstd;
use crate::crypto::zip::{ZipAes, ZipCrypto};
use crate::entry::{Entry, EntryKind, dos_time, unix_time, windows_time};
use crate::error::{EARLY_END_ZIP, Error, Result, corrupt, unsupported};
use crate::names::Names;
use crate::source::{Budget, ListMemory, Source, read_vec};
use std::collections::HashSet;
use std::io::{self, Read};
use std::sync::Arc;
use std::time::SystemTime;

pub(crate) const LOCAL: u32 = 0x0403_4B50;
pub(crate) const CENTRAL: u32 = 0x0201_4B50;
pub(crate) const END: u32 = 0x0605_4B50;
/// Can be in front of the sizes behind the data of an entry.
const SIZES: u32 = 0x0807_4B50;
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
    /// Whether the archive has several files. Then `base` is 0.
    is_split: bool,
}

/// Where an archive starts that follows something else, if there is one.
pub(crate) fn find_start(source: &Source) -> Option<u64> {
    let d = find_directory(source).ok()?;
    // In front of the first entry can be a program, whose size is not always part of `base`.
    let first = source.array::<46>(d.start).ok();
    let first = first.filter(|_| d.size > 0).map_or(0, |h| {
        u32::from_le_bytes([h[42], h[43], h[44], h[45]]) as u64
    });
    Some(d.base + first)
}

/// The last header of an archive, and where it is.
fn find_end(source: &Source) -> Result<(u64, [u8; 22])> {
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
    let i = place.ok_or(EARLY_END_ZIP)?;
    let header = tail[i..i + SIZE].try_into().expect("22 bytes");
    Ok((tail_start + i as u64, header))
}

/// How many files the archive is split into, from the last one of them.
pub(crate) fn volume_count(source: &Source) -> Result<usize> {
    let (end, h) = find_end(source)?;
    let mut last = u16::from_le_bytes([h[4], h[5]]) as u32;
    if last == 0xFFFF
        && let Some(l) = find_locator(source, end)?
    {
        last = u32::from_le_bytes([l[16], l[17], l[18], l[19]]).saturating_sub(1);
    }
    Ok(last as usize + 1)
}

fn find_directory(source: &Source) -> Result<Directory> {
    let (end, h) = find_end(source)?;
    let mut f = Fields(&h[4..]);
    let mut disks = (f.u16()? as u32, f.u16()? as u32);
    let (_, mut count) = (f.u16()?, f.u16()? as u64);
    let mut size = f.u32()? as u64;
    let mut offset = f.u32()? as u64;
    let mut directory_end = end;
    if (count == 0xFFFF
        || size == 0xFFFF_FFFF
        || offset == 0xFFFF_FFFF
        || disks.0 == 0xFFFF
        || disks.1 == 0xFFFF)
        && let Some((at, h)) = find_end64(source, end)?
    {
        let mut f = Fields(&h[16..]);
        disks = (f.u32()?, f.u32()?);
        f.bytes(8)?;
        count = f.u64()?;
        size = f.u64()?;
        offset = f.u64()?;
        directory_end = at;
    } else if disks == (0xFFFF, 0xFFFF) {
        disks = (0, 0);
    }
    let is_there = |at| size == 0 || source.array(at).is_ok_and(|b| b == CENTRAL.to_le_bytes());
    if disks != (0, 0) {
        // All places are in one of several files.
        let start = place_in(source, disks.1, offset)?;
        if !is_there(start) {
            return corrupt("the list of entries is not where it should be");
        }
        return Ok(Directory {
            start,
            size,
            count,
            base: 0,
            is_split: true,
        });
    }
    let Some(start) = directory_end.checked_sub(size) else {
        return corrupt("wrong size of the list of entries");
    };
    let (start, base) = if start >= offset && is_there(start) {
        (start, start - offset)
    } else if is_there(offset) {
        (offset, 0)
    } else {
        return corrupt("the list of entries is not where it should be");
    };
    Ok(Directory {
        start,
        size,
        count,
        base,
        is_split: false,
    })
}

/// Where something is in all files together, if it is at `offset` in one of them.
fn place_in(source: &Source, disk: u32, offset: u64) -> Result<u64> {
    let start = source.volumes.get(disk as usize);
    let start = start.ok_or_else(|| source.missing_volume())?;
    let place = start.checked_add(offset);
    place.ok_or(Error::Corrupt("impossible place of an entry"))
}

/// Finds what says where the end header with 64 bit numbers is.
fn find_locator(source: &Source, end: u64) -> Result<Option<[u8; 20]>> {
    let Some(at) = end.checked_sub(20) else {
        return Ok(None);
    };
    let locator = source.array::<20>(at)?;
    Ok(Some(locator).filter(|l| l[..4] == END64_LOCATOR.to_le_bytes()))
}

/// Finds the end header with 64 bit numbers, which has its place before the normal one.
fn find_end64(source: &Source, end: u64) -> Result<Option<(u64, [u8; 56])>> {
    let Some(locator) = find_locator(source, end)? else {
        return Ok(None);
    };
    let mut f = Fields(&locator[4..]);
    let (disk, offset) = (f.u32()?, f.u64()?);
    let start = source.volumes.get(disk as usize).copied().unwrap_or(0);
    for at in [start.checked_add(offset), end.checked_sub(20 + 56)]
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

/// Reads the list of entries. If it is damaged, this finds the entries without it, as far as
/// possible, and also returns the error.
pub(crate) fn read_index(
    source: &Source,
    memory: &mut ListMemory,
    names: &mut Names,
) -> Result<(Vec<ZipEntry>, Option<Error>)> {
    let mut entries = Vec::new();
    let directory = find_directory(source);
    // In front of the archive, there can be another one inside of a program.
    let start = directory.as_ref().map_or(0, |d| d.base);
    let result = directory.and_then(|d| read_entries(source, &d, memory, names, &mut entries));
    if let Err(Error::Corrupt(_)) = result {
        find_entries(source, start, memory, names, &mut entries)?;
    }
    let damage = super::damage(result, &entries)?;
    Ok((entries, damage))
}

/// Finds the entries that are not in the list by the headers in front of their data.
fn find_entries(
    source: &Source,
    start: u64,
    memory: &mut ListMemory,
    names: &mut Names,
    entries: &mut Vec<ZipEntry>,
) -> Result<()> {
    let known: HashSet<u64> = entries.iter().map(|e| e.start).collect();
    let mut pos = start;
    while let Some((at, signature)) = find(source, pos, |b| {
        b.starts_with(&LOCAL.to_le_bytes()) || b.starts_with(&CENTRAL.to_le_bytes())
    })? {
        // Behind the first header of the list, there are no more entries. But what looks like it
        // can also be in damaged data, so this only believes it where an entry ended.
        if signature == CENTRAL && at == pos {
            break;
        }
        if signature == CENTRAL {
            pos = at + 4;
            continue;
        }
        let (e, end) = local_entry(source, at, names)?;
        pos = end;
        if let Some(e) = e.filter(|_| !known.contains(&at)) {
            spend(memory, &e)?;
            entries.push(e);
        }
    }
    Ok(())
}

/// Reads the header in front of the data of an entry. Returns where to go on, and the entry if this
/// is one.
fn local_entry(source: &Source, at: u64, names: &mut Names) -> Result<(Option<ZipEntry>, u64)> {
    // Only what was looked at is skipped, so that this does not read the same data again and again.
    let not_here = Ok((None, at + 4));
    let mut header = Vec::new();
    source.section(at, 30).read_to_end(&mut header)?;
    if header.len() < 30 {
        return not_here;
    }
    let len = |at: usize| u16::from_le_bytes([header[at], header[at + 1]]) as usize;
    let mut name = vec![0; len(26)];
    let mut from = source.section(at + 30, name.len() as u64);
    // No name has such characters, but every signature does.
    for piece in name.chunks_mut(256) {
        match from.read_exact(piece) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return not_here,
            result => result?,
        }
        if piece.iter().any(|b| *b < b' ') {
            return not_here;
        }
    }
    let mut extra = Vec::new();
    let extra_at = at + 30 + name.len() as u64;
    let data = extra_at + len(28) as u64;
    source
        .section(extra_at, len(28) as u64)
        .read_to_end(&mut extra)?;
    if name.is_empty() || extra.len() < len(28) {
        return not_here;
    }
    // The header in the list has the same fields, and a few more. Which system made the archive is
    // only there, so this takes the one with the fewest consequences.
    let mut h = [0; 46];
    h[6..32].copy_from_slice(&header[4..30]);
    let Ok(mut e) = entry(&h, &name, &extra, |_, _| Ok(at), names) else {
        return Ok((None, data));
    };
    let mut end = data.saturating_add(e.packed);
    if e.flags & 8 != 0 {
        // The checksum follows the data, and so do the sizes if they are not here.
        let sizes = if e.packed == 0 {
            find_sizes(source, data)?
        } else {
            sizes_at(source, data, end)?
        };
        if let Some(s) = sizes {
            e.crc = e.crc.map(|_| s.crc);
            (e.packed, e.size, end) = (s.packed, s.size, s.end);
            e.entry.size = Some(e.size);
        } else if e.packed == 0 {
            // Everything up to the end of the file, which must fail in the end.
            end = source.len.max(data);
            (e.packed, e.size) = (end - data, u64::MAX);
            e.entry.size = None;
        }
        e.entry.packed_size = Some(e.packed);
    }
    Ok((Some(e), end))
}

/// What can follow the data of an entry.
struct Sizes {
    crc: u32,
    packed: u64,
    size: u64,
    /// Where this ends.
    end: u64,
}

/// Reads the sizes at `at`, if they are those of the data from `data` up to there.
fn sizes_at(source: &Source, data: u64, at: u64) -> Result<Option<Sizes>> {
    let mut h = Vec::new();
    source.section(at, 24).read_to_end(&mut h)?;
    let Some(h) = h.strip_prefix(&SIZES.to_le_bytes()) else {
        return Ok(None);
    };
    // The sizes can have 32 or 64 bits. Only the right place has the right one.
    let packed = at - data;
    let mut f = Fields(h);
    if let (Ok(crc), Ok(p), Ok(size)) = (f.u32(), f.u32(), f.u32())
        && p as u64 == packed
    {
        let (size, end) = (size as u64, at + 16);
        return Ok(Some(Sizes {
            crc,
            packed,
            size,
            end,
        }));
    }
    let mut f = Fields(h);
    if let (Ok(crc), Ok(p), Ok(size)) = (f.u32(), f.u64(), f.u64())
        && p == packed
    {
        let end = at + 24;
        return Ok(Some(Sizes {
            crc,
            packed,
            size,
            end,
        }));
    }
    Ok(None)
}

/// Finds the sizes behind data that starts here.
fn find_sizes(source: &Source, data: u64) -> Result<Option<Sizes>> {
    let mut pos = data;
    let is_sizes = |b: &[u8]| b.starts_with(&SIZES.to_le_bytes());
    while let Some((at, _)) = find(source, pos, is_sizes)? {
        if let Some(sizes) = sizes_at(source, data, at)? {
            return Ok(Some(sizes));
        }
        pos = at + 1;
    }
    Ok(None)
}

/// Finds the next place from `pos` on where `is_it` is true for at least 4 bytes, and returns it
/// with these 4 bytes as a number. They start with `P`, as all signatures.
fn find(source: &Source, pos: u64, is_it: impl Fn(&[u8]) -> bool) -> Result<Option<(u64, u32)>> {
    let mut data = source.section(pos, source.len);
    let mut buf = Vec::new();
    // It is mostly right here, so this starts with a few bytes.
    data.by_ref().take(16).read_to_end(&mut buf)?;
    let mut start = pos;
    let mut len = buf.len();
    let mut n = len;
    loop {
        let found = buf[..len].windows(4).position(|b| b[0] == b'P' && is_it(b));
        if let Some(i) = found {
            let b = [buf[i], buf[i + 1], buf[i + 2], buf[i + 3]];
            return Ok(Some((start + i as u64, u32::from_le_bytes(b))));
        }
        if n == 0 {
            return Ok(None);
        }
        // A signature can start in the last bytes.
        let done = len.saturating_sub(3);
        buf.copy_within(done..len, 0);
        start += done as u64;
        len -= done;
        buf.resize(1 << 16, 0);
        n = data.read(&mut buf[len..])?;
        len += n;
    }
}

/// Counts the memory for an entry. The list for the caller has it once more.
fn spend(memory: &mut ListMemory, e: &ZipEntry) -> Result<()> {
    memory.spend_for::<ZipEntry>(1)?;
    memory.spend(2 * e.entry.memory())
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
        let place = |disk: u32, start: u64| {
            if d.is_split {
                place_in(source, disk, start)
            } else if disk != 0 && disk != 0xFFFF {
                Err(source.missing_volume())
            } else {
                let place = start.checked_add(d.base);
                place.ok_or(Error::Corrupt("impossible place of an entry"))
            }
        };
        let e = entry(&h, name, &rest[..len(30)], place, names)?;
        spend(memory, &e)?;
        entries.push(e);
    }
    if (entries.len() as u64) < d.count {
        return corrupt("the list of entries is not complete");
    }
    Ok(())
}

/// Reads a header of the list. `place` finds out where the entry is, from the number of the file
/// and the place in it.
fn entry(
    h: &[u8; 46],
    name: &[u8],
    extra: &[u8],
    place: impl FnOnce(u32, u64) -> Result<u64>,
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
    let start = place(disk, start)?;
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
    matches!(method, 0 | 8 | 9 | 12 | 14 | 93 | 95)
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
            93 => Box::new(Zstd::new(data, self.max_memory)?),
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
