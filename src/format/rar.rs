//! RAR archives, from version 3 on.

use super::{Checked, Cursor, Fields, text};
use crate::checksum::{Expected, crc32};
use crate::codec::rar::{Unpacker, Version};
use crate::codec::window::Window;
use crate::entry::{Entry, EntryKind, dos_time, unix_time, windows_time};
use crate::error::{AFTER_ERROR, EARLY_END, Error, Result, corrupt, unsupported};
use crate::source::{Budget, Limited, ListMemory, Section, Source, read_vec};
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

struct RarEntry {
    entry: Entry,
    /// Where the packed data is.
    start: u64,
    packed: u64,
    checksum: Option<Expected>,
    method: Method,
    dictionary: u64,
    /// Whether this needs the data of the files before it.
    is_solid: bool,
    /// Whether a part of this is in another file.
    is_split: bool,
}

pub(crate) struct RarIndex(Vec<RarEntry>);

impl RarIndex {
    pub(crate) fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.0.iter().map(|e| &e.entry)
    }
}

/// Counts the memory for an entry. The list for the caller has it once more.
fn spend(memory: &mut ListMemory, e: &RarEntry) -> Result<()> {
    memory.spend_for::<RarEntry>(1)?;
    memory.spend(2 * e.entry.memory())
}

pub(crate) fn read_index(source: &Source, memory: &mut ListMemory) -> Result<RarIndex> {
    let magic = source.array::<8>(0)?;
    if magic == MAGIC5 {
        read_index5(source, memory)
    } else {
        read_index4(source, memory)
    }
    .map(RarIndex)
}

fn read_index4(source: &Source, memory: &mut ListMemory) -> Result<Vec<RarEntry>> {
    let mut entries = Vec::new();
    let mut pos = MAGIC4.len() as u64;
    while pos < source.len {
        let start = source.array::<7>(pos)?;
        let mut f = Fields(&start);
        let (crc, kind, flags, size) = (f.u16()?, f.u8()?, f.u16()?, f.u16()? as u64);
        if size < 7 {
            return corrupt("wrong RAR header");
        }
        let header = read_vec(source.section(pos, size), size)?;
        // A comment inside of the main header is not part of the checksum.
        let has_comment = kind == 0x73 && flags & 2 != 0;
        if !has_comment && crc32(0, &header[2..]) as u16 != crc {
            return corrupt("wrong checksum of a RAR header");
        }
        let mut f = Fields(&header[7..]);
        let data_start = pos + size;
        let mut data_size = if flags & 0x8000 != 0 {
            f.clone().u32()? as u64
        } else {
            0
        };
        match kind {
            0x73 if flags & 0x80 != 0 => return Err(Error::Encrypted),
            // A file, or something else with the same header, such as a comment.
            0x74 | 0x7A => {
                let e = entry4(&mut f, flags, data_start)?;
                data_size = e.packed;
                if kind == 0x74 {
                    spend(memory, &e)?;
                    entries.push(e);
                }
            }
            0x7B => break,
            _ => {}
        }
        pos = data_start.checked_add(data_size).ok_or(EARLY_END)?;
    }
    Ok(entries)
}

fn entry4(f: &mut Fields, flags: u16, start: u64) -> Result<RarEntry> {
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
        text(name)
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
    if system == 3 {
        e.set_unix_mode(attributes);
    } else if attributes & 0x10 != 0 && system <= 2 {
        e.kind = EntryKind::Directory;
    }
    if flags & 0x400 != 0 {
        f.bytes(8)?;
    }
    e.modified = dos_time(time);
    if flags & 0x1000 != 0 {
        e.modified = more_exact_time(f)
            .and_then(|t| e.modified?.checked_add(t))
            .or(e.modified);
    }
    e.size = Some(size);
    e.packed_size = Some(packed);
    e.encrypted = flags & 4 != 0;
    Ok(RarEntry {
        entry: e,
        start,
        packed,
        checksum: Some(Expected::Crc32(crc)),
        method: match (method, version) {
            (0x30, _) => Method::Stored,
            (_, 29 | 36) => Method::Packed(Version::V29),
            _ => Method::Unknown(version as u32),
        },
        // The largest one there is. Headers can say less, but this does not cost anything.
        dictionary: 1 << 22,
        is_solid: flags & 0x10 != 0,
        is_split: flags & 3 != 0,
    })
}

/// What has to be added to the time of modification, which has steps of 2 s.
fn more_exact_time(f: &mut Fields) -> Option<Duration> {
    let flags = f.u16().ok()? >> 12;
    if flags & 8 == 0 {
        return None;
    }
    let mut steps = 0;
    for _ in 0..flags & 3 {
        steps = steps >> 8 | (f.u8().ok()? as u64) << 16;
    }
    Some(Duration::from_nanos(
        steps * 100 + (flags as u64 >> 2 & 1) * 1_000_000_000,
    ))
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

fn read_index5(source: &Source, memory: &mut ListMemory) -> Result<Vec<RarEntry>> {
    let mut entries = Vec::new();
    let mut pos = MAGIC5.len() as u64;
    while pos < source.len {
        let mut start = [0; 7];
        let n = start.len().min((source.len - pos) as usize);
        source.section(pos, 7).read_exact(&mut start[..n])?;
        let mut f = Fields(&start[..n]);
        let crc = f.u32()?;
        let size = number(&mut f)?;
        if size == 0 || size > 1 << 21 {
            return corrupt("wrong RAR header");
        }
        let size_len = (n - 4 - f.0.len()) as u64;
        let all = size_len + size;
        let header = read_vec(source.section(pos + 4, all), all)?;
        if crc32(0, &header) != crc {
            return corrupt("wrong checksum of a RAR header");
        }
        let mut f = Fields(&header[size_len as usize..]);
        let kind = number(&mut f)?;
        let flags = number(&mut f)?;
        let extra_size = if flags & 1 != 0 { number(&mut f)? } else { 0 };
        let data_size = if flags & 2 != 0 { number(&mut f)? } else { 0 };
        let Some(own_size) = (f.0.len() as u64).checked_sub(extra_size) else {
            return corrupt("wrong RAR header");
        };
        let extra = Fields(&f.0[own_size as usize..]);
        f.0 = &f.0[..own_size as usize];
        let data_start = pos + 4 + all;
        match kind {
            2 => {
                let e = entry5(f, extra, flags, data_start, data_size)?;
                spend(memory, &e)?;
                entries.push(e);
            }
            4 => return Err(Error::Encrypted),
            5 => break,
            _ => {}
        }
        pos = data_start.checked_add(data_size).ok_or(EARLY_END)?;
    }
    Ok(entries)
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
    }
    e.modified = modified;
    e.size = if flags & 8 != 0 { None } else { Some(size) };
    e.packed_size = Some(packed);

    while !extra.0.is_empty() {
        let size = number(&mut extra)?;
        let mut x = Fields(extra.bytes(usize::try_from(size).unwrap_or(usize::MAX))?);
        match number(&mut x)? {
            1 => e.encrypted = true,
            2 => {
                if number(&mut x)? == 0 {
                    let hash = x.bytes(32)?.try_into().expect("32 bytes");
                    checksum = Some(Expected::Blake2sp(hash));
                }
            }
            3 => e.modified = exact_time5(x)?.or(e.modified),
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
        start,
        packed,
        checksum,
        method: match version {
            _ if compression >> 7 & 7 == 0 => Method::Stored,
            Some(v) => Method::Packed(v),
            None => Method::Unknown(50 + (compression & 63) as u32),
        },
        dictionary,
        is_solid: compression & 0x40 != 0,
        is_split: header_flags & 0x18 != 0,
    })
}

fn exact_time5(mut x: Fields) -> Result<Option<SystemTime>> {
    let flags = number(&mut x)?;
    if flags & 2 == 0 {
        return Ok(None);
    }
    if flags & 1 == 0 {
        return Ok(windows_time(x.u64()?));
    }
    let seconds = x.u32()? as i64;
    let mut nanos = 0;
    if flags & 0x10 != 0 {
        // The other times are between these two numbers.
        x.bytes(4 * (flags >> 2 & 3).count_ones() as usize)?;
        nanos = x.u32()? & 0x3FFF_FFFF;
    }
    Ok(unix_time(seconds, nanos.min(999_999_999)))
}

/// Where the data of the current file comes from.
enum Data {
    Closed,
    Stored(Limited<Section>, Checked),
    /// Comes from the unpacker.
    Packed(Option<Checked>),
}

pub(crate) struct RarCursor {
    source: Source,
    index: Arc<RarIndex>,
    next: usize,
    data: Data,
    /// The unpacker, and the number of the entry that it is at. That is None after an error.
    unpacker: Option<(Unpacker<Section>, Option<usize>)>,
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
            if e.entry.encrypted {
                return Err(Error::Encrypted);
            }
            if e.is_split {
                return unsupported("RAR archives in several files");
            }
            let Method::Packed(version) = e.method else {
                return corrupt("wrong method of a RAR entry");
            };
            let input = self.source.exact_section(e.start, e.packed)?;
            let (u, number) = match &mut self.unpacker {
                Some(u) => u,
                u => {
                    // The files that follow could need more than the first one.
                    let solid = entries[i + 1..]
                        .iter()
                        .take_while(|e| e.is_solid || e.entry.size == Some(0));
                    let size = solid.map(|e| e.dictionary).fold(e.dictionary, u64::max);
                    let window = Window::new(size, self.max_memory)?;
                    u.insert((Unpacker::new(input.clone(), version, window), None))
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
        if e.entry.encrypted {
            return Err(Error::Encrypted);
        }
        if e.is_split {
            return unsupported("RAR archives in several files");
        }
        let checked = e.entry.size.map(|size| Checked::new(size, e.checksum));
        self.data = match e.method {
            _ if e.packed == 0 => {
                let nothing = self.source.section(0, 0);
                Data::Stored(
                    self.budget.limit(nothing),
                    Checked::new(e.entry.size.unwrap_or(0), None),
                )
            }
            Method::Stored => {
                let data = self.source.exact_section(e.start, e.packed)?;
                let checked = checked.unwrap_or_else(|| Checked::new(e.packed, e.checksum));
                Data::Stored(self.budget.limit(data), checked)
            }
            Method::Packed(_) => {
                self.unpack(number)?;
                Data::Packed(checked)
            }
            Method::Unknown(v) => {
                return unsupported(format!("version {}.{} of RAR compression", v / 10, v % 10));
            }
        };
        Ok(())
    }

    fn read_data(&mut self, out: &mut [u8]) -> Result<usize> {
        let Some(number) = self.next.checked_sub(1).filter(|i| *i < self.index.0.len()) else {
            return Ok(0);
        };
        if self.index.0[number].entry.link_target.is_some() {
            return Ok(0);
        }
        if let Data::Closed = self.data {
            self.open(number)?;
        }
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
    unpacker: &'a mut Unpacker<Section>,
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
fn drain(unpacker: &mut Unpacker<Section>, budget: &Budget) -> Result<()> {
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
        Ok(self.read_data(out)?)
    }
}
