//! tar archives: ustar, with the extensions of GNU tar and of pax.

use super::{Cursor, DynRead, text, until_zero};
use crate::entry::{Entry, EntryKind, unix_time};
use crate::error::{Error, Result, corrupt};
use crate::names::Names;
use crate::source::{Budget, Section, read_vec, skip};
use std::io::{self, Read};
use std::time::SystemTime;

const BLOCK: usize = 512;
/// Long names and the like do not need more than this.
const MAX_HEADER: u64 = 1 << 24;
/// No system has paths that are longer than this.
const MAX_NAME: usize = 1 << 16;

/// Where the archive comes from.
pub(crate) enum TarSource {
    /// The archive itself is the file, so that data can be skipped without reading it.
    Plain(Section),
    Packed(DynRead),
}

impl TarSource {
    fn skip(&mut self, n: u64) -> Result<()> {
        match self {
            TarSource::Plain(s) if n > s.end - s.pos => Err(crate::error::EARLY_END),
            TarSource::Plain(s) => {
                s.pos += n;
                Ok(())
            }
            TarSource::Packed(r) => Ok(skip(r, n)?),
        }
    }
}

impl Read for TarSource {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match self {
            TarSource::Plain(s) => s.read(out),
            TarSource::Packed(r) => r.read(out),
        }
    }
}

/// Whether this is a tar archive. An empty one only has zeros, and seldom more than 10 KiB of them.
/// Many other files start with zeros, such as images of disks.
pub(crate) fn is_tar(mut data: impl Read) -> bool {
    const MAX_EMPTY: u64 = 1 << 20;
    let mut start = Vec::new();
    // If the data is damaged, it will turn out when it is read.
    let _ = data.by_ref().take(BLOCK as u64).read_to_end(&mut start);
    let Some(block) = start.first_chunk::<BLOCK>() else {
        return false;
    };
    if *block != [0; BLOCK] {
        return is_header(block);
    }
    start.clear();
    let n = data.take(MAX_EMPTY).read_to_end(&mut start);
    n.is_ok_and(|n| n >= BLOCK && (n as u64) < MAX_EMPTY && n % BLOCK == 0)
        && start.iter().all(|b| *b == 0)
}

/// Whether a block is the header of an entry.
fn is_header(block: &[u8; BLOCK]) -> bool {
    // Some old programs added up signed bytes.
    let sum = |f: fn(u8) -> i64| -> i64 {
        let blank = 8 * b' ' as i64;
        block[..148]
            .iter()
            .chain(&block[156..])
            .map(|b| f(*b))
            .sum::<i64>()
            + blank
    };
    let expected = octal(&block[148..156]).map(|s| s as i64);
    block[0] != 0
        && (expected == Some(sum(|b| b as i64)) || expected == Some(sum(|b| b as i8 as i64)))
}

fn octal(field: &[u8]) -> Option<u64> {
    let digits = until_zero(field).trim_ascii();
    digits.iter().try_fold(0u64, |v, &d| match d {
        b'0'..=b'7' => v.checked_mul(8)?.checked_add((d - b'0') as u64),
        _ => None,
    })
}

/// A number in octal digits, or in binary if the highest bit is set.
fn number(field: &[u8]) -> Result<i64> {
    let wrong = Error::Corrupt("wrong number in a tar header");
    if field[0] & 0x80 == 0 {
        return octal(field)
            .and_then(|v| i64::try_from(v).ok())
            .ok_or(wrong);
    }
    // The bit below that is the sign.
    let first = (((field[0] << 1) as i8) >> 1) as i64;
    let v = field[1..]
        .iter()
        .try_fold(first, |v, &b| v.checked_mul(256)?.checked_add(b as i64));
    v.ok_or(wrong)
}

fn size(field: &[u8]) -> Result<u64> {
    u64::try_from(number(field)?).map_err(|_| Error::Corrupt("negative size in a tar header"))
}

fn decimal(field: &[u8]) -> Result<u64> {
    let v = std::str::from_utf8(field)
        .ok()
        .and_then(|s| s.trim().parse().ok());
    v.ok_or(Error::Corrupt("wrong number in a pax header"))
}

fn check_name(field: &[u8]) -> Result<&[u8]> {
    if field.len() > MAX_NAME {
        return Err(Error::LimitExceeded("a name is too long"));
    }
    Ok(field)
}

/// A name in a pax header, which is always UTF-8.
fn name(field: &[u8]) -> Result<String> {
    check_name(field).map(text)
}

/// Which parts of a file the archive has. All others are zeros.
type Map = Vec<(u64, u64)>;

/// What pax headers say about an entry.
#[derive(Clone, Default)]
struct Pax {
    path: Option<String>,
    link: Option<String>,
    size: Option<u64>,
    modified: Option<SystemTime>,
    sparse_name: Option<String>,
    sparse_size: Option<u64>,
    /// Whether the map is at the start of the data.
    sparse_in_data: bool,
    map: Option<Map>,
}

impl Pax {
    fn read(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            // Every line is `length key=value`, where the length is that of the whole line.
            let wrong = || Error::Corrupt("wrong pax header");
            let space = data.iter().position(|b| *b == b' ').ok_or_else(wrong)?;
            let len = usize::try_from(decimal(&data[..space])?).map_err(|_| wrong())?;
            if len <= space + 1 || len > data.len() || data[len - 1] != b'\n' {
                return Err(wrong());
            }
            let line = &data[space + 1..len - 1];
            data = &data[len..];
            let equals = line.iter().position(|b| *b == b'=').ok_or_else(wrong)?;
            let (key, value) = (&line[..equals], &line[equals + 1..]);
            let map = |p: &mut Self| p.map.take().unwrap_or_default();
            match key {
                b"path" => self.path = Some(name(value)?),
                b"linkpath" => self.link = Some(name(value)?),
                b"size" if value.is_empty() => self.size = None,
                b"size" => self.size = Some(decimal(value)?),
                b"mtime" => self.modified = time(value),
                b"GNU.sparse.name" => self.sparse_name = Some(name(value)?),
                b"GNU.sparse.size" | b"GNU.sparse.realsize" => {
                    self.sparse_size = Some(decimal(value)?);
                }
                b"GNU.sparse.major" => self.sparse_in_data = value == b"1",
                b"GNU.sparse.offset" => {
                    let mut m = map(self);
                    m.push((decimal(value)?, 0));
                    self.map = Some(m);
                }
                b"GNU.sparse.numbytes" => {
                    let mut m = map(self);
                    m.last_mut().ok_or_else(wrong)?.1 = decimal(value)?;
                    self.map = Some(m);
                }
                b"GNU.sparse.map" => {
                    let numbers = value
                        .split(|b| *b == b',')
                        .map(decimal)
                        .collect::<Result<Vec<_>>>()?;
                    self.map = Some(
                        numbers
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|p| (p[0], p[1]))
                            .collect(),
                    );
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Seconds since the start of 1970, with an optional fraction.
fn time(value: &[u8]) -> Option<SystemTime> {
    let s = std::str::from_utf8(value).ok()?;
    let (whole, fraction) = s.split_once('.').unwrap_or((s, ""));
    let seconds: i64 = whole.parse().ok()?;
    if !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let nanos: u32 = format!("{fraction:0<9.9}").parse().ok()?;
    if whole.starts_with('-') && nanos > 0 {
        return unix_time(seconds.checked_sub(1)?, 1_000_000_000 - nanos);
    }
    unix_time(seconds, nanos)
}

/// Where reading is in a file with holes.
struct Sparse {
    /// What is left of the map behind `part`.
    map: std::vec::IntoIter<(u64, u64)>,
    part: (u64, u64),
    pos: u64,
    size: u64,
}

pub(crate) struct TarCursor {
    src: TarSource,
    budget: Budget,
    names: Names,
    global: Pax,
    /// How much data of the current entry is left, and the padding behind it.
    left: u64,
    padding: u64,
    sparse: Option<Sparse>,
    done: bool,
}

impl TarCursor {
    pub(crate) fn new(src: TarSource, budget: Budget, names: Names) -> Self {
        TarCursor {
            src,
            budget,
            names,
            global: Pax::default(),
            left: 0,
            padding: 0,
            sparse: None,
            done: false,
        }
    }

    /// Reads a block, unless the archive ends here.
    fn block(&mut self) -> Result<Option<[u8; BLOCK]>> {
        let mut block = [0; BLOCK];
        let mut n = 0;
        while n < BLOCK {
            match self.src.read(&mut block[n..]) {
                Ok(0) if n == 0 => return Ok(None),
                Ok(0) => return Err(crate::error::EARLY_END),
                Ok(got) => n += got,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Some(block))
    }

    /// The next block that is not zero.
    fn header(&mut self) -> Result<Option<[u8; BLOCK]>> {
        let mut zeros = 0;
        loop {
            match self.block()? {
                Some(b) if b == [0; BLOCK] => zeros += 1,
                Some(b) if is_header(&b) => return Ok(Some(b)),
                Some(_) => return corrupt("not a tar header"),
                None => return Ok(None),
            }
            if zeros == 2 {
                // This is the end. Unpack what is left, for the checksum behind it.
                if let TarSource::Packed(r) = &mut self.src {
                    io::copy(r, &mut io::sink())?;
                }
                return Ok(None);
            }
        }
    }

    /// The data of a header that belongs to the next entry.
    fn long_header(&mut self, size: u64) -> Result<Vec<u8>> {
        if size > MAX_HEADER {
            return Err(Error::LimitExceeded("a header is too long"));
        }
        let data = read_vec(&mut self.src, size)?;
        self.src.skip(size.wrapping_neg() % BLOCK as u64)?;
        Ok(data)
    }

    /// The map of a file with holes, in the format of GNU tar.
    fn gnu_map(&mut self, h: &[u8; BLOCK]) -> Result<Map> {
        let mut map = Map::new();
        let mut add = |fields: &[u8]| -> Result<()> {
            for f in fields.as_chunks::<24>().0.iter().take_while(|f| f[12] != 0) {
                map.push((size(&f[..12])?, size(&f[12..])?));
            }
            Ok(())
        };
        add(&h[386..482])?;
        let mut more = h[482] != 0;
        let mut blocks = 0;
        while more {
            let b = self.block()?.ok_or(crate::error::EARLY_END)?;
            add(&b[..504])?;
            more = b[504] != 0;
            blocks += 1;
            if blocks > MAX_HEADER / BLOCK as u64 {
                return Err(Error::LimitExceeded("a header is too long"));
            }
        }
        Ok(map)
    }

    /// The map at the start of the data: lines with the number of parts, and then with the
    /// position and the size of each, up to the end of a block.
    fn pax_map(&mut self) -> Result<Map> {
        let mut numbers = Vec::new();
        let mut count = None;
        let mut line = Vec::new();
        while count.is_none_or(|c| (numbers.len() as u64) < c) {
            if self.left < BLOCK as u64 || numbers.len() as u64 > MAX_HEADER {
                return corrupt("wrong map of a file with holes");
            }
            let block = self.block()?.ok_or(crate::error::EARLY_END)?;
            self.left -= BLOCK as u64;
            for b in block {
                if b != b'\n' {
                    line.push(b);
                } else if count.is_none() {
                    count = Some(decimal(&line)?.saturating_mul(2));
                    line.clear();
                } else {
                    numbers.push(decimal(&line)?);
                    line.clear();
                }
                if count.is_some_and(|c| numbers.len() as u64 >= c) {
                    break;
                }
            }
        }
        Ok(numbers
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| (p[0], p[1]))
            .collect())
    }

    fn entry(&mut self) -> Result<Option<Entry>> {
        let left = self.left + self.padding;
        (self.left, self.padding, self.sparse) = (0, 0, None);
        self.src.skip(left)?;
        let mut pax = self.global.clone();
        // A small archive could have these names for very many entries, so they count as data.
        let names = [&pax.path, &pax.link, &pax.sparse_name];
        let len: usize = names.into_iter().flatten().map(String::len).sum();
        self.budget.spend(len as u64)?;
        let mut long_name = None;
        let mut long_link = None;
        loop {
            let Some(h) = self.header()? else {
                return Ok(None);
            };
            let packed = size(&h[124..136])?;
            match h[156] {
                b'x' => pax.read(&self.long_header(packed)?)?,
                b'g' => {
                    let data = self.long_header(packed)?;
                    self.global.read(&data)?;
                    // A map of holes only makes sense for a single file.
                    self.global.map = None;
                    pax.read(&data)?;
                }
                b'L' => {
                    let data = self.long_header(packed)?;
                    long_name = Some(self.names.decode(check_name(until_zero(&data))?));
                }
                b'K' => {
                    let data = self.long_header(packed)?;
                    long_link = Some(self.names.decode(check_name(until_zero(&data))?));
                }
                // The name of the archive.
                b'V' => {}
                kind => {
                    return self
                        .finish_entry(&h, kind, packed, pax, long_name, long_link)
                        .map(Some);
                }
            }
        }
    }

    fn finish_entry(
        &mut self,
        h: &[u8; BLOCK],
        kind: u8,
        packed: u64,
        pax: Pax,
        long_name: Option<String>,
        long_link: Option<String>,
    ) -> Result<Entry> {
        let short_name = || {
            let name = until_zero(&h[..100]);
            let prefix = until_zero(&h[345..500]);
            if h[257..263] == *b"ustar\0" && !prefix.is_empty() {
                self.names.decode(&[prefix, b"/", name].concat())
            } else {
                self.names.decode(name)
            }
        };
        let path = pax
            .sparse_name
            .or(pax.path)
            .or(long_name)
            .unwrap_or_else(short_name);
        let kind = match kind {
            b'1' => EntryKind::HardLink,
            b'2' => EntryKind::Symlink,
            b'5' | b'D' => EntryKind::Directory,
            b'3' | b'4' | b'6' => EntryKind::Other,
            // Old archives have no other sign that it is a folder.
            _ if path.ends_with('/') => EntryKind::Directory,
            _ => EntryKind::File,
        };
        let mut e = Entry::new(path, kind);
        e.mode = number(&h[100..108]).ok().map(|m| m as u32 & 0o7777);
        e.modified = pax
            .modified
            .or_else(|| unix_time(number(&h[136..148]).ok()?, 0));
        if matches!(kind, EntryKind::HardLink | EntryKind::Symlink) {
            let link = pax.link.or(long_link);
            e.link_target =
                Some(link.unwrap_or_else(|| self.names.decode(until_zero(&h[157..257]))));
        }
        // Only files have data, though the size of others is not always 0. The list of names that
        // GNU tar can put in a folder is an exception.
        if kind == EntryKind::File || h[156] == b'D' {
            self.left = pax.size.unwrap_or(packed);
            self.padding = self.left.wrapping_neg() % BLOCK as u64;
        }
        if kind == EntryKind::File {
            e.packed_size = Some(self.left);
            let sparse = if h[156] == b'S' {
                Some((self.gnu_map(h)?, size(&h[483..495])?))
            } else if pax.sparse_in_data {
                Some((self.pax_map()?, pax.sparse_size.unwrap_or(0)))
            } else {
                pax.map.map(|m| (m, pax.sparse_size.unwrap_or(0)))
            };
            e.size = Some(self.left);
            if let Some((map, full_size)) = sparse {
                self.check_map(&map, full_size)?;
                e.size = Some(full_size);
                self.sparse = Some(Sparse {
                    map: map.into_iter(),
                    part: (0, 0),
                    pos: 0,
                    size: full_size,
                });
            }
        }
        Ok(e)
    }

    fn check_map(&self, map: &Map, full_size: u64) -> Result<()> {
        let mut end = 0;
        let mut total = 0u64;
        for &(start, len) in map {
            if start < end || start.checked_add(len).is_none_or(|e| e > full_size) {
                return corrupt("wrong map of a file with holes");
            }
            end = start + len;
            total += len;
        }
        if total == self.left {
            Ok(())
        } else {
            corrupt("wrong map of a file with holes")
        }
    }

    fn read_data(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = out
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        if n == 0 {
            return Ok(0);
        }
        let n = self.src.read(&mut out[..n])?;
        if n == 0 {
            return Err(crate::error::EARLY_END.into());
        }
        self.left -= n as u64;
        Ok(n)
    }
}

impl Cursor for TarCursor {
    fn next(&mut self) -> Result<Option<Entry>> {
        if self.done {
            return Ok(None);
        }
        let e = self.entry()?;
        self.done = e.is_none();
        Ok(e)
    }

    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let Some(Sparse {
            map,
            part,
            pos,
            size,
        }) = &mut self.sparse
        else {
            return self.read_data(out);
        };
        while *pos == part.0 + part.1 && *pos < *size {
            // At the end of the map, only a hole can follow.
            match map.next() {
                Some(next) => *part = next,
                None => {
                    *part = (*size, 0);
                    break;
                }
            }
        }
        let is_hole = *pos < part.0;
        let max = if is_hole {
            part.0 - *pos
        } else {
            part.0 + part.1 - *pos
        };
        let n = out.len().min(usize::try_from(max).unwrap_or(usize::MAX));
        if n == 0 {
            return Ok(0);
        }
        let out = &mut out[..n];
        if is_hole {
            self.budget.spend(n as u64)?;
            out.fill(0);
            *pos += n as u64;
            return Ok(n);
        }
        let n = self.read_data(out)?;
        if let Some(s) = &mut self.sparse {
            s.pos += n as u64;
        }
        Ok(n)
    }
}
