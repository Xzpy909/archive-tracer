//! 7z archives.

use super::{Checked, Cursor, DynRead, Fields, proves_little};
use crate::checksum::{Expected, crc32};
use crate::codec::bcj2::Bcj2;
use crate::codec::bzip2::Bzip2;
use crate::codec::filter::{Branch, Filter, Filtered};
use crate::codec::inflate::Inflate;
use crate::codec::input::Input;
use crate::codec::lzma::{Lzma2Decoder, LzmaDecoder, Properties};
use crate::codec::ppmd::{MAX_ORDER, Ppmd7z};
use crate::codec::window::{Decoded, Window};
use crate::codec::zstd::Zstd;
use crate::crypto::aes::Cbc;
use crate::crypto::sevenz::Properties as AesProperties;
use crate::entry::{Entry, EntryKind, windows_time};
use crate::error::{EARLY_END_7Z, Error, Result, corrupt, unsupported};
use crate::source::{Budget, ListMemory, Source, read_vec, skip};
use std::io::{self, Read};
use std::sync::Arc;

pub(crate) const MAGIC: [u8; 6] = *b"7z\xBC\xAF\x27\x1C";
/// The size of the first header.
const START: u64 = 32;
const AES: u64 = 0x06F1_0701;

struct Coder {
    method: u64,
    properties: Vec<u8>,
    inputs: usize,
}

/// Compressed data, for which several coders can work together. Several files can be in it.
struct Folder {
    coders: Vec<Coder>,
    /// Which output each input takes its data from.
    bonds: Vec<(usize, usize)>,
    /// Which inputs take their data from the file, and where it is there.
    packed: Vec<(usize, u64, u64)>,
    /// The size of the output of each coder.
    sizes: Vec<u64>,
    crc: Option<u32>,
}

impl Folder {
    /// The coder whose output is that of the folder.
    fn main(&self) -> usize {
        (0..self.coders.len())
            .find(|c| self.bonds.iter().all(|b| b.1 != *c))
            .unwrap_or(0)
    }

    fn size(&self) -> u64 {
        self.sizes[self.main()]
    }

    fn memory(&self) -> u64 {
        let coders = self.coders.iter();
        let coders: usize = coders
            // Each has a size, too.
            .map(|c| size_of::<Coder>() + size_of::<u64>() + c.properties.len())
            .sum();
        let links = size_of_val(&self.bonds[..]) + size_of_val(&self.packed[..]);
        (size_of::<Self>() + coders + links) as u64
    }

    fn is_encrypted(&self) -> bool {
        self.coders.iter().any(|c| c.method == AES)
    }

    /// Whether errors in the data of this can come from a wrong password.
    fn is_unsure(&self, source: &Source) -> Result<bool> {
        Ok(
            self.is_encrypted()
                && !source.secret()?.is_proven()
                && !self.proves_password(source)?,
        )
    }

    /// The format has nothing to verify a password with, but 7-Zip fills the last block with zeros.
    /// If they are there, the password is right. If not, another program could have made this.
    fn proves_password(&self, source: &Source) -> Result<bool> {
        let mut first = 0;
        for (coder, &size) in self.coders.iter().zip(&self.sizes) {
            let packed = self.packed.iter().find(|p| p.0 == first);
            first += coder.inputs;
            let Some(&(_, start, len)) = packed.filter(|_| coder.method == AES) else {
                continue;
            };
            // With fewer zeros than that, it could be a coincidence.
            let zeros = len.checked_sub(size).filter(|n| (4..16).contains(n));
            let Some(zeros) = zeros.filter(|_| len % 16 == 0) else {
                continue;
            };
            let p = AesProperties::new(&coder.properties)?;
            let end = source.exact_section(start, len)?.end;
            let iv = if len > 16 {
                source.array(end - 32)?
            } else {
                p.iv
            };
            let mut block = [0; 16];
            Cbc::new(source.section(end - 16, 16), &p.key(source.secret()?), iv)
                .read_exact(&mut block)?;
            if block[16 - zeros as usize..].iter().all(|b| *b == 0) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn open(&self, source: &Source, max_memory: u64) -> Result<DynRead> {
        self.open_coder(self.main(), source, max_memory, self.coders.len())
    }

    /// `depth` is how many coders can follow. More than there are would mean a circle.
    fn open_coder(
        &self,
        index: usize,
        source: &Source,
        max_memory: u64,
        depth: usize,
    ) -> Result<DynRead> {
        if depth == 0 {
            return corrupt("7z coders in a circle");
        }
        let coder = &self.coders[index];
        let size = self.sizes[index];
        let first = self.coders[..index].iter().map(|c| c.inputs).sum::<usize>();
        let mut inputs = Vec::new();
        for i in first..first + coder.inputs {
            inputs.push(if let Some(b) = self.bonds.iter().find(|b| b.0 == i) {
                self.open_coder(b.1, source, max_memory, depth - 1)?
            } else if let Some(&(_, start, len)) = self.packed.iter().find(|p| p.0 == i) {
                Box::new(source.exact_section(start, len)?)
            } else {
                return corrupt("a 7z coder without data");
            });
        }
        if coder.method == 0x0303_011B {
            let Ok(inputs) = <[DynRead; 4]>::try_from(inputs) else {
                return corrupt("wrong number of inputs of a 7z coder");
            };
            return Ok(Box::new(Bcj2::new(inputs).take(size)));
        }
        let Ok([src]) = <[DynRead; 1]>::try_from(inputs) else {
            return corrupt("wrong number of inputs of a 7z coder");
        };
        let p = &coder.properties[..];
        let wrong = || Error::Corrupt("wrong properties of a 7z coder");
        let branch = |src, kind| -> Result<DynRead> {
            let address = match *p {
                [] => 0,
                [a, b, c, d] => u32::from_le_bytes([a, b, c, d]),
                _ => return Err(wrong()),
            };
            Ok(Box::new(Filtered::new(src, Filter::branch(kind, address))))
        };
        Ok(match coder.method {
            0 => src,
            0x03_01_01 => {
                let &[props, a, b, c, d] = p else {
                    return Err(wrong());
                };
                let dictionary = u32::from_le_bytes([a, b, c, d]) as u64;
                let window = Window::new(dictionary.min(size), max_memory)?;
                let p = Properties::from_byte(props)?;
                Box::new(Decoded::new(LzmaDecoder::new(src, p, Some(size)), window))
            }
            0x21 => {
                let &[d] = p else {
                    return Err(wrong());
                };
                let dictionary = Lzma2Decoder::<DynRead>::dictionary_size(d)?;
                let window = Window::new(dictionary.min(size), max_memory)?;
                Box::new(Decoded::new(Lzma2Decoder::new(Input::new(src)), window))
            }
            0x03_04_01 => {
                let &[order, a, b, c, d] = p else {
                    return Err(wrong());
                };
                let memory = u32::from_le_bytes([a, b, c, d]);
                if memory as u64 > max_memory {
                    return Err(Error::LimitExceeded("the archive needs too much memory"));
                }
                if order as usize > MAX_ORDER {
                    return Err(wrong());
                }
                let window = Window::new(1 << 16, max_memory)?;
                Box::new(Decoded::new(
                    Ppmd7z::new(src, order as usize, memory, size)?,
                    window,
                ))
            }
            0x04_01_08 | 0x04_01_09 => {
                let window = Inflate::<DynRead>::window()?;
                Box::new(Decoded::new(
                    Inflate::new(src, coder.method == 0x04_01_09),
                    window,
                ))
            }
            0x04_02_02 => Box::new(Bzip2::new(src)),
            // From versions of 7-Zip that others changed.
            0x04_F7_11_01 => Box::new(Zstd::new(src, max_memory)?),
            3 => {
                let &[distance] = p else {
                    return Err(wrong());
                };
                Box::new(Filtered::new(src, Filter::delta(distance as usize + 1)))
            }
            4 | 0x0303_0103 => branch(src, Branch::X86)?,
            5 | 0x0303_0205 => branch(src, Branch::Ppc)?,
            6 | 0x0303_0401 => branch(src, Branch::Ia64)?,
            7 | 0x0303_0501 => branch(src, Branch::Arm)?,
            8 | 0x0303_0701 => branch(src, Branch::ArmThumb)?,
            9 | 0x0303_0805 => branch(src, Branch::Sparc)?,
            0xA => branch(src, Branch::Arm64)?,
            AES => {
                let p = AesProperties::new(p)?;
                let key = p.key(source.secret()?);
                // Behind this are the bytes that make the last block full.
                Box::new(Cbc::new(src, &key, p.iv).take(size))
            }
            m => return unsupported(format!("7z compression method {m:x}")),
        })
    }
}

struct SevenZEntry {
    entry: Entry,
    /// Where the data is, if there is any.
    place: Option<Place>,
}

#[derive(Clone, Copy)]
struct Place {
    folder: usize,
    /// Where the file starts in the unpacked data of the folder.
    start: u64,
    size: u64,
    crc: Option<u32>,
}

pub(crate) struct SevenZIndex {
    folders: Vec<Folder>,
    entries: Vec<SevenZEntry>,
}

/// Reads parts of the header that only 7z has.
trait SevenZFields {
    fn number(&mut self) -> Result<u64>;
    fn count(&mut self, per_byte: usize) -> Result<usize>;
    fn bits(&mut self, n: usize) -> Result<Vec<bool>>;
    fn optional_bits(&mut self, n: usize) -> Result<Vec<bool>>;
    fn digests(&mut self, n: usize) -> Result<Vec<Option<u32>>>;
}

impl SevenZFields for Fields<'_> {
    /// A number whose first byte says with its highest bits how many more there are.
    fn number(&mut self) -> Result<u64> {
        let first = self.u8()?;
        let more = first.leading_ones() as usize;
        let mut b = [0; 8];
        b[..more].copy_from_slice(self.bytes(more)?);
        let low = u64::from_le_bytes(b);
        let high = first as u64 & (0x7F >> more);
        Ok(if more < 7 {
            low | high << (8 * more)
        } else {
            low
        })
    }

    /// A number of things, which each need some space in what follows.
    fn count(&mut self, per_byte: usize) -> Result<usize> {
        let n = self.number()?;
        if n > (self.0.len() as u64).saturating_mul(per_byte as u64) {
            return corrupt("impossible number in a 7z header");
        }
        Ok(n as usize)
    }

    fn bits(&mut self, n: usize) -> Result<Vec<bool>> {
        let bytes = self.bytes(n.div_ceil(8))?;
        Ok((0..n)
            .map(|i| bytes[i / 8] >> (7 - i % 8) & 1 == 1)
            .collect())
    }

    fn optional_bits(&mut self, n: usize) -> Result<Vec<bool>> {
        if self.u8()? != 0 {
            Ok(vec![true; n])
        } else {
            self.bits(n)
        }
    }

    fn digests(&mut self, n: usize) -> Result<Vec<Option<u32>>> {
        let has = self.optional_bits(n)?;
        has.into_iter()
            .map(|h| if h { self.u32().map(Some) } else { Ok(None) })
            .collect()
    }
}

fn wrong_header<T>() -> Result<T> {
    corrupt("wrong 7z header")
}

/// The folders, and for each the sizes and checksums of the files in it.
type Streams = (Vec<Folder>, Vec<Vec<(u64, Option<u32>)>>);

fn read_folder(f: &mut Fields) -> Result<Folder> {
    let n = f.number()?;
    if n == 0 || n > 32 {
        return wrong_header();
    }
    let mut coders = Vec::new();
    for _ in 0..n {
        let flags = f.u8()?;
        if flags & 0xC0 != 0 || flags & 15 > 8 {
            return unsupported("unknown kind of 7z coder");
        }
        let method = f
            .bytes((flags & 15) as usize)?
            .iter()
            .fold(0, |m, &b| m << 8 | b as u64);
        let mut inputs = 1;
        if flags & 0x10 != 0 {
            inputs = f.number()?;
            if inputs == 0 || inputs > 32 || f.number()? != 1 {
                return unsupported("unknown kind of 7z coder");
            }
        }
        let mut properties = Vec::new();
        if flags & 0x20 != 0 {
            let n = f.count(1)?;
            properties = f.bytes(n)?.to_vec();
        }
        coders.push(Coder {
            method,
            properties,
            inputs: inputs as usize,
        });
    }
    let inputs = coders.iter().map(|c| c.inputs).sum::<usize>();
    let mut bonds = Vec::new();
    for _ in 1..coders.len() {
        let (input, output) = (f.number()? as usize, f.number()? as usize);
        if input >= inputs
            || output >= coders.len()
            || bonds.iter().any(|b: &(_, _)| b.1 == output || b.0 == input)
        {
            return wrong_header();
        }
        bonds.push((input, output));
    }
    let Some(packed_count) = inputs.checked_sub(bonds.len()) else {
        return wrong_header();
    };
    let mut packed = Vec::new();
    if packed_count == 1 {
        let free = (0..inputs).find(|i| bonds.iter().all(|b| b.0 != *i));
        packed.push((free.unwrap_or(0), 0, 0));
    } else {
        for _ in 0..packed_count {
            packed.push((f.number()? as usize, 0, 0));
        }
    }
    Ok(Folder {
        coders,
        bonds,
        packed,
        sizes: Vec::new(),
        crc: None,
    })
}

/// `start` is where the data starts.
fn read_streams(f: &mut Fields, start: u64, memory: &mut ListMemory) -> Result<Streams> {
    let mut id = f.number()?;
    let mut pack_start = start;
    let mut pack_sizes = Vec::new();
    if id == 6 {
        pack_start = pack_start
            .checked_add(f.number()?)
            .ok_or(crate::error::EARLY_END)?;
        let n = f.count(1)?;
        loop {
            match f.number()? {
                0 => break,
                9 => pack_sizes = (0..n).map(|_| f.number()).collect::<Result<Vec<_>>>()?,
                10 => drop(f.digests(n)?),
                _ => return wrong_header(),
            }
        }
        id = f.number()?;
    }
    let mut folders = Vec::new();
    if id == 7 {
        if f.number()? != 11 {
            return wrong_header();
        }
        let n = f.count(1)?;
        if f.u8()? != 0 {
            return unsupported("7z headers in several parts");
        }
        let mut pack_sizes = pack_sizes.into_iter();
        for _ in 0..n {
            let mut folder = read_folder(f)?;
            memory.spend(folder.memory())?;
            for p in &mut folder.packed {
                let Some(size) = pack_sizes.next() else {
                    return wrong_header();
                };
                (p.1, p.2) = (pack_start, size);
                pack_start = pack_start
                    .checked_add(size)
                    .ok_or(crate::error::EARLY_END)?;
            }
            folders.push(folder);
        }
        if f.number()? != 12 {
            return wrong_header();
        }
        for folder in &mut folders {
            for _ in 0..folder.coders.len() {
                folder.sizes.push(f.number()?);
            }
        }
        loop {
            match f.number()? {
                0 => break,
                10 => {
                    let crcs = f.digests(n)?;
                    folders
                        .iter_mut()
                        .zip(crcs)
                        .for_each(|(folder, crc)| folder.crc = crc);
                }
                _ => return wrong_header(),
            }
        }
        id = f.number()?;
    }

    let mut counts = vec![1; folders.len()];
    let mut files = Vec::new();
    let has_details = id == 8;
    if has_details {
        id = f.number()?;
        if id == 13 {
            for c in &mut counts {
                // Every file but the last has its size in what follows.
                let n = f.number()?;
                if n > f.0.len() as u64 + 1 {
                    return wrong_header();
                }
                *c = n as usize;
                memory.spend_for::<(u64, Option<u32>)>(*c)?;
            }
            id = f.number()?;
        }
    }
    for (folder, &n) in folders.iter().zip(&counts) {
        let mut left = folder.size();
        let mut sizes = Vec::new();
        for i in 0..n {
            let size = if i + 1 == n {
                left
            } else if id == 9 {
                f.number()?
            } else {
                return wrong_header();
            };
            left = left
                .checked_sub(size)
                .ok_or(Error::Corrupt("wrong 7z header"))?;
            sizes.push((size, None));
        }
        if let [(_, crc)] = &mut sizes[..] {
            *crc = folder.crc;
        }
        files.push(sizes);
    }
    if has_details {
        if id == 9 {
            id = f.number()?;
        }
        while id != 0 {
            if id != 10 {
                return wrong_header();
            }
            // Checksums that the folders have already are not here.
            let mut missing = Vec::new();
            for (folder, sizes) in folders.iter().zip(&mut files) {
                if !(sizes.len() == 1 && folder.crc.is_some()) {
                    missing.extend(sizes.iter_mut().map(|s| &mut s.1));
                }
            }
            let crcs = f.digests(missing.len())?;
            missing
                .into_iter()
                .zip(crcs)
                .for_each(|(to, crc)| *to = crc);
            id = f.number()?;
        }
        id = f.number()?;
    }
    if id != 0 {
        return wrong_header();
    }
    Ok((folders, files))
}

/// What the header says about a file.
#[derive(Clone, Default)]
struct File {
    name: Option<String>,
    has_no_data: bool,
    is_empty_file: bool,
    is_deletion: bool,
    modified: Option<u64>,
    created: Option<u64>,
    attributes: Option<u32>,
}

fn read_files(f: &mut Fields, memory: &mut ListMemory) -> Result<Vec<File>> {
    let n = f.count(1)?;
    memory.spend_for::<File>(n)?;
    let mut files = vec![File::default(); n];
    loop {
        let id = f.number()?;
        if id == 0 {
            return Ok(files);
        }
        let size = f.count(1)?;
        let mut p = Fields(f.bytes(size)?);
        let not_external = |p: &mut Fields| match p.u8()? {
            0 => Ok(()),
            _ => unsupported("7z headers in several parts"),
        };
        match id {
            14 => {
                let bits = p.bits(n)?;
                files
                    .iter_mut()
                    .zip(bits)
                    .for_each(|(f, b)| f.has_no_data = b);
            }
            15 | 16 => {
                let mut empty: Vec<_> = files.iter_mut().filter(|f| f.has_no_data).collect();
                let bits = p.bits(empty.len())?;
                for (f, b) in empty.iter_mut().zip(bits) {
                    *(if id == 15 {
                        &mut f.is_empty_file
                    } else {
                        &mut f.is_deletion
                    }) = b;
                }
            }
            17 => {
                not_external(&mut p)?;
                let mut units =
                    p.0.as_chunks::<2>()
                        .0
                        .iter()
                        .map(|b| u16::from_le_bytes([b[0], b[1]]));
                for f in &mut files {
                    let mut name = Vec::new();
                    loop {
                        match units.next() {
                            Some(0) => break,
                            Some(u) => name.push(u),
                            None => return wrong_header(),
                        }
                    }
                    f.name = Some(String::from_utf16_lossy(&name));
                }
            }
            18 | 20 | 21 => {
                let has = p.optional_bits(n)?;
                not_external(&mut p)?;
                for (f, _) in files.iter_mut().zip(has).filter(|(_, has)| *has) {
                    match id {
                        18 => f.created = Some(p.u64()?),
                        20 => f.modified = Some(p.u64()?),
                        _ => f.attributes = Some(p.u32()?),
                    }
                }
            }
            _ => {}
        }
    }
}

/// Whether an archive starts here. The checksum shows that it is not only the text to look for in a
/// program that works with archives.
pub(crate) fn is_start(data: &[u8]) -> bool {
    let h = data.first_chunk::<32>();
    h.is_some_and(|h| h.starts_with(&MAGIC) && h[8..12] == crc32(0, &h[12..]).to_le_bytes())
}

/// `unnamed` is what to call files without a name. 7-Zip makes them from the output of programs.
pub(crate) fn read_index(
    source: &Source,
    max_memory: u64,
    memory: &mut ListMemory,
    unnamed: &str,
) -> Result<SevenZIndex> {
    let archive = source.start();
    let h = source.array::<32>(archive)?;
    if h[..6] != MAGIC {
        return Err(Error::UnknownFormat);
    }
    if h[6] != 0 {
        return unsupported(format!("version {}.{} of 7z", h[6], h[7]));
    }
    let mut f = Fields(&h[8..]);
    if f.u32()? != crc32(0, &h[12..]) {
        return corrupt("wrong start of the 7z archive");
    }
    let (offset, size, crc) = (f.u64()?, f.u64()?, f.u32()?);
    if size == 0 {
        return Ok(SevenZIndex {
            folders: Vec::new(),
            entries: Vec::new(),
        });
    }
    let data = archive + START;
    let start = offset.checked_add(data).ok_or(crate::error::EARLY_END)?;
    memory.spend(size)?;
    let header = source.exact_section(start, size);
    let mut header = read_vec(header.map_err(|_| EARLY_END_7Z)?, size)?;
    if crc32(0, &header) != crc {
        return corrupt("wrong checksum of the 7z header");
    }

    // The header itself can be compressed, even more than once. A few times are enough.
    for _ in 0..8 {
        let mut f = Fields(&header);
        match f.number()? {
            1 => return read_header(&mut f, data, memory, unnamed),
            23 => {
                let (folders, _) = read_streams(&mut f, data, memory)?;
                let [folder] = &folders[..] else {
                    return wrong_header();
                };
                let size = folder.size();
                memory.spend(size)?;
                let is_unsure = folder.is_unsure(source)?;
                let data = folder.open(source, max_memory).map_err(|e| {
                    if is_unsure {
                        e.or_wrong_password_at_start()
                    } else {
                        e
                    }
                })?;
                let unpacked = read_vec(data, size).and_then(|data| match folder.crc {
                    Some(c) if c != crc32(0, &data) => Err(Error::Checksum),
                    _ => Ok(data),
                });
                header = match unpacked {
                    Err(e) if is_unsure => return Err(e.or_wrong_password()),
                    unpacked => unpacked?,
                };
                if folder.is_encrypted() && (!is_unsure || folder.crc.is_some()) {
                    source.secret()?.set_proven();
                }
            }
            _ => return wrong_header(),
        }
    }
    wrong_header()
}

fn read_header(
    f: &mut Fields,
    data: u64,
    memory: &mut ListMemory,
    unnamed: &str,
) -> Result<SevenZIndex> {
    let mut id = f.number()?;
    if id == 2 {
        // Properties of the archive, none of which are in use.
        while f.number()? != 0 {
            let n = f.count(1)?;
            f.bytes(n)?;
        }
        id = f.number()?;
    }
    if id == 3 {
        read_streams(f, data, memory)?;
        id = f.number()?;
    }
    let (mut folders, mut streams) = (Vec::new(), Vec::new());
    if id == 4 {
        (folders, streams) = read_streams(f, data, memory)?;
        id = f.number()?;
    }
    let files = match id {
        0 => Vec::new(),
        5 => read_files(f, memory)?,
        _ => return wrong_header(),
    };

    let places = streams.iter().enumerate().flat_map(|(folder, files)| {
        let mut end = 0;
        files.iter().map(move |&(size, crc)| {
            end += size;
            Place {
                folder,
                start: end - size,
                size,
                crc,
            }
        })
    });
    let mut places = places.peekable();
    let mut entries = Vec::new();
    let mut unnamed_count = 0;
    for file in files {
        let is_dir = file.has_no_data && !file.is_empty_file;
        let mut name = file.name.unwrap_or_default();
        if name.is_empty() && !is_dir {
            unnamed_count += 1;
            name = match unnamed_count {
                1 => unnamed.to_owned(),
                n => format!("{unnamed} ({n})"),
            };
        }
        let place = if file.has_no_data {
            None
        } else {
            places.next()
        };
        if place.is_none() && !file.has_no_data {
            return wrong_header();
        }
        let mut e = Entry::new(
            name,
            if is_dir {
                EntryKind::Directory
            } else {
                EntryKind::File
            },
        );
        if let Some(a) = file.attributes {
            if a & 0x8000 != 0 {
                e.set_unix_mode(a >> 16);
            } else {
                e.set_attributes(a);
                if a & 0x400 != 0 && !is_dir {
                    e.kind = EntryKind::Symlink;
                }
            }
        }
        if file.is_deletion {
            // This is only for updates, to delete a file with this name.
            e.kind = EntryKind::Other;
        }
        e.modified = file.modified.and_then(windows_time);
        e.created = file.created.and_then(windows_time);
        if let Some(p) = place {
            e.size = Some(p.size);
            let folder = &folders[p.folder];
            e.encrypted = folder.is_encrypted();
            if p.size == folder.size() {
                e.packed_size = Some(
                    folder
                        .packed
                        .iter()
                        .map(|p| p.2)
                        .fold(0, u64::saturating_add),
                );
            }
        }
        // The list for the caller has it once more.
        memory.spend_for::<Option<Place>>(1)?;
        memory.spend(2 * e.memory())?;
        entries.push(SevenZEntry { entry: e, place });
    }
    if places.next().is_some() {
        return wrong_header();
    }
    Ok(SevenZIndex { folders, entries })
}

impl SevenZIndex {
    pub(crate) fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().map(|e| &e.entry)
    }

    /// The encrypted entry for which the least data has to be unpacked.
    pub(crate) fn easiest_encrypted(&self) -> Option<usize> {
        let entries = self.entries.iter().enumerate();
        entries
            .filter(|(_, e)| e.entry.encrypted)
            .filter_map(|(i, e)| Some((i, e.place?)))
            .min_by_key(|(_, p)| (proves_little(p.size), p.start.saturating_add(p.size)))
            .map(|(i, _)| i)
    }
}

/// The unpacked data of a folder.
struct OpenFolder {
    index: usize,
    data: DynRead,
    pos: u64,
    /// Whether errors can come from a wrong password.
    is_unsure: bool,
}

pub(crate) struct SevenZCursor {
    source: Source,
    index: Arc<SevenZIndex>,
    next: usize,
    folder: Option<OpenFolder>,
    file: Option<Checked>,
    budget: Budget,
    max_memory: u64,
}

impl SevenZCursor {
    pub(crate) fn new(
        source: Source,
        index: Arc<SevenZIndex>,
        budget: Budget,
        max_memory: u64,
    ) -> Self {
        SevenZCursor {
            source,
            index,
            next: 0,
            folder: None,
            file: None,
            budget,
            max_memory,
        }
    }

    /// Opens the data that has the current entry, if that has any.
    fn open(&mut self) -> Result<Option<(Place, &mut OpenFolder)>> {
        let index = self.index.clone();
        let entry = self.next.checked_sub(1).and_then(|i| index.entries.get(i));
        let Some(place) = entry.and_then(|e| e.place) else {
            return Ok(None);
        };
        // A folder is only opened, and files in it are only skipped, when this is necessary.
        if self.folder.as_ref().is_none_or(|f| f.index != place.folder) {
            let folder = &index.folders[place.folder];
            let is_unsure = folder.is_unsure(&self.source)?;
            let data = folder.open(&self.source, self.max_memory).map_err(|e| {
                if is_unsure {
                    e.or_wrong_password_at_start()
                } else {
                    e
                }
            })?;
            self.folder = Some(OpenFolder {
                index: place.folder,
                data: Box::new(self.budget.limit(data)),
                pos: 0,
                is_unsure,
            });
        }
        Ok(self.folder.as_mut().map(|f| (place, f)))
    }

    fn read_file(&mut self, out: &mut [u8]) -> Result<usize> {
        let mut file = self.file.take();
        let Some((place, folder)) = self.open()? else {
            return Ok(0);
        };
        let result = read_from(folder, place, &mut file, out);
        let is_unsure = folder.is_unsure;
        self.file = file;
        result.map_err(|e| if is_unsure { e.or_wrong_password() } else { e })
    }
}

fn read_from(
    folder: &mut OpenFolder,
    place: Place,
    file: &mut Option<Checked>,
    out: &mut [u8],
) -> Result<usize> {
    let file = match file {
        Some(f) => f,
        f => {
            // After an error, `pos` would be wrong.
            let behind = place
                .start
                .checked_sub(folder.pos)
                .ok_or(crate::error::EARLY_END)?;
            folder.pos = u64::MAX;
            skip(&mut folder.data, behind)?;
            folder.pos = place.start;
            f.insert(Checked::new(place.size, place.crc.map(Expected::Crc32)))
        }
    };
    let n = file.read(&mut folder.data, out)?;
    folder.pos += n as u64;
    Ok(n)
}

impl Cursor for SevenZCursor {
    fn next(&mut self) -> Result<Option<Entry>> {
        self.file = None;
        let entry = self.index.entries.get(self.next).map(|e| e.entry.clone());
        self.next = (self.next + 1).min(self.index.entries.len() + 1);
        Ok(entry)
    }

    fn go_to(&mut self, index: usize) -> Result<Option<Entry>> {
        self.next = index.min(self.index.entries.len());
        self.next()
    }

    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        Ok(self.read_file(out)?)
    }
    fn open_encrypted(&mut self) -> Result<bool> {
        Ok(self.open()?.is_none_or(|(_, folder)| !folder.is_unsure))
    }
}
