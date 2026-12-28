use crate::checksum::crc32;
use crate::codec::deflate::{Deflate, Profile};
use crate::entry::to_dos_time;
use crate::error::{Error, Result};
use crate::format::zip::{CENTRAL, END, END64, END64_LOCATOR, LOCAL};
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::SystemTime;

/// Files whose packed data is not larger than this are written in one go, without going back to
/// put their size in the header.
const HOLD: usize = 1 << 18;
const MAX32: u64 = 0xFFFF_FFFF;
/// The version that a program needs, times 10: 2.0 for DEFLATE and folders, 4.5 for large files.
const VERSION: u16 = 20;
const VERSION64: u16 = 45;

/// Settings for an entry of a [`ZipWriter`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FileOptions {
    /// How to pack the data.
    pub profile: Profile,
    /// When the file was modified. Without it, readers see the start of 1980.
    pub modified: Option<SystemTime>,
    /// The permissions as in Unix. The default is `0o644` for files, and `0o755` for folders.
    pub mode: Option<u32>,
    /// The size of the data, if it is known before. This only saves a few bytes in the header of
    /// large files, and lets very old programs read them. Another size is an error.
    pub size: Option<u64>,
}

impl FileOptions {
    /// Sets [`profile`](Self::profile).
    pub fn profile(mut self, profile: Profile) -> Self {
        self.profile = profile;
        self
    }

    /// Sets [`modified`](Self::modified).
    pub fn modified(mut self, time: SystemTime) -> Self {
        self.modified = Some(time);
        self
    }

    /// Sets [`mode`](Self::mode).
    pub fn mode(mut self, mode: u32) -> Self {
        self.mode = Some(mode);
        self
    }

    /// Sets [`size`](Self::size).
    pub fn size(mut self, size: u64) -> Self {
        self.size = Some(size);
        self
    }
}

/// What the archive needs to know about an entry until the end.
struct Record {
    path: String,
    /// The mode of Unix, with the kind of the entry.
    mode: u32,
    modified: Option<SystemTime>,
    is_packed: bool,
    crc: u32,
    size: u64,
    packed: u64,
    start: u64,
    /// Whether the local header has space for 64 bit sizes.
    is_large: bool,
}

/// The file that is being written.
struct Current {
    record: Record,
    expected_size: Option<u64>,
    /// Packed data that was not written yet, because the header was not either.
    held: Vec<u8>,
    has_header: bool,
}

/// Writes a ZIP archive.
///
/// ```no_run
/// use archive_tracer::{FileOptions, Profile, ZipWriter};
/// use std::io::Write;
///
/// # fn main() -> archive_tracer::Result<()> {
/// let mut zip = ZipWriter::create("album.zip")?;
/// let options = FileOptions::default().profile(Profile::Small);
/// zip.add_file("Moonforge/notes.txt", &options, &b"Remaster this one"[..])?;
///
/// // Or piece by piece:
/// zip.start_file("Moonforge/log.txt", &options)?;
/// writeln!(zip, "started")?;
/// writeln!(zip, "done")?;
///
/// zip.finish()?;
/// # Ok(())
/// # }
/// ```
///
/// Without [`finish`](Self::finish), the archive has no list of its entries, and is not complete.
pub struct ZipWriter<W: Write + Seek> {
    out: W,
    /// Where the archive starts in `out`, and the position in it.
    start: u64,
    pos: u64,
    records: Vec<Record>,
    paths: HashSet<String>,
    current: Option<Current>,
    /// Kept from file to file, as it needs a lot of memory.
    deflate: Option<(Profile, Deflate)>,
    /// How far `out` was written. This is behind `pos` if a file was discarded.
    written: u64,
    /// Cuts off what is behind the position that it gets, if `out` can do that.
    cut: Option<fn(&mut W, u64) -> io::Result<()>>,
    /// Whether an error left something incomplete behind.
    is_broken: bool,
}

impl ZipWriter<BufWriter<File>> {
    /// Makes a file for the archive. If there is a file with this name, it is replaced.
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        let mut zip = Self::new(BufWriter::new(File::create(path)?))?;
        zip.cut = Some(|out, len| {
            out.flush()?;
            out.get_ref().set_len(len)
        });
        Ok(zip)
    }
}

impl<W: Write + Seek> ZipWriter<W> {
    /// Writes an archive to `out`, from its current position on.
    pub fn new(mut out: W) -> Result<Self> {
        let start = out.stream_position()?;
        Ok(ZipWriter {
            out,
            start,
            pos: 0,
            records: Vec::new(),
            paths: HashSet::new(),
            current: None,
            deflate: None,
            written: 0,
            cut: None,
            is_broken: false,
        })
    }

    /// Adds a file with all data that `data` gives. Returns the size of the data.
    ///
    /// If `data` gives an error, or has another size than announced, the archive is as if this file
    /// was never added, and others can follow.
    pub fn add_file(
        &mut self,
        path: &str,
        options: &FileOptions,
        mut data: impl Read,
    ) -> Result<u64> {
        self.start_file(path, options)?;
        let result = self.write_all_of(&mut data);
        // After an error of `out`, nothing can be saved.
        if result.is_err() && !self.is_broken {
            self.discard_file()?;
        }
        result
    }

    fn write_all_of(&mut self, data: &mut impl Read) -> Result<u64> {
        let mut buf = vec![0; 1 << 16];
        let mut size = 0;
        loop {
            match data.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    self.write_data(&buf[..n])?;
                    size += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.end_file()?;
        Ok(size)
    }

    /// Starts a file. Its data is what is written to this `ZipWriter` until the next entry.
    pub fn start_file(&mut self, path: &str, options: &FileOptions) -> Result<()> {
        self.begin(
            path,
            0o100000 | options.mode.unwrap_or(0o644) & 0o7777,
            options,
        )
    }

    /// Leaves out the file that was started last, with everything that was written to it. This is
    /// for data that turns out to be incomplete. Its path can be used again.
    pub fn discard_file(&mut self) -> Result<()> {
        self.check()?;
        let Some(c) = self.current.take() else {
            return Err(Error::InvalidInput("there is no file to discard".into()));
        };
        self.paths.remove(&c.record.path);
        if c.has_header {
            self.is_broken = true;
            self.written = self.written.max(self.pos);
            self.pos = c.record.start;
            let end = self.start + self.pos;
            if let Some(cut) = self.cut {
                cut(&mut self.out, end)?;
                self.written = self.pos;
            }
            self.out.seek(SeekFrom::Start(end))?;
            self.is_broken = false;
        }
        Ok(())
    }

    /// Adds a folder. This is only necessary for folders that are empty, or to keep their details.
    pub fn add_directory(&mut self, path: &str, options: &FileOptions) -> Result<()> {
        let path = format!("{}/", path.strip_suffix('/').unwrap_or(path));
        let options = FileOptions {
            profile: Profile::Stored,
            size: None,
            ..options.clone()
        };
        self.begin(
            &path,
            0o040000 | options.mode.unwrap_or(0o755) & 0o7777,
            &options,
        )?;
        self.end_file()
    }

    /// Adds a link. The target is relative to the folder of the link.
    pub fn add_symlink(&mut self, path: &str, target: &str, options: &FileOptions) -> Result<()> {
        let options = FileOptions {
            profile: Profile::Stored,
            size: None,
            ..options.clone()
        };
        self.begin(
            path,
            0o120000 | options.mode.unwrap_or(0o777) & 0o7777,
            &options,
        )?;
        self.write_data(target.as_bytes())?;
        self.end_file()
    }

    fn check(&self) -> Result<()> {
        if self.is_broken {
            return Err(Error::InvalidInput(
                "the archive is not complete after an earlier error".into(),
            ));
        }
        Ok(())
    }

    fn begin(&mut self, path: &str, mode: u32, options: &FileOptions) -> Result<()> {
        self.check()?;
        self.end_file()?;
        let name = path.strip_suffix('/').unwrap_or(path);
        let is_dir = mode & 0o170000 == 0o040000;
        let is_valid = path.len() <= 0xFFFF
            && (is_dir || !path.ends_with('/'))
            && !path.contains(['\0', '\\'])
            && name.split('/').all(|p| !matches!(p, "" | "." | ".."));
        if !is_valid {
            return Err(Error::InvalidInput(format!(
                "{path:?} is not a possible path in a ZIP archive"
            )));
        }
        // A file and a folder cannot have the same name either.
        if !self.paths.insert(name.to_owned()) {
            return Err(Error::InvalidInput(format!(
                "{path:?} is in the archive already"
            )));
        }
        let is_packed = options.profile != Profile::Stored;
        if is_packed {
            match &mut self.deflate {
                Some((p, d)) if *p == options.profile => d.reset(),
                d => *d = Some((options.profile, Deflate::new(options.profile))),
            }
        }
        // Data that cannot be packed gets a little larger.
        let is_large = options.size.is_none_or(|s| s >= MAX32 - (s >> 12) - 1024);
        self.current = Some(Current {
            record: Record {
                path: path.to_owned(),
                mode,
                modified: options.modified,
                is_packed,
                crc: 0,
                size: 0,
                packed: 0,
                start: self.pos,
                is_large,
            },
            expected_size: options.size,
            held: Vec::new(),
            has_header: false,
        });
        Ok(())
    }

    fn write_data(&mut self, data: &[u8]) -> Result<()> {
        self.check()?;
        let Some(c) = &mut self.current else {
            return Err(Error::InvalidInput("there is no file to write to".into()));
        };
        let size = c.record.size + data.len() as u64;
        if c.expected_size.is_some_and(|s| s < size) {
            return Err(Error::InvalidInput(format!(
                "{:?} is larger than announced",
                c.record.path
            )));
        }
        c.record.crc = crc32(c.record.crc, data);
        c.record.size = size;
        // Until everything went well, this is not a complete archive.
        self.is_broken = true;
        let before = c.held.len();
        match &mut self.deflate {
            Some((_, d)) if c.record.is_packed => d.write(data, &mut c.held)?,
            _ => c.held.extend_from_slice(data),
        }
        c.record.packed += (c.held.len() - before) as u64;
        if c.held.len() > HOLD {
            self.flush_held()?;
        }
        self.is_broken = false;
        Ok(())
    }

    /// Writes the data that is there, and before it the header if that was not written yet.
    fn flush_held(&mut self) -> Result<()> {
        let Some(c) = &mut self.current else {
            return Ok(());
        };
        if !c.has_header {
            let header = local_header(&c.record);
            self.out.write_all(&header)?;
            self.pos += header.len() as u64;
            c.has_header = true;
        }
        self.out.write_all(&c.held)?;
        self.pos += c.held.len() as u64;
        c.held.clear();
        Ok(())
    }

    /// Finishes the current file, if there is one.
    fn end_file(&mut self) -> Result<()> {
        self.check()?;
        let Some(c) = &mut self.current else {
            return Ok(());
        };
        if c.expected_size.is_some_and(|s| s != c.record.size) {
            return Err(Error::InvalidInput(format!(
                "{:?} is smaller than announced",
                c.record.path
            )));
        }
        self.is_broken = true;
        if c.record.size == 0 {
            c.record.is_packed = false;
        } else if let (true, Some((_, d))) = (c.record.is_packed, &mut self.deflate) {
            let before = c.held.len();
            d.finish(&mut c.held)?;
            c.record.packed += (c.held.len() - before) as u64;
        }
        if c.has_header {
            self.flush_held()?;
            if let Some(c) = &self.current {
                let end = self.start + self.pos;
                self.out
                    .seek(SeekFrom::Start(self.start + c.record.start))?;
                self.out.write_all(&local_header(&c.record))?;
                self.out.seek(SeekFrom::Start(end))?;
            }
        } else {
            // All is known already, so the header is right the first time.
            c.record.is_large = c.record.size >= MAX32;
            self.flush_held()?;
        }
        if let Some(c) = self.current.take() {
            self.records.push(c.record);
        }
        self.is_broken = false;
        Ok(())
    }

    /// Writes the list of entries, and returns the writer.
    pub fn finish(mut self) -> Result<W> {
        self.end_file()?;
        let mut start = self.pos;
        let mut buf = Vec::new();
        if self.written > self.pos {
            // Data of a discarded file would be behind the end of the archive, where it confuses
            // other programs. In front of the list of entries, it does no harm.
            start = self.written;
            self.pos = start;
            self.out.seek(SeekFrom::Start(self.start + start))?;
        }
        for r in &self.records {
            central_header(r, &mut buf);
            if buf.len() > HOLD {
                self.out.write_all(&buf)?;
                self.pos += buf.len() as u64;
                buf.clear();
            }
        }
        let end = self.pos + buf.len() as u64;
        let count = self.records.len() as u64;
        let size = end - start;
        if count >= 0xFFFF || size >= MAX32 || start >= MAX32 {
            put32(&mut buf, END64);
            put64(&mut buf, 44);
            put16(&mut buf, 3 << 8 | VERSION64);
            put16(&mut buf, VERSION64);
            put64(&mut buf, 0);
            for v in [count, count, size, start] {
                put64(&mut buf, v);
            }
            put32(&mut buf, END64_LOCATOR);
            put32(&mut buf, 0);
            put64(&mut buf, end);
            put32(&mut buf, 1);
        }
        put32(&mut buf, END);
        put32(&mut buf, 0);
        put16(&mut buf, count.min(0xFFFF) as u16);
        put16(&mut buf, count.min(0xFFFF) as u16);
        put32(&mut buf, size.min(MAX32) as u32);
        put32(&mut buf, start.min(MAX32) as u32);
        put16(&mut buf, 0);
        self.out.write_all(&buf)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

/// Writes data of the file that was started last.
impl<W: Write + Seek> Write for ZipWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.write_data(data)?;
        Ok(data.len())
    }

    /// Does nothing, as the data can only be packed well when there is enough of it.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn put16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut Vec<u8>, v: u64) {
    b.extend_from_slice(&v.to_le_bytes());
}

impl Record {
    /// The fields that both headers have, from the flags to the checksum.
    fn common(&self, b: &mut Vec<u8>) {
        // The mark for UTF-8.
        put16(b, if self.path.is_ascii() { 0 } else { 1 << 11 });
        put16(b, if self.is_packed { 8 } else { 0 });
        put32(
            b,
            to_dos_time(self.modified.unwrap_or(SystemTime::UNIX_EPOCH)),
        );
        put32(b, self.crc);
    }

    /// The time in UTC, which the normal field does not have.
    fn time(&self, b: &mut Vec<u8>) {
        let seconds = self
            .modified
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok());
        if let Some(s) = seconds.and_then(|s| i32::try_from(s.as_secs()).ok()) {
            put16(b, 0x5455);
            put16(b, 5);
            b.push(1);
            put32(b, s as u32);
        }
    }
}

fn local_header(r: &Record) -> Vec<u8> {
    let mut extra = Vec::new();
    if r.is_large {
        put16(&mut extra, 1);
        put16(&mut extra, 16);
        put64(&mut extra, r.size);
        put64(&mut extra, r.packed);
    }
    r.time(&mut extra);
    let mut b = Vec::with_capacity(30 + r.path.len() + extra.len());
    put32(&mut b, LOCAL);
    put16(&mut b, if r.is_large { VERSION64 } else { VERSION });
    r.common(&mut b);
    put32(&mut b, if r.is_large { MAX32 } else { r.packed } as u32);
    put32(&mut b, if r.is_large { MAX32 } else { r.size } as u32);
    put16(&mut b, r.path.len() as u16);
    put16(&mut b, extra.len() as u16);
    b.extend_from_slice(r.path.as_bytes());
    b.extend_from_slice(&extra);
    b
}

fn central_header(r: &Record, b: &mut Vec<u8>) {
    let mut extra = Vec::new();
    for v in [r.size, r.packed, r.start] {
        if v >= MAX32 {
            put64(&mut extra, v);
        }
    }
    if !extra.is_empty() {
        let len = extra.len() as u16;
        let head = [1u16.to_le_bytes(), len.to_le_bytes()].concat();
        extra.splice(0..0, head);
    }
    let needs64 = !extra.is_empty() || r.is_large;
    r.time(&mut extra);
    put32(b, CENTRAL);
    put16(b, 3 << 8 | VERSION64);
    put16(b, if needs64 { VERSION64 } else { VERSION });
    r.common(b);
    put32(b, r.packed.min(MAX32) as u32);
    put32(b, r.size.min(MAX32) as u32);
    put16(b, r.path.len() as u16);
    put16(b, extra.len() as u16);
    // No comment, on the first disk, and nothing about whether it is text.
    b.extend_from_slice(&[0; 6]);
    // The attribute of MS-DOS for folders is for programs that do not know the mode.
    let is_dir = r.mode & 0o170000 == 0o040000;
    put32(b, r.mode << 16 | (is_dir as u32) << 4);
    put32(b, r.start.min(MAX32) as u32);
    b.extend_from_slice(r.path.as_bytes());
    b.extend_from_slice(&extra);
}
