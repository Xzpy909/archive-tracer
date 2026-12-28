use crate::codec::xz::{self, Xz};
use crate::crypto::{Password, Secret};
use crate::entry::{Entry, EntryKind, unix_time};
use crate::error::{Error, Result};
use crate::format::gzip::Gzip;
use crate::format::rar::{self, RarCursor, RarIndex};
use crate::format::sevenz::{self, SevenZCursor, SevenZIndex};
use crate::format::single::SingleCursor;
use crate::format::tar::{self, TarCursor, TarSource};
use crate::format::zip::{self, ZipCursor, ZipEntry};
use crate::format::{Cursor, DynRead};
use crate::source::{Budget, Limits, ListMemory, Source};
use extract_tracer::Stop;
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::Path;
use std::sync::Arc;

/// The kind of an archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Format {
    /// A ZIP archive.
    Zip,
    /// A file packed with gzip, that does not contain a tar archive.
    Gzip,
    /// A file packed with xz, that does not contain a tar archive.
    Xz,
    /// A tar archive.
    Tar,
    /// A tar archive packed with gzip.
    TarGz,
    /// A tar archive packed with xz.
    TarXz,
    /// A 7z archive.
    SevenZ,
    /// A RAR archive.
    Rar,
}

/// How to open an archive. [`Limits`] can be used in place of this.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct OpenOptions {
    /// Limits for unpacking.
    pub limits: Limits,
    /// The password, if one is known. It does no harm if the archive does not need it.
    pub password: Option<Password>,
}

impl OpenOptions {
    /// Sets [`limits`](Self::limits).
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets [`password`](Self::password).
    pub fn password(mut self, password: impl Into<Password>) -> Self {
        self.password = Some(password.into());
        self
    }
}

impl From<Limits> for OpenOptions {
    fn from(limits: Limits) -> Self {
        OpenOptions::default().limits(limits)
    }
}

/// How much `check_password` unpacks at most.
const MAX_TRIAL: u64 = 1 << 24;

/// What was read of the archive when it was opened.
#[derive(Clone)]
enum Index {
    Zip(Arc<Vec<ZipEntry>>),
    SevenZ(Arc<SevenZIndex>),
    Rar(Arc<RarIndex>),
    /// These formats have no list of their entries.
    None,
}

/// An archive that can be read.
///
/// The formats differ in how fast a single entry can be reached:
/// - In ZIP and plain tar archives, and those of 7z and RAR that are not solid, only that entry
///   has to be unpacked.
/// - In solid archives, and in `.tar.gz` and `.tar.xz`, everything before it has to be unpacked
///   too. To read several entries of such an archive, use [`walk`](Self::walk), which unpacks
///   everything only once.
pub struct Archive {
    source: Source,
    format: Format,
    index: Index,
    limits: Limits,
    /// The name of the file inside a gzip or xz file, if that does not say it.
    name: String,
    entries: Option<Vec<Entry>>,
}

impl Archive {
    /// Opens an archive in a file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with(path, Limits::default())
    }

    /// Opens an archive in a file with a password, or with other limits than the default ones.
    ///
    /// The password is only needed here if the list of entries is encrypted. If it is not, this
    /// does not say whether the password is right, but [`check_password`](Self::check_password)
    /// does.
    pub fn open_with(path: impl AsRef<Path>, options: impl Into<OpenOptions>) -> Result<Self> {
        let path = path.as_ref();
        let mut archive = Self::from_reader(File::open(path)?, options)?;
        // `Whiplash.txt.gz` contains `Whiplash.txt`.
        let is_packed = path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("gz") || e.eq_ignore_ascii_case("xz"));
        let name = if is_packed {
            path.file_stem()
        } else {
            path.file_name()
        };
        if let Some(name) = name.filter(|n| !n.is_empty()) {
            archive.name = name.to_string_lossy().into_owned();
        }
        Ok(archive)
    }

    /// Opens an archive from anything that can be read, such as an [`io::Cursor`]. The archive
    /// must start at the start of the reader, wherever its position is.
    pub fn from_reader(
        reader: impl Read + Seek + Send + 'static,
        options: impl Into<OpenOptions>,
    ) -> Result<Self> {
        let OpenOptions { limits, password } = options.into();
        let mut source = Source::new(Box::new(reader))?;
        source.secret = password.map(|p| Arc::new(Secret::new(p)));
        let mut start = Vec::new();
        source.section(0, 1024).read_to_end(&mut start)?;
        let mut index = Index::None;
        let mut memory = ListMemory::new(&limits, source.len);
        let format = if start.starts_with(&sevenz::MAGIC) {
            index = Index::SevenZ(Arc::new(sevenz::read_index(
                &source,
                limits.max_memory,
                &mut memory,
            )?));
            Format::SevenZ
        } else if start.starts_with(&rar::MAGIC5) || start.starts_with(&rar::MAGIC4) {
            index = Index::Rar(Arc::new(rar::read_index(&source, &mut memory)?));
            Format::Rar
        } else if start.starts_with(&[0x1F, 0x8B]) {
            if contains_tar(Gzip::new(source.section(0, source.len))?.0)? {
                Format::TarGz
            } else {
                Format::Gzip
            }
        } else if start.starts_with(&xz::MAGIC) {
            if contains_tar(Xz::new(source.section(0, source.len), limits.max_memory))? {
                Format::TarXz
            } else {
                Format::Xz
            }
        } else if start.first_chunk().is_some_and(tar::is_header)
            || (start.len() == 1024 && start.iter().all(|b| *b == 0))
        {
            Format::Tar
        } else if [zip::LOCAL, zip::END, zip::END64]
            .iter()
            .any(|m| start.starts_with(&m.to_le_bytes()))
            || zip::has_end(&source)
        {
            index = Index::Zip(Arc::new(zip::read_index(&source, &mut memory)?));
            Format::Zip
        } else {
            return Err(Error::UnknownFormat);
        };
        let entries = match &index {
            Index::Zip(i) => Some(i.iter().map(|e| e.entry.clone()).collect()),
            Index::SevenZ(i) => Some(i.entries().cloned().collect()),
            Index::Rar(i) => Some(i.entries().cloned().collect()),
            Index::None => None,
        };
        Ok(Archive {
            source,
            format,
            index,
            limits,
            name: "data".into(),
            entries,
        })
    }

    /// The kind of this archive.
    pub fn format(&self) -> Format {
        self.format
    }

    /// Sets the password for everything that is read from now on.
    ///
    /// This does not look at the archive, so a wrong password only turns out when
    /// [`check_password`](Self::check_password) is called, or data is read.
    pub fn set_password(&mut self, password: impl Into<Password>) {
        self.source.secret = Some(Arc::new(Secret::new(password.into())));
    }

    /// Tries the password on the entry where that takes the least time.
    ///
    /// The result is `Ok` if nothing is encrypted, or if the password seems to be right. Otherwise
    /// it is [`Error::Encrypted`] without a password, and one of these with a wrong one:
    ///
    /// | Format | Error for a wrong password |
    /// |---|---|
    /// | RAR 5 and later | [`Error::WrongPassword`] |
    /// | ZIP with AES | [`Error::WrongPassword`]. One in 65,536 wrong ones is not noticed, and gives [`Error::Checksum`] or [`Error::Corrupt`]. |
    /// | ZIP with the old encryption | [`Error::WrongPassword`], but [`Error::WrongPasswordOrDamaged`] for one in 256. |
    /// | 7z, RAR 3 and 4 | [`Error::WrongPasswordOrDamaged`], as these formats have nothing to tell the two apart. |
    ///
    /// Reading data and opening an archive give the same errors. Where the format makes it
    /// possible to know that the password is right, damaged data gives [`Error::Checksum`] or
    /// [`Error::Corrupt`] as without encryption.
    ///
    /// For the last two rows, this has to unpack the entry, up to 16 MiB of it. If a larger one has
    /// an error only after that, it is not noticed here. In a ZIP or RAR archive, each file can
    /// have another password, and this only looks at one of them. Errors that have nothing to do
    /// with the password are not reported here, unless reading the file fails.
    pub fn check_password(&self) -> Result<()> {
        let entry = match &self.index {
            Index::Zip(i) => zip::easiest_encrypted(i),
            Index::SevenZ(i) => i.easiest_encrypted(),
            Index::Rar(i) => i.easiest_encrypted(),
            Index::None => None,
        };
        let Some(entry) = entry else {
            return Ok(());
        };
        let mut walk = self.read_entry(entry)?;
        let result = match walk.cursor.open_encrypted() {
            Ok(true) => Ok(()),
            Ok(false) => io::copy(&mut walk.take(MAX_TRIAL), &mut io::sink())
                .map(drop)
                .map_err(Error::from),
            Err(e) => Err(e),
        };
        match result {
            Err(
                e @ (Error::Io(_)
                | Error::Encrypted
                | Error::WrongPassword
                | Error::WrongPasswordOrDamaged),
            ) => Err(e),
            _ => Ok(()),
        }
    }

    /// All entries, in the order that they have in the archive.
    ///
    /// For tar archives, this goes over the whole archive, and unpacks it if it is packed. It does
    /// so only once.
    pub fn entries(&mut self) -> Result<&[Entry]> {
        let entries = match self.entries.take() {
            Some(e) => e,
            None => {
                let mut walk = self.walk()?;
                let mut entries = Vec::new();
                let mut memory = ListMemory::new(&self.limits, self.source.len);
                while let Some(e) = walk.next_entry()? {
                    memory.spend(e.memory())?;
                    entries.push(e.clone());
                }
                entries
            }
        };
        Ok(self.entries.insert(entries))
    }

    /// Goes over all entries and their data. This is the fastest way to read more than one entry.
    pub fn walk(&self) -> Result<Walk> {
        self.walk_until(None)
    }

    /// Like `walk`, but can be stopped, also while it goes to the next entry.
    pub(crate) fn walk_until(&self, stop: Option<Stop>) -> Result<Walk> {
        let budget = Budget::new(&self.limits, self.source.len);
        let max_memory = self.limits.max_memory;
        let mut source = self.source.clone();
        source.stop = stop;
        let all = source.section(0, source.len);
        let cursor: Box<dyn Cursor> = match &self.index {
            Index::Zip(i) => Box::new(ZipCursor::new(source, i.clone(), budget, max_memory)),
            Index::SevenZ(i) => Box::new(SevenZCursor::new(source, i.clone(), budget, max_memory)),
            Index::Rar(i) => Box::new(RarCursor::new(source, i.clone(), budget, max_memory)),
            Index::None => {
                let mut entry = Entry::new(self.name.clone(), EntryKind::File);
                entry.size = None;
                entry.packed_size = Some(source.len);
                let packed: DynRead = match self.format {
                    Format::Gzip | Format::TarGz => {
                        let (data, header) = Gzip::new(all)?;
                        // Only the last part of the name, as it is not meant to have a path.
                        let name = header
                            .name
                            .as_deref()
                            .and_then(|n| n.rsplit(['/', '\\']).next());
                        if let Some(name) = name.filter(|n| !matches!(*n, "" | "." | "..")) {
                            entry.path = name.into();
                        }
                        entry.modified = Some(header.time)
                            .filter(|t| *t > 0)
                            .and_then(|t| unix_time(t as i64, 0));
                        Box::new(budget.limit(data))
                    }
                    Format::Xz | Format::TarXz => Box::new(budget.limit(Xz::new(all, max_memory))),
                    _ => return Ok(Walk::new(TarCursor::new(TarSource::Plain(all), budget))),
                };
                if matches!(self.format, Format::TarGz | Format::TarXz) {
                    Box::new(TarCursor::new(TarSource::Packed(packed), budget))
                } else {
                    Box::new(SingleCursor::new(entry, packed))
                }
            }
        };
        Ok(Walk {
            cursor,
            entry: None,
        })
    }

    /// Reads the data of the entry with this number, counted from 0.
    pub fn read_entry(&self, index: usize) -> Result<Walk> {
        let mut walk = self.walk()?;
        walk.entry = walk.cursor.go_to(index)?;
        match walk.entry {
            Some(_) => Ok(walk),
            None => Err(Error::InvalidInput(format!(
                "the archive has no entry {index}"
            ))),
        }
    }
}

fn contains_tar(mut data: impl Read) -> Result<bool> {
    let mut start = Vec::new();
    // If the data is damaged, it will turn out when it is read.
    let _ = data.by_ref().take(512).read_to_end(&mut start);
    Ok(start.first_chunk().is_some_and(tar::is_header))
}

/// Goes over the entries of an archive. This implements [`Read`] for the data of the current
/// entry, which has to be read before going to the next one.
///
/// The checksum is verified when all data of an entry was read. If it is wrong, the last call of
/// `read`, which would have returned 0, gives an error.
///
/// ```no_run
/// # fn main() -> archive_tracer::Result<()> {
/// let archive = archive_tracer::Archive::open("album.tar.gz")?;
/// let mut walk = archive.walk()?;
/// while let Some(entry) = walk.next_entry()? {
///     if entry.path.ends_with(".txt") {
///         std::io::copy(&mut walk, &mut std::io::stdout())?;
///     }
/// }
/// # Ok(())
/// # }
/// ```
pub struct Walk {
    cursor: Box<dyn Cursor>,
    entry: Option<Entry>,
}

impl Walk {
    fn new(cursor: impl Cursor + 'static) -> Self {
        Walk {
            cursor: Box::new(cursor),
            entry: None,
        }
    }

    /// Goes to the next entry, whether or not the data of the current one was read. Returns None
    /// after the last one.
    pub fn next_entry(&mut self) -> Result<Option<&Entry>> {
        self.entry = None;
        self.entry = self.cursor.next()?;
        Ok(self.entry.as_ref())
    }

    /// The current entry.
    pub fn entry(&self) -> Option<&Entry> {
        self.entry.as_ref()
    }
}

impl Read for Walk {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.entry.is_none() || out.is_empty() {
            return Ok(0);
        }
        self.cursor.read(out)
    }
}
