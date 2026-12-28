use crate::codec::bzip2::{self, Bzip2};
use crate::codec::xz::{self, Xz};
use crate::codec::zstd::{self, Zstd};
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
use crate::names::{NameEncoding, Names};
use crate::source::{Budget, Limits, ListMemory, Source, read_vec};
use crate::volumes::{Joined, Missing, Volumes};
use extract_tracer::Stop;
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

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
    /// A file packed with bzip2, that does not contain a tar archive.
    Bzip2,
    /// A file packed with Zstandard, that does not contain a tar archive.
    Zstd,
    /// A tar archive.
    Tar,
    /// A tar archive packed with gzip.
    TarGz,
    /// A tar archive packed with xz.
    TarXz,
    /// A tar archive packed with bzip2.
    TarBz2,
    /// A tar archive packed with Zstandard.
    TarZst,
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
#[derive(Default)]
enum Index {
    Zip(Arc<Vec<ZipEntry>>),
    SevenZ(Arc<SevenZIndex>),
    Rar(Arc<RarIndex>),
    /// These formats have no list of their entries.
    #[default]
    None,
}

/// An archive that can be read.
///
/// The formats differ in how fast a single entry can be reached:
/// - In ZIP and plain tar archives, and those of 7z and RAR that are not solid, only that entry
///   has to be unpacked.
/// - In solid archives, and in tar archives that are packed, such as `.tar.gz`, everything before
///   it has to be unpacked too. To read several entries of such an archive, use
///   [`walk`](Self::walk), which unpacks everything only once.
///
/// ZIP, 7z and RAR archives can also be inside of a program that unpacks them.
pub struct Archive {
    source: Source,
    format: Format,
    list: List,
    limits: Limits,
    /// The name of the file inside a packed file, if that does not say it.
    name: String,
    name_encoding: NameEncoding,
    to_utc: Option<Arc<ToUtc>>,
    /// The files that this comes from, if they are known.
    volumes: Vec<PathBuf>,
    /// Whether this was cut into pieces without headers.
    is_cut: bool,
    /// Whether the first file of a split archive is missing.
    has_no_start: bool,
}

/// Turns a local time into the exact one.
type ToUtc = dyn Fn(SystemTime) -> SystemTime + Send + Sync;

#[derive(Default)]
struct List {
    index: Index,
    /// For the caller. None if they were not read yet.
    entries: Option<Vec<Entry>>,
    /// Why there are no more entries, if some are missing.
    damage: Option<Error>,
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
        let volumes = Volumes::find(path.as_ref(), |last| {
            let source = Source::new(Box::new(last))?;
            // If this is not a ZIP archive, that will turn out later.
            Ok(zip::volume_count(&source).unwrap_or(1))
        });
        let volumes = volumes.map_err(|e| match e {
            Missing::File(name) => Error::MissingVolume(Some(name)),
            Missing::Io(e) => Error::Io(e),
        })?;
        // `Whiplash.txt.gz` contains `Whiplash.txt`.
        let path = Path::new(&volumes.name);
        let is_packed = path.extension().is_some_and(|e| {
            ["gz", "xz", "bz2", "zst"]
                .iter()
                .any(|p| e.eq_ignore_ascii_case(p))
        });
        let name = if is_packed {
            path.file_stem()
        } else {
            path.file_name()
        };
        let name = name.filter(|n| !n.is_empty());
        let name = name.map_or("data".into(), |n| n.to_string_lossy());
        let mut source = match &volumes.paths[..] {
            [path] => Source::new(Box::new(File::open(path)?))?,
            paths => {
                let (file, starts) = Joined::new(paths)?;
                let mut source = Source::new(Box::new(file))?;
                if !volumes.is_cut {
                    source.volumes = Arc::new(starts);
                }
                source
            }
        };
        source.missing = volumes.missing.as_deref().map(Arc::from);
        let result = Self::read_from(source, options.into(), &name, volumes.is_cut);
        let mut archive = match result {
            // A single piece is nothing that can be recognized.
            Err(Error::UnknownFormat) if volumes.is_cut && volumes.has_no_start => {
                return Err(Error::MissingVolume(volumes.missing));
            }
            result => result?,
        };
        archive.volumes = volumes.paths;
        if volumes.has_no_start && archive.format == Format::Rar {
            archive.has_no_start = true;
            archive.read_list()?;
        }
        Ok(archive)
    }

    /// Opens an archive from anything that can be read, such as an [`io::Cursor`]. The archive
    /// must start at the start of the reader, wherever its position is.
    pub fn from_reader(
        reader: impl Read + Seek + Send + 'static,
        options: impl Into<OpenOptions>,
    ) -> Result<Self> {
        let source = Source::new(Box::new(reader))?;
        Self::read_from(source, options.into(), "data", false)
    }

    fn read_from(
        mut source: Source,
        options: OpenOptions,
        name: &str,
        is_cut: bool,
    ) -> Result<Self> {
        let OpenOptions { limits, password } = options;
        source.secret = password.map(|p| Arc::new(Secret::new(p)));
        let mut archive = Archive {
            format: find_format(&mut source, &limits)?,
            source,
            list: List::default(),
            limits,
            name: name.to_owned(),
            name_encoding: NameEncoding::Auto,
            to_utc: None,
            volumes: Vec::new(),
            is_cut,
            has_no_start: false,
        };
        archive.read_list()?;
        Ok(archive)
    }

    /// Reads the list of entries, if the format has one.
    fn read_list(&mut self) -> Result<()> {
        let is_missing = |e: &Error| self.is_cut && e.is_early_end();
        let mut list = self.read_index().map_err(|e| match e {
            e if is_missing(&e) => self.source.missing_volume(),
            e => e,
        })?;
        if self.has_no_start || list.damage.as_ref().is_some_and(is_missing) {
            list.damage = Some(self.source.missing_volume());
        }
        self.list = list;
        Ok(())
    }

    fn read_index(&self) -> Result<List> {
        Ok(match self.format {
            Format::SevenZ => {
                let mut memory = ListMemory::new(&self.limits, self.source.len);
                // 7-Zip does the same with files without a name.
                let unnamed = self.name.rsplit_once('.').map_or(&*self.name, |n| n.0);
                let max_memory = self.limits.max_memory;
                let index = sevenz::read_index(&self.source, max_memory, &mut memory, unnamed)?;
                List {
                    entries: Some(index.entries().cloned().collect()),
                    index: Index::SevenZ(Arc::new(index)),
                    damage: None,
                }
            }
            Format::Rar => {
                let (mut index, damage) = self
                    .read_named(NameEncoding::Windows1252, |memory, names| {
                        rar::read_index(&self.source, memory, names)
                    })?;
                self.correct_times(index.entries_mut());
                List {
                    entries: Some(index.entries().cloned().collect()),
                    index: Index::Rar(Arc::new(index)),
                    damage,
                }
            }
            Format::Zip => {
                let (mut index, damage) = self
                    .read_named(NameEncoding::Cp437, |memory, names| {
                        zip::read_index(&self.source, memory, names)
                    })?;
                self.correct_times(index.iter_mut().map(|e| &mut e.entry));
                List {
                    entries: Some(index.iter().map(|e| e.entry.clone()).collect()),
                    index: Index::Zip(Arc::new(index)),
                    damage,
                }
            }
            _ => List::default(),
        })
    }

    fn correct_times<'a>(&self, entries: impl Iterator<Item = &'a mut Entry>) {
        if let Some(to_utc) = &self.to_utc {
            entries.for_each(|e| e.correct_times(&**to_utc));
        }
    }

    /// Reads a list with names that can be in different encodings.
    fn read_named<T>(
        &self,
        usual: NameEncoding,
        read: impl Fn(&mut ListMemory, &mut Names) -> Result<T>,
    ) -> Result<T> {
        let memory = || ListMemory::new(&self.limits, self.source.len);
        let mut names = Names::new(self.name_encoding, usual);
        let list = read(&mut memory(), &mut names)?;
        if names.are_japanese() {
            // Only now that all names are known.
            return read(
                &mut memory(),
                &mut Names::new(NameEncoding::ShiftJis, usual),
            );
        }
        Ok(list)
    }

    /// Reads names that are not UTF-8 in another encoding. By default, this is
    /// [`NameEncoding::Auto`].
    ///
    /// This changes the names of all entries that come from this archive from now on. It does not
    /// matter for 7z, and for names that the archive marks as UTF-8 or UTF-16.
    pub fn set_name_encoding(&mut self, encoding: NameEncoding) -> Result<()> {
        let before = std::mem::replace(&mut self.name_encoding, encoding);
        self.read_list()
            .inspect_err(|_| self.name_encoding = before)
    }

    /// Corrects the times of entries that have the local time of the computer that made the
    /// archive, as [`Entry::local_time`] says.
    ///
    /// `to_utc` gets such a time as if it was in UTC, and returns the exact one. This library does
    /// not know the time zone of the computer, but there are others for that. Most programs assume
    /// that the archive comes from the same time zone.
    pub fn set_local_time(
        &mut self,
        to_utc: impl Fn(SystemTime) -> SystemTime + Send + Sync + 'static,
    ) -> Result<()> {
        let before = self.to_utc.replace(Arc::new(to_utc));
        self.read_list().inspect_err(|_| self.to_utc = before)
    }

    /// The limits for unpacking.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Changes the limits for everything that is read from now on. After
    /// [`Error::RatioExceeded`], this makes it possible to try again without a limit.
    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    /// The files that the archive consists of, in their order. There is more than one if it is
    /// split. This is empty if it was opened with [`from_reader`](Self::from_reader).
    pub fn volumes(&self) -> &[PathBuf] {
        &self.volumes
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
        let entry = match &self.list.index {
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
    ///
    /// If the archive is damaged or cut off so that some entries are missing, this is an error.
    /// [`known_entries`](Self::known_entries) has the others then.
    pub fn entries(&mut self) -> Result<&[Entry]> {
        self.known_entries()?;
        match &self.list.damage {
            Some(e) => Err(e.again()),
            None => Ok(self.list.entries.as_deref().unwrap_or_default()),
        }
    }

    /// Like [`entries`](Self::entries), but if the archive is damaged, this has the entries that
    /// could be found. This is only an error if there are none.
    ///
    /// Some of these entries may be damaged, too.
    pub fn known_entries(&mut self) -> Result<&[Entry]> {
        if self.list.entries.is_none() {
            let mut walk = self.walk()?;
            let mut entries = Vec::new();
            let mut memory = ListMemory::new(&self.limits, self.source.len);
            let result = loop {
                match walk.next_entry() {
                    Ok(Some(e)) => {
                        memory.spend(e.memory())?;
                        entries.push(e.clone());
                    }
                    Ok(None) => break Ok(()),
                    Err(e) => break Err(e),
                }
            };
            let result = result.map_err(|e| match e {
                e if self.is_cut && e.is_early_end() => self.source.missing_volume(),
                e => e,
            });
            self.list.damage = crate::format::damage(result, &entries)?;
            self.list.entries = Some(entries);
        }
        Ok(self.list.entries.as_deref().unwrap_or_default())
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
        let mut names = Names::new(self.name_encoding, NameEncoding::Windows1252);
        let cursor: Box<dyn Cursor> = match &self.list.index {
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
                        let name = header.name.map(|n| names.decode(&n));
                        let name = name.as_deref().and_then(|n| n.rsplit(['/', '\\']).next());
                        if let Some(name) = name.filter(|n| !matches!(*n, "" | "." | "..")) {
                            entry.path = name.into();
                        }
                        entry.modified = Some(header.time)
                            .filter(|t| *t > 0)
                            .and_then(|t| unix_time(t as i64, 0));
                        Box::new(budget.limit(data))
                    }
                    Format::Xz | Format::TarXz => Box::new(budget.limit(Xz::new(all, max_memory))),
                    Format::Bzip2 | Format::TarBz2 => Box::new(budget.limit(Bzip2::new(all))),
                    Format::Zstd | Format::TarZst => {
                        Box::new(budget.limit(Zstd::new(all, max_memory)?))
                    }
                    _ => {
                        return Ok(Walk::new(TarCursor::new(
                            TarSource::Plain(all),
                            budget,
                            names,
                        )));
                    }
                };
                match self.format {
                    Format::TarGz | Format::TarXz | Format::TarBz2 | Format::TarZst => {
                        Box::new(TarCursor::new(TarSource::Packed(packed), budget, names))
                    }
                    _ => Box::new(SingleCursor::new(entry, packed)),
                }
            }
        };
        // Without a list, the cursor finds out itself.
        let damage = self.list.damage.as_ref();
        let damage = damage.filter(|_| !matches!(self.list.index, Index::None));
        Ok(Walk {
            cursor,
            entry: None,
            damage: damage.map(Error::again),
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

/// Finds out what kind of archive this is. If it is inside of a program, this also sets where it
/// starts.
fn find_format(source: &mut Source, limits: &Limits) -> Result<Format> {
    let all = || source.section(0, source.len);
    let mut start = Vec::new();
    source.section(0, 10).read_to_end(&mut start)?;
    let choose = |is_tar, packed_tar, single| if is_tar { packed_tar } else { single };
    Ok(if start.starts_with(&sevenz::MAGIC) {
        Format::SevenZ
    } else if start.starts_with(&rar::MAGIC5) || start.starts_with(&rar::MAGIC4) {
        Format::Rar
    } else if start.starts_with(&[0x1F, 0x8B]) {
        let is_tar = tar::is_tar(Gzip::new(all())?.0);
        choose(is_tar, Format::TarGz, Format::Gzip)
    } else if start.starts_with(&xz::MAGIC) {
        let is_tar = tar::is_tar(Xz::new(all(), limits.max_memory));
        choose(is_tar, Format::TarXz, Format::Xz)
    } else if start.starts_with(&bzip2::MAGIC)
        && matches!(start.get(4..), Some(b) if b == bzip2::BLOCK || b == bzip2::END)
    {
        choose(
            tar::is_tar(Bzip2::new(all())),
            Format::TarBz2,
            Format::Bzip2,
        )
    } else if has_zstd(source)? {
        let is_tar = tar::is_tar(Zstd::new(all(), limits.max_memory)?);
        choose(is_tar, Format::TarZst, Format::Zstd)
    } else if tar::is_tar(all()) {
        Format::Tar
    } else if [zip::LOCAL, zip::END, zip::END64]
        .iter()
        .any(|m| start.starts_with(&m.to_le_bytes()))
    {
        Format::Zip
    } else {
        let zip = zip::find_start(source);
        match find_in_program(source)? {
            // An archive can contain another one, so the first one counts.
            Some((format, at)) if zip.is_none_or(|z| at < z) => {
                let mut volumes = source.volumes.to_vec();
                volumes[0] = at;
                source.volumes = Arc::new(volumes);
                format
            }
            _ if zip.is_some() => Format::Zip,
            _ => return Err(Error::UnknownFormat),
        }
    })
}

/// Whether there is a Zstandard frame, maybe behind some that contain something else.
fn has_zstd(source: &Source) -> Result<bool> {
    let mut at = 0u64;
    for _ in 0..16 {
        let mut start = Vec::new();
        source.section(at, 8).read_to_end(&mut start)?;
        if start.starts_with(&zstd::MAGIC) {
            return Ok(true);
        }
        let Some(size) = start.first_chunk().and_then(|s| zstd::skippable(*s)) else {
            break;
        };
        at += 8 + size as u64;
    }
    Ok(false)
}

/// Finds a 7z or RAR archive in a program that unpacks it. ZIP archives are found by their end.
fn find_in_program(source: &Source) -> Result<Option<(Format, u64)>> {
    /// These programs are small.
    const MAX_PROGRAM: u64 = 1 << 22;
    // Windows, Linux, scripts, and macOS. In other files, such as the image of a disk, it would be
    // wrong to only show an archive that happens to be there.
    let starts: [&[u8]; 6] = [
        b"MZ",
        b"\x7FELF",
        b"#!",
        &[0xCF, 0xFA, 0xED, 0xFE],
        &[0xCE, 0xFA, 0xED, 0xFE],
        &[0xCA, 0xFE, 0xBA, 0xBE],
    ];
    let mut start = Vec::new();
    source.section(0, 4).read_to_end(&mut start)?;
    if !starts.iter().any(|s| start.starts_with(s)) {
        return Ok(None);
    }
    let end = source.volumes.get(1).copied().unwrap_or(source.len);
    // The first headers of the archive follow after it.
    let len = end.min(MAX_PROGRAM + (1 << 10));
    let data = read_vec(source.section(0, len), len)?;
    Ok((0..data.len()).find_map(|i| {
        let format = match data[i] {
            b'7' if sevenz::is_start(&data[i..]) => Format::SevenZ,
            b'R' if rar::is_start(&data[i..]) => Format::Rar,
            _ => return None,
        };
        Some((format, i as u64))
    }))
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
    /// What to say at the end, if entries are missing.
    damage: Option<Error>,
}

impl Walk {
    fn new(cursor: impl Cursor + 'static) -> Self {
        Walk {
            cursor: Box::new(cursor),
            entry: None,
            damage: None,
        }
    }

    /// Goes to the next entry, whether or not the data of the current one was read. Returns None
    /// after the last one. If the archive is damaged so that some entries are missing, there is an
    /// error after those that could be found.
    pub fn next_entry(&mut self) -> Result<Option<&Entry>> {
        self.entry = None;
        self.entry = self.cursor.next()?;
        if self.entry.is_none()
            && let Some(e) = self.damage.take()
        {
            return Err(e);
        }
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
