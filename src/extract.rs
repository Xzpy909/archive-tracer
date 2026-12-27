//! Unpacks archives to a folder, without ever writing outside of it.
//!
//! Two things could lead out of the folder: names such as `../x`, and links. Names are checked
//! part by part. Links of the archive are only made at the very end, so that no file can be
//! written through them, and no other links are followed either.

use crate::archive::{Archive, Walk};
use crate::entry::{Entry, EntryKind};
use crate::error::{Error, Result};
use crate::format::text;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// The longest target of a link that is read from the data of an entry.
const MAX_TARGET: u64 = 1 << 16;

/// Settings for [`Archive::extract`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExtractOptions {
    /// Whether to replace files that were in the folder before. Otherwise they are an error.
    pub overwrite: bool,
}

impl ExtractOptions {
    /// Sets [`overwrite`](Self::overwrite).
    pub fn overwrite(mut self, yes: bool) -> Self {
        self.overwrite = yes;
        self
    }
}

/// Why an entry was not unpacked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SkipReason {
    /// The name could lead out of the folder, or is not possible on this system.
    UnsafePath,
    /// The link points out of the folder.
    UnsafeLink,
    /// The file that this is another name or a copy of was not unpacked.
    MissingTarget,
    /// It is a device or something else that is not a file, a folder or a link.
    NotAFile,
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SkipReason::UnsafePath => "the path is not safe",
            SkipReason::UnsafeLink => "the link points out of the folder",
            SkipReason::MissingTarget => "the file that it refers to was not unpacked",
            SkipReason::NotAFile => "it is not a file, a folder or a link",
        })
    }
}

/// What [`Archive::extract`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[must_use = "entries that were skipped are only reported here"]
#[non_exhaustive]
pub struct ExtractReport {
    /// How many files were written.
    pub files: u64,
    /// How large they are together, in bytes.
    pub bytes: u64,
    /// The paths of entries that were left out, as the archive has them.
    pub skipped: Vec<(String, SkipReason)>,
}

impl Archive {
    /// Unpacks everything to a folder, which is made if it does not exist.
    ///
    /// Nothing is written outside of the folder. Entries that would do that are left out, and
    /// listed in the report. After an error, the files that were complete before it stay.
    pub fn extract(
        &self,
        folder: impl AsRef<Path>,
        options: &ExtractOptions,
    ) -> Result<ExtractReport> {
        self.extract_if(folder, options, |_| true)
    }

    /// Unpacks the entries for which `wanted` returns true, like [`extract`](Self::extract).
    pub fn extract_if(
        &self,
        folder: impl AsRef<Path>,
        options: &ExtractOptions,
        mut wanted: impl FnMut(&Entry) -> bool,
    ) -> Result<ExtractReport> {
        let folder = folder.as_ref();
        fs::create_dir_all(folder)?;
        let mut x = Extractor {
            folder: folder.to_owned(),
            overwrite: options.overwrite,
            report: ExtractReport::default(),
            folders: HashSet::new(),
            written: HashSet::new(),
            links: HashMap::new(),
            link_count: 0,
            folder_details: Vec::new(),
            buf: vec![0; 1 << 17],
        };
        let mut walk = self.walk()?;
        while let Some(entry) = walk.next_entry()? {
            if wanted(entry) {
                let entry = entry.clone();
                x.entry(&entry, &mut walk)?;
            }
        }
        x.finish()
    }
}

struct Extractor {
    folder: PathBuf,
    overwrite: bool,
    report: ExtractReport,
    /// Folders that are there for sure, and are not links.
    folders: HashSet<Vec<String>>,
    /// What was written so far. Later entries with the same path replace it.
    written: HashSet<Vec<String>>,
    /// Links to make at the end, with their number to keep their order.
    links: HashMap<Vec<String>, (usize, Entry)>,
    link_count: usize,
    /// Folders whose details can only be set when nothing more is written to them.
    folder_details: Vec<(PathBuf, Entry)>,
    buf: Vec<u8>,
}

/// Splits a path from an archive into its parts. Returns None if it could lead out of the folder.
fn parts(path: &str, windows: bool) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    // As in other programs, paths from the root are taken as if they started in the folder.
    for part in path.split('/').filter(|p| !matches!(*p, "" | ".")) {
        if part == ".." || part.contains('\0') || (windows && !is_windows_name(part)) {
            return None;
        }
        parts.push(part.to_owned());
    }
    Some(parts)
}

fn is_windows_name(name: &str) -> bool {
    const RESERVED: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_uppercase();
    let is_numbered = ["COM", "LPT"].iter().any(|d| {
        stem.strip_prefix(d)
            .is_some_and(|n| n.chars().count() == 1 && n.contains(|c: char| c.is_numeric()))
    });
    !name.contains(|c: char| c < ' ' || "<>:\"|?*\\".contains(c))
        && !name.ends_with(['.', ' '])
        && !RESERVED.contains(&stem.as_str())
        && !is_numbered
}

/// Whether a link in a folder of this depth stays inside the main folder.
///
/// `..` may only come at the start. The folder of the link has no links in its path, so this goes
/// up through real folders. After that, the path only goes down. It may go through other links of
/// the archive, for which the same is true. But `a/..` could lead anywhere if `a` is a link.
fn is_safe_target(target: &str, depth: usize, windows: bool) -> bool {
    if target.is_empty() || target.starts_with('/') {
        return false;
    }
    let mut up = 0;
    let mut goes_down = false;
    for part in target.split('/').filter(|p| !matches!(*p, "" | ".")) {
        if part == ".." {
            up += 1;
            if goes_down || up > depth {
                return false;
            }
        } else {
            goes_down = true;
            if part.contains('\0') || (windows && !is_windows_name(part)) {
                return false;
            }
        }
    }
    true
}

#[cfg(unix)]
fn symlink(target: &str, link: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn symlink(target: &str, link: &Path) -> io::Result<()> {
    let target = target.replace('/', "\\");
    // Windows has to know what the target is.
    if link.parent().is_some_and(|p| p.join(&target).is_dir()) {
        std::os::windows::fs::symlink_dir(target, link)
    } else {
        std::os::windows::fs::symlink_file(target, link)
    }
}

#[cfg(not(any(unix, windows)))]
fn symlink(_: &str, _: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

fn already_exists(path: &Path) -> Error {
    Error::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("{} already exists", path.display()),
    ))
}

impl Extractor {
    fn skip(&mut self, entry: &Entry, reason: SkipReason) {
        self.report.skipped.push((entry.path.clone(), reason));
    }

    fn path(&self, parts: &[String]) -> PathBuf {
        let mut path = self.folder.clone();
        path.extend(parts);
        path
    }

    /// Makes a folder and those above it. Returns false if one of them is a link.
    fn make_folder(&mut self, parts: &[String]) -> Result<bool> {
        for n in 1..=parts.len() {
            if self.folders.contains(&parts[..n]) {
                continue;
            }
            let path = self.path(&parts[..n]);
            match fs::symlink_metadata(&path) {
                Ok(m) if m.is_dir() => {}
                Ok(m) if m.is_symlink() => return Ok(false),
                Ok(_) => return Err(already_exists(&path)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir(&path)?,
                Err(e) => return Err(e.into()),
            }
            self.folders.insert(parts[..n].to_vec());
        }
        Ok(true)
    }

    /// Makes sure that nothing is at a path, if what is there may be replaced.
    fn make_room(&mut self, parts: &[String]) -> Result<PathBuf> {
        let path = self.path(parts);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(path),
            Err(e) => Err(e.into()),
            Ok(m) if !m.is_dir() && (self.overwrite || self.written.contains(parts)) => {
                fs::remove_file(&path)?;
                Ok(path)
            }
            Ok(_) => Err(already_exists(&path)),
        }
    }

    fn entry(&mut self, entry: &Entry, walk: &mut Walk) -> Result<()> {
        let Some(parts) = parts(&entry.path, cfg!(windows)) else {
            self.skip(entry, SkipReason::UnsafePath);
            return Ok(());
        };
        let Some((_, parents)) = parts.split_last() else {
            // This is the folder itself.
            if !entry.is_dir() {
                self.skip(entry, SkipReason::UnsafePath);
            }
            return Ok(());
        };
        let made = match entry.kind {
            EntryKind::Other => {
                self.skip(entry, SkipReason::NotAFile);
                return Ok(());
            }
            EntryKind::Directory => self.make_folder(&parts)?,
            _ => self.make_folder(parents)?,
        };
        if !made {
            self.skip(entry, SkipReason::UnsafePath);
            return Ok(());
        }
        match entry.kind {
            EntryKind::Directory => self.folder_details.push((self.path(&parts), entry.clone())),
            EntryKind::File => {
                self.links.remove(&parts);
                self.file(entry, parts, walk)?;
            }
            _ => {
                let mut entry = entry.clone();
                if entry.link_target.is_none() {
                    // The target is the data.
                    let mut target = Vec::new();
                    walk.take(MAX_TARGET).read_to_end(&mut target)?;
                    entry.link_target = Some(text(&target));
                }
                self.links.insert(parts, (self.link_count, entry));
                self.link_count += 1;
            }
        }
        Ok(())
    }

    fn file(&mut self, entry: &Entry, parts: Vec<String>, data: &mut impl Read) -> Result<()> {
        let path = self.make_room(&parts)?;
        // This fails if something is there, even if it is a link.
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        let result = self.copy(data, &mut file).and_then(|n| {
            set_details(&file, entry)?;
            Ok(n)
        });
        match result {
            Ok(n) => {
                self.report.files += 1;
                self.report.bytes += n;
                self.written.insert(parts);
                Ok(())
            }
            Err(e) => {
                // Do not leave a file that looks as if it was complete.
                drop(file);
                let _ = fs::remove_file(&path);
                Err(e)
            }
        }
    }

    fn copy(&mut self, from: &mut impl Read, to: &mut File) -> Result<u64> {
        let mut total = 0;
        loop {
            let mut n = 0;
            // Fill the buffer, as many small writes would be slow.
            while n < self.buf.len() {
                match from.read(&mut self.buf[n..]) {
                    Ok(0) => {
                        to.write_all(&self.buf[..n])?;
                        return Ok(total + n as u64);
                    }
                    Ok(got) => n += got,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e.into()),
                }
            }
            to.write_all(&self.buf)?;
            total += n as u64;
        }
    }

    fn finish(mut self) -> Result<ExtractReport> {
        let mut links: Vec<_> = std::mem::take(&mut self.links).into_iter().collect();
        // First copies, then links, and then other names, which links can have too.
        let order = |k| match k {
            EntryKind::Copy => 0,
            EntryKind::Symlink => 1,
            _ => 2,
        };
        links.sort_by_key(|(_, (n, e))| (order(e.kind), *n));
        for (parts, (_, entry)) in links {
            self.link(parts, &entry)?;
        }
        // Folders inside of others come later, and have to be done first.
        self.folder_details.sort_by(|a, b| b.0.cmp(&a.0));
        for (path, entry) in &self.folder_details {
            // Not all systems can open a folder.
            if let Ok(f) = File::open(path) {
                set_details(&f, entry)?;
            }
        }
        Ok(self.report)
    }

    fn link(&mut self, parts: Vec<String>, entry: &Entry) -> Result<()> {
        let target = entry.link_target.as_deref().unwrap_or_default();
        // A folder can be there by now, because other entries are in it.
        if self.folders.contains(&parts) || !self.make_folder(&parts[..parts.len() - 1])? {
            self.skip(entry, SkipReason::UnsafePath);
            return Ok(());
        }
        if entry.kind == EntryKind::Symlink {
            if !is_safe_target(target, parts.len() - 1, cfg!(windows)) {
                self.skip(entry, SkipReason::UnsafeLink);
                return Ok(());
            }
            let path = self.make_room(&parts)?;
            symlink(target, &path)?;
            self.written.insert(parts);
            return Ok(());
        }
        // Only files that were just written can get another name.
        let from = self::parts(target, cfg!(windows)).filter(|t| self.written.contains(t));
        let Some(from) = from.filter(|t| *t != parts) else {
            self.skip(entry, SkipReason::MissingTarget);
            return Ok(());
        };
        let from = self.path(&from);
        if entry.kind == EntryKind::Copy {
            return self.file(entry, parts, &mut File::open(from)?);
        }
        let path = self.make_room(&parts)?;
        fs::hard_link(from, path)?;
        self.written.insert(parts);
        self.report.files += 1;
        Ok(())
    }
}

/// Sets the time and the permissions.
fn set_details(file: &File, entry: &Entry) -> Result<()> {
    if let Some(t) = entry.modified {
        // Some file systems cannot have every time, which is no reason to stop.
        let _ = file.set_times(FileTimes::new().set_modified(t));
    }
    #[cfg(unix)]
    if let Some(mode) = entry.mode {
        use std::os::unix::fs::PermissionsExt;
        // Without the bits that would run a program as another user.
        file.set_permissions(fs::Permissions::from_mode(mode & 0o777))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        let ok = |p, w| parts(p, w).map(|p| p.join("|"));
        assert_eq!(ok("a/./b//c", false).as_deref(), Some("a|b|c"));
        assert_eq!(ok("/etc/x", false).as_deref(), Some("etc|x"));
        for p in ["..", "a/../../b", "a/..", "a\0b"] {
            assert_eq!(ok(p, false), None);
        }
        for p in [
            "C:/x", "a\\..\\b", "x:stream", "nul", "Con.txt", "a. ", "COM1", "lpt².x",
        ] {
            assert!(ok(p, false).is_some());
            assert_eq!(ok(p, true), None, "{p}");
        }
        assert!(ok("Moonforge/com.txt", true).is_some());
    }

    #[test]
    fn targets() {
        for (t, depth, safe) in [
            ("b", 0, true),
            ("../b", 1, true),
            ("../b", 0, false),
            ("../../b", 1, false),
            (".././b/c", 1, true),
            ("a/../b", 5, false),
            ("/b", 3, false),
            ("", 0, false),
        ] {
            assert_eq!(is_safe_target(t, depth, false), safe, "{t}");
        }
        assert!(!is_safe_target("C:\\x", 3, true));
    }
}
