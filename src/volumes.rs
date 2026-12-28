//! Finds all files of an archive that is split, and reads them as if they were one.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// How the files of a split archive are named.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Naming {
    /// `album.7z.001`, and also `album.part1.rar`: the text before and after the number, and how
    /// many digits it has at least.
    Numbers(String, usize, String),
    /// `album.rar`, `album.r00`, and after `album.r99` comes `album.s00`. This is all before the
    /// ending, and the first letter of the ending.
    OldRar(String, char),
    /// `album.z01`, and `album.zip` is the last one.
    Zip(String, char),
}

fn is_program(ending: &str) -> bool {
    ending.eq_ignore_ascii_case("exe") || ending.eq_ignore_ascii_case("sfx")
}

impl Naming {
    /// Also returns the number of the file, counted from 0. For `album.zip` that is None.
    fn of(name: &str) -> Option<(Self, Option<usize>)> {
        let (start, ending) = name.rsplit_once('.')?;
        let is_number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        // The first number is 1.
        let index = |s: &str| s.parse::<usize>().ok()?.checked_sub(1);
        if is_number(ending) && ending.len() >= 3 {
            let naming = Naming::Numbers(format!("{start}."), ending.len(), String::new());
            return Some((naming, Some(index(ending)?)));
        }
        let first = ending.chars().next()?;
        let is_upper = first.is_ascii_uppercase();
        let letter = |c: char| if is_upper { c.to_ascii_uppercase() } else { c };
        // The first one can be a program that unpacks the archive.
        let is_program = is_program(ending);
        if ending.eq_ignore_ascii_case("rar") || is_program {
            let ending = if is_program { "rar" } else { ending };
            let text = start.trim_end_matches(|c: char| c.is_ascii_digit());
            let digits = &start[text.len()..];
            let end = text.len().checked_sub(5);
            let is_part = end
                .and_then(|e| text.get(e..))
                .is_some_and(|t| t.eq_ignore_ascii_case(".part"));
            if is_part && !digits.is_empty() {
                let naming = Naming::Numbers(text.into(), digits.len(), format!(".{ending}"));
                return Some((naming, Some(index(digits)?)));
            }
            let r = if is_program { 'r' } else { letter('r') };
            return Some((Naming::OldRar(start.into(), r), Some(0)));
        }
        if ending.eq_ignore_ascii_case("zip") {
            return Some((Naming::Zip(start.into(), letter('z')), None));
        }
        let digits = &ending[first.len_utf8()..];
        if !is_number(digits) || digits.len() < 2 {
            return None;
        }
        // After `r99` comes `s00`, and so on. This leaves out the last letter, which ZIP uses.
        let hundreds = (first.to_ascii_lowercase() as usize).checked_sub('r' as usize);
        match first.to_ascii_lowercase() {
            'z' => Some((Naming::Zip(start.into(), first), Some(index(digits)?))),
            'r'..='y' if digits.len() == 2 => {
                let number = hundreds? * 100 + digits.parse::<usize>().ok()? + 1;
                Some((Naming::OldRar(start.into(), letter('r')), Some(number)))
            }
            _ => None,
        }
    }

    fn name(&self, index: usize) -> String {
        match self {
            Naming::Numbers(before, digits, after) => {
                format!("{before}{:0digits$}{after}", index + 1)
            }
            Naming::OldRar(start, r) => match index.checked_sub(1) {
                None if r.is_ascii_uppercase() => format!("{start}.RAR"),
                None => format!("{start}.rar"),
                Some(i) => {
                    let letter = (*r as u8).saturating_add((i / 100).min(100) as u8) as char;
                    format!("{start}.{letter}{:02}", i % 100)
                }
            },
            Naming::Zip(start, z) => format!("{start}.{z}{:02}", index + 1),
        }
    }
}

/// The files of an archive.
pub(crate) struct Volumes {
    pub(crate) paths: Vec<PathBuf>,
    /// The name of a file to look for, if the archive turns out not to be complete.
    pub(crate) missing: Option<String>,
    /// Whether the archive was cut into pieces that only make sense together. In other formats,
    /// each file has its own headers.
    pub(crate) is_cut: bool,
    /// Whether the first file is missing.
    pub(crate) has_no_start: bool,
    /// The name of the archive.
    pub(crate) name: String,
}

/// Why there is no archive to open.
pub(crate) enum Missing {
    File(String),
    Io(io::Error),
}

impl Volumes {
    fn one(path: &Path) -> Self {
        let name = path.file_name().filter(|n| !n.is_empty());
        Volumes {
            paths: vec![path.to_owned()],
            missing: None,
            is_cut: false,
            has_no_start: false,
            name: name.map_or("data".into(), |n| n.to_string_lossy().into_owned()),
        }
    }

    /// Finds the other files that belong to this one. `zip_count` says how many files there are,
    /// from the one of a ZIP archive that ends in `.zip`.
    pub(crate) fn find(
        path: &Path,
        zip_count: impl FnOnce(File) -> io::Result<usize>,
    ) -> Result<Self, Missing> {
        let mut this = Self::one(path);
        let name = path.file_name().and_then(|n| n.to_str());
        let Some((naming, index)) = name.and_then(Naming::of) else {
            return Ok(this);
        };
        let mut first_path = path.with_file_name(naming.name(0));
        if index == Some(0) {
            first_path = path.to_owned();
        } else if naming.name(0).to_ascii_lowercase().ends_with(".rar") && !first_path.is_file() {
            let programs = ["exe", "sfx"].map(|e| first_path.with_extension(e));
            first_path = programs
                .into_iter()
                .find(|p| p.is_file())
                .unwrap_or(first_path);
        }
        let at = |i: usize| match i {
            0 => first_path.clone(),
            _ => path.with_file_name(naming.name(i)),
        };
        if let Naming::Zip(start, z) = &naming {
            let mut last = path.to_owned();
            if index.is_some() {
                let ending = if z.is_ascii_uppercase() { "ZIP" } else { "zip" };
                let name = format!("{start}.{ending}");
                last = path.with_file_name(&name);
                if !last.is_file() {
                    // Other programs could use such names, too.
                    let mut magic = [0; 2];
                    let file = File::open(path).and_then(|mut f| f.read_exact(&mut magic));
                    return match file {
                        Ok(()) if magic == *b"PK" => Err(Missing::File(name)),
                        _ => Ok(this),
                    };
                }
                this = Self::one(&last);
            }
            let count = File::open(&last).and_then(zip_count).map_err(Missing::Io)?;
            if count > 1 {
                this.paths.clear();
                for i in 0..count - 1 {
                    // The count can be wrong, and enormous, so this stops at the first one.
                    if !at(i).is_file() {
                        return Err(Missing::File(naming.name(i)));
                    }
                    this.paths.push(at(i));
                }
                this.paths.push(last);
            }
            return Ok(this);
        }

        let index = index.unwrap_or(0);
        if !path.is_file() {
            // The error for this comes when it is opened.
            return Ok(this);
        }
        let first = (0..index).rev().take_while(|i| at(*i).is_file()).last();
        let first = first.unwrap_or(index);
        let end = (index + 1..)
            .find(|i| !at(*i).is_file())
            .unwrap_or(index + 1);
        this.has_no_start = first > 0;
        this.missing = Some(naming.name(if first > 0 { 0 } else { end }));
        if let Naming::Numbers(before, _, after) = &naming
            && after.is_empty()
        {
            this.is_cut = true;
            this.name = before.trim_end_matches('.').to_owned();
            if first > 0 {
                // The files that are there do not make sense together, but this one may alone.
                return Ok(this);
            }
        }
        this.paths = (first..end).map(at).collect();
        Ok(this)
    }
}

/// Files behind each other. Only one of them is open at a time, as there can be hundreds.
pub(crate) struct Joined {
    /// The path of each file, and where it ends.
    files: Vec<(PathBuf, u64)>,
    pos: u64,
    open: Option<(usize, File)>,
}

impl Joined {
    /// Also returns where each file starts.
    pub(crate) fn new(paths: &[PathBuf]) -> io::Result<(Self, Vec<u64>)> {
        let mut starts = Vec::new();
        let mut files = Vec::new();
        let mut end = 0u64;
        for p in paths {
            starts.push(end);
            // The size in the metadata could be that of a link.
            end = end.saturating_add(File::open(p)?.seek(SeekFrom::End(0))?);
            files.push((p.clone(), end));
        }
        let joined = Joined {
            files,
            pos: 0,
            open: None,
        };
        Ok((joined, starts))
    }
}

impl Read for Joined {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let i = self.files.partition_point(|f| f.1 <= self.pos);
        let Some((path, end)) = self.files.get(i) else {
            return Ok(0);
        };
        let start = i.checked_sub(1).map_or(0, |i| self.files[i].1);
        let file = match &mut self.open {
            Some((number, file)) if *number == i => file,
            open => &mut open.insert((i, File::open(path)?)).1,
        };
        file.seek(SeekFrom::Start(self.pos - start))?;
        let max = usize::try_from(end - self.pos).unwrap_or(usize::MAX);
        let max = max.min(out.len());
        let n = file.read(&mut out[..max])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Joined {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let len = self.files.last().map_or(0, |f| f.1);
        let pos = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(n) => len.checked_add_signed(n),
            SeekFrom::Current(n) => self.pos.checked_add_signed(n),
        };
        self.pos = pos.ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for (name, index, others) in [
            ("a.7z.001", Some(0), [(1, "a.7z.002"), (999, "a.7z.1000")]),
            (
                "a.part09.rar",
                Some(8),
                [(9, "a.part10.rar"), (99, "a.part100.rar")],
            ),
            (
                "a.Part1.RAR",
                Some(0),
                [(1, "a.Part2.RAR"), (9, "a.Part10.RAR")],
            ),
            ("a.rar", Some(0), [(1, "a.r00"), (101, "a.s00")]),
            ("a.s01", Some(102), [(0, "a.rar"), (100, "a.r99")]),
            ("a.R00", Some(1), [(0, "a.RAR"), (2, "a.R01")]),
            ("a.zip", None, [(0, "a.z01"), (99, "a.z100")]),
            ("a.b.z02", Some(1), [(0, "a.b.z01"), (9, "a.b.z10")]),
        ] {
            let (naming, i) = Naming::of(name).unwrap();
            assert_eq!(i, index, "{name}");
            for (i, other) in others {
                assert_eq!(naming.name(i), other);
            }
        }
        for name in [
            "a", "a.7z", "a.01", "a.000", "a.r1", "a.rab", "a.q01", "a.čaj", "1.part",
        ] {
            assert_eq!(Naming::of(name), None, "{name}");
        }
    }
}
