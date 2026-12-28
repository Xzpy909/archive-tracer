use std::time::{Duration, SystemTime};

/// What an [`Entry`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EntryKind {
    /// A file with data.
    File,
    /// A folder. Archives do not always have entries for the folders that their files are in.
    Directory,
    /// A link to a path, relative to the folder of the link.
    Symlink,
    /// Another name for a file that comes earlier in the archive.
    HardLink,
    /// The same data as a file that comes earlier in the archive.
    Copy,
    /// Something without data that is neither, such as a device.
    Other,
}

/// A file or something else in an archive, without its data.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Entry {
    /// The path as the archive has it, with `/` between its parts.
    ///
    /// Do not use this for a path on a disk without checking it: it could contain `..`, for
    /// example. [`Archive::extract`](crate::Archive::extract) takes care of that.
    pub path: String,
    /// What this is.
    pub kind: EntryKind,
    /// The size of the unpacked data. Files that contain only packed data do not always say it.
    pub size: Option<u64>,
    /// The size of the packed data, if this entry has data of its own. In a solid archive,
    /// several entries share it.
    pub packed_size: Option<u64>,
    /// When the file was modified.
    ///
    /// If [`local_time`](Self::local_time) is set, this is not exact.
    pub modified: Option<SystemTime>,
    /// When the file was made, if the archive has that.
    pub created: Option<SystemTime>,
    /// Whether the archive has the local time of the computer that made it, but not the time zone.
    /// Such times are given as if they were in UTC, until
    /// [`Archive::set_local_time`](crate::Archive::set_local_time) corrects them.
    pub local_time: bool,
    /// The permissions as in Unix, with the bits `0o7777`.
    pub mode: Option<u32>,
    /// Whether Windows hides it.
    pub hidden: bool,
    /// Whether Windows protects it from changes.
    pub read_only: bool,
    /// Where a link points to, or which file is copied, if the archive has this apart from the data. Otherwise the data of
    /// the link is the target.
    pub link_target: Option<String>,
    /// Whether the data is encrypted, and needs a password.
    pub encrypted: bool,
}

impl Entry {
    pub(crate) fn new(path: String, kind: EntryKind) -> Self {
        Entry {
            path,
            kind,
            size: Some(0),
            packed_size: None,
            modified: None,
            created: None,
            local_time: false,
            mode: None,
            hidden: false,
            read_only: false,
            link_target: None,
            encrypted: false,
        }
    }

    /// How much memory this needs in a list.
    pub(crate) fn memory(&self) -> u64 {
        let link = self.link_target.as_ref().map_or(0, String::len);
        (size_of::<Self>() + self.path.len() + link) as u64
    }

    /// Whether this is a folder.
    pub fn is_dir(&self) -> bool {
        self.kind == EntryKind::Directory
    }

    /// Whether this is a file.
    pub fn is_file(&self) -> bool {
        self.kind == EntryKind::File
    }

    /// Sets what Windows calls attributes.
    pub(crate) fn set_attributes(&mut self, attributes: u32) {
        self.read_only = attributes & 1 != 0;
        self.hidden = attributes & 2 != 0;
    }

    /// Makes the times exact, if they are not.
    pub(crate) fn correct_times(&mut self, to_utc: &dyn Fn(SystemTime) -> SystemTime) {
        if self.local_time {
            self.modified = self.modified.map(to_utc);
            self.created = self.created.map(to_utc);
            self.local_time = false;
        }
    }

    /// Sets the kind and the permissions from a Unix mode with the kind in its upper bits.
    pub(crate) fn set_unix_mode(&mut self, mode: u32) {
        self.mode = Some(mode & 0o7777);
        self.kind = match mode & 0o170000 {
            0o040000 => EntryKind::Directory,
            0o120000 => EntryKind::Symlink,
            0 | 0o100000 => self.kind,
            _ => EntryKind::Other,
        };
    }
}

/// The time so many seconds after the start of 1970, or before it.
pub(crate) fn unix_time(seconds: i64, nanos: u32) -> Option<SystemTime> {
    let whole = Duration::from_secs(seconds.unsigned_abs());
    let t = if seconds < 0 {
        SystemTime::UNIX_EPOCH.checked_sub(whole)
    } else {
        SystemTime::UNIX_EPOCH.checked_add(whole)
    };
    t?.checked_add(Duration::from_nanos(nanos as u64))
}

/// A time as in Windows, in steps of 100 ns since 1601.
pub(crate) fn windows_time(t: u64) -> Option<SystemTime> {
    unix_time(
        (t / 10_000_000) as i64 - 11_644_473_600,
        (t % 10_000_000) as u32 * 100,
    )
}

/// Days between the start of 1970 and a date.
fn days(year: i64, month: i64, day: i64) -> i64 {
    // Years start in March here, so that the leap day is the last one.
    let y = if month > 2 { year } else { year - 1 };
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    365 * y + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400) + day_of_year - 719_468
}

/// A time as in MS-DOS, with the date in the upper 16 bits.
pub(crate) fn dos_time(t: u32) -> Option<SystemTime> {
    let field = |shift: u32, bits: u32| (t >> shift & ((1 << bits) - 1)) as i64;
    let (month, day) = (field(21, 4), field(16, 5));
    if !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    let seconds = field(11, 5) * 3600 + field(5, 6) * 60 + field(0, 5) * 2;
    unix_time(days(1980 + field(25, 7), month, day) * 86_400 + seconds, 0)
}

/// The opposite of `dos_time`. Times that it cannot have become the closest one that it can.
pub(crate) fn to_dos_time(t: SystemTime) -> u32 {
    let seconds = match t.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(_) => 0,
    };
    let day_number = seconds / 86_400;
    let mut year = 1970 + day_number / 366;
    while days(year + 1, 1, 1) <= day_number {
        year += 1;
    }
    if year < 1980 {
        return 1 << 21 | 1 << 16;
    }
    if year > 2107 {
        return 0xFF9F_BF7D;
    }
    let mut month = 1;
    while month < 12 && days(year, month + 1, 1) <= day_number {
        month += 1;
    }
    let day = day_number - days(year, month, 1) + 1;
    let s = seconds % 86_400;
    let date = (year - 1980) << 9 | month << 5 | day;
    let time = (s / 3600) << 11 | (s / 60 % 60) << 5 | (s % 60 / 2);
    (date << 16 | time) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert_eq!(days(1970, 1, 1), 0);
        assert_eq!(days(2000, 3, 1), 11_017);
        assert_eq!(
            windows_time(116_444_736_000_000_000),
            Some(SystemTime::UNIX_EPOCH)
        );
        // 2024-02-29 23:59:58
        let t = unix_time(1_709_251_198, 0).unwrap();
        assert_eq!(dos_time(to_dos_time(t)), Some(t));
        for i in 0..5000 {
            let t = unix_time(400_000_000 + i * 700_002, 0).unwrap();
            assert_eq!(dos_time(to_dos_time(t)), Some(t));
        }
        assert_eq!(dos_time(0), None);
        assert_eq!(
            windows_time(u64::MAX).is_some(),
            windows_time(u64::MAX).is_some()
        );
    }
}
