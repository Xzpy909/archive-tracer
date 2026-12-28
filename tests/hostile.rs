//! Archives that try to write outside of the folder, or to use up all space.

mod common;

use archive_tracer::{
    Archive, Error, ExtractOptions, FileOptions, Limits, SkipReason, Stop, ZipWriter,
};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("archive-tracer-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("out")).unwrap();
        fs::write(path.join("secret"), "untouched").unwrap();
        Folder(path)
    }

    fn out(&self) -> PathBuf {
        self.0.join("out")
    }

    /// Checks that nothing changed outside of `out`.
    fn check(&self) {
        let mut names: Vec<_> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["out", "secret"]);
        assert_eq!(
            fs::read_to_string(self.0.join("secret")).unwrap(),
            "untouched"
        );
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Tar(Vec<u8>);

impl Tar {
    fn add(mut self, kind: u8, path: &str, link: &str, data: &[u8]) -> Self {
        let mut h = [0u8; 512];
        h[..path.len()].copy_from_slice(path.as_bytes());
        h[100..107].copy_from_slice(b"0000644");
        h[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
        h[136..147].copy_from_slice(b"00000000001");
        h[156] = kind;
        h[157..157 + link.len()].copy_from_slice(link.as_bytes());
        h[257..265].copy_from_slice(b"ustar\x0000");
        h[148..156].fill(b' ');
        let sum = h.iter().map(|b| *b as u32).sum::<u32>();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        self.0.extend(h);
        self.0.extend(data);
        self.0.resize(self.0.len().next_multiple_of(512), 0);
        self
    }

    fn file(self, path: &str, data: &str) -> Self {
        self.add(b'0', path, "", data.as_bytes())
    }

    fn symlink(self, path: &str, target: &str) -> Self {
        self.add(b'2', path, target, b"")
    }

    fn hard_link(self, path: &str, target: &str) -> Self {
        self.add(b'1', path, target, b"")
    }

    fn open(self) -> Archive {
        self.open_with(Limits::default())
    }

    fn open_with(mut self, limits: Limits) -> Archive {
        self.0.extend([0; 1024]);
        Archive::from_reader(Cursor::new(self.0), limits).unwrap()
    }

    fn extract(self, to: &Path) -> archive_tracer::Result<Vec<(String, SkipReason)>> {
        self.open()
            .extract(to, &ExtractOptions::default())
            .map(|r| r.skipped)
    }
}

fn skipped(all: &[(&str, SkipReason)]) -> Vec<(String, SkipReason)> {
    all.iter().map(|(p, r)| (p.to_string(), *r)).collect()
}

#[test]
fn names_that_lead_out() {
    let f = Folder::new("names");
    let result = Tar::default()
        .file("../secret", "changed")
        .file("a/../../secret", "changed")
        .file("a/b", "fine")
        .file("/etc/calypso", "from the root")
        .add(b'5', "../new", "", b"")
        .add(b'3', "device", "", b"")
        .extract(&f.out())
        .unwrap();
    f.check();
    use SkipReason::*;
    let expected = [
        ("../secret", UnsafePath),
        ("a/../../secret", UnsafePath),
        ("../new", UnsafePath),
        ("device", NotAFile),
    ];
    assert_eq!(result, skipped(&expected));
    assert_eq!(fs::read_to_string(f.out().join("a/b")).unwrap(), "fine");
    assert_eq!(
        fs::read_to_string(f.out().join("etc/calypso")).unwrap(),
        "from the root"
    );
}

#[test]
#[cfg(unix)]
fn links_that_lead_out() {
    let f = Folder::new("links");
    let result = Tar::default()
        .symlink("up", "..")
        .symlink("root", "/")
        .symlink("a/up", "../..")
        .symlink("a/fine", "../b/file")
        .symlink("tricky", "a/fine/../../..")
        .file("b/file", "data")
        .hard_link("b/other", "b/file")
        .hard_link("secret", "../secret")
        .hard_link("c", "missing")
        .extract(&f.out())
        .unwrap();
    f.check();
    use SkipReason::*;
    let expected = [
        ("up", UnsafeLink),
        ("root", UnsafeLink),
        ("a/up", UnsafeLink),
        ("tricky", UnsafeLink),
        ("secret", MissingTarget),
        ("c", MissingTarget),
    ];
    assert_eq!(result, skipped(&expected));
    assert_eq!(fs::read_to_string(f.out().join("a/fine")).unwrap(), "data");
    assert_eq!(fs::read_to_string(f.out().join("b/other")).unwrap(), "data");
}

/// A link inside of the archive must not be followed for files that come after it.
#[test]
#[cfg(unix)]
fn files_behind_links() {
    let f = Folder::new("behind");
    // Here `a` ends up as a folder, so there is no place for the link.
    let result = Tar::default()
        .symlink("a", "b")
        .file("a/x", "data")
        .extract(&f.out())
        .unwrap();
    assert_eq!(result, skipped(&[("a", SkipReason::UnsafePath)]));
    assert!(f.out().join("a/x").is_file() && !f.out().join("b").exists());

    // Links that were there before are not followed either, even if they may be replaced.
    std::os::unix::fs::symlink("..", f.out().join("up")).unwrap();
    std::os::unix::fs::symlink("../secret", f.out().join("file")).unwrap();
    let tar = || {
        Tar::default()
            .file("up/secret", "changed")
            .file("file", "changed")
            .open()
    };
    assert!(matches!(
        tar().extract(f.out(), &ExtractOptions::default()),
        Err(Error::Io(_))
    ));
    f.check();
    let report = tar()
        .extract(f.out(), &ExtractOptions::default().overwrite(true))
        .unwrap();
    assert_eq!(
        report.skipped,
        skipped(&[("up/secret", SkipReason::UnsafePath)])
    );
    f.check();
    assert!(!f.out().join("file").is_symlink());
}

/// The last one counts if a path comes twice, as when files were added to a tar archive again.
#[test]
fn same_path_twice() {
    let f = Folder::new("twice");
    let tar = Tar::default()
        .file("a", "old")
        .hard_link("b", "a")
        .file("b", "file")
        .file("a", "new");
    assert_eq!(tar.extract(&f.out()).unwrap(), []);
    assert_eq!(fs::read_to_string(f.out().join("a")).unwrap(), "new");
    assert_eq!(fs::read_to_string(f.out().join("b")).unwrap(), "file");
}

#[test]
fn enormous_files() {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
    for i in 0..3 {
        zip.add_file(
            &format!("{i}"),
            &FileOptions::default(),
            std::io::repeat(0).take(10_000_000),
        )
        .unwrap();
    }
    let zip = zip.finish().unwrap().into_inner();
    let extract = |change: fn(&mut Limits)| {
        let mut limits = Limits::default();
        change(&mut limits);
        let archive = Archive::from_reader(Cursor::new(zip.clone()), limits).unwrap();
        let f = Folder::new(&format!("bomb{:p}", change));
        let result = archive
            .extract(f.out(), &ExtractOptions::default())
            .map(|r| r.bytes);
        (result, fs::read_dir(f.out()).unwrap().count())
    };
    assert!(matches!(extract(|_| {}), (Ok(30_000_000), 3)));
    // The files before the limit stay, but the one that is not complete does not.
    assert!(matches!(
        extract(|l| l.max_size = Some(25_000_000)),
        (Err(Error::LimitExceeded(_)), 2)
    ));
    let by_ratio = |l: &mut Limits| {
        l.free_size = 1000;
        l.max_ratio = Some(10);
    };
    assert!(matches!(
        extract(by_ratio),
        (Err(Error::LimitExceeded(_)), 0)
    ));
}

fn pax(records: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (key, value) in records {
        // The length counts itself.
        let rest = key.len() + value.len() + 3;
        let mut len = rest + 1;
        while len != rest + len.to_string().len() {
            len += 1;
        }
        writeln!(out, "{len} {key}={value}").unwrap();
    }
    out
}

/// One header can give a name to all entries, which must not use up the memory.
#[test]
fn long_names_for_all() {
    let tar = |len: usize, count| {
        let mut tar = Tar::default().add(b'g', "pax", "", &pax(&[("path", &"x".repeat(len))]));
        for _ in 0..count {
            tar = tar.file("a", "");
        }
        let mut limits = Limits::default();
        limits.max_list_memory = 1 << 26;
        tar.open_with(limits)
    };
    assert_eq!(tar(60_000, 100).entries().unwrap().len(), 100);
    for mut archive in [tar(60_000, 3000), tar(70_000, 1)] {
        assert!(matches!(archive.entries(), Err(Error::LimitExceeded(_))));
    }
}

/// A list that says it has more files than there is memory for.
#[test]
fn enormous_lists() {
    fn crc(data: &[u8]) -> u32 {
        !data.iter().fold(!0u32, |c, b| {
            (0..8).fold(c ^ *b as u32, |c, _| {
                (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg())
            })
        })
    }
    let number = |n: usize| [&[0xFF][..], &(n as u64).to_le_bytes()].concat();
    const SIZE: usize = 20_000_000;
    // Only this many zeros, each of which could be a file.
    let mut list = [&[1, 5][..], &number(SIZE)].concat();
    list.resize(list.len() + SIZE, 0);
    let mut start = Vec::new();
    start.extend(0u64.to_le_bytes());
    start.extend((list.len() as u64).to_le_bytes());
    start.extend(crc(&list).to_le_bytes());
    let mut file = b"7z\xBC\xAF\x27\x1C\0\x04".to_vec();
    file.extend(crc(&start).to_le_bytes());
    file.extend(start);
    file.extend(list);
    let mut limits = Limits::default();
    limits.max_list_memory = 1 << 28;
    let result = Archive::from_reader(Cursor::new(file), limits);
    assert!(matches!(result.err(), Some(Error::LimitExceeded(_))));

    // The other formats count too.
    for name in [
        "info-zip.zip",
        "rar4.rar",
        "rar5.rar",
        "lzma2.7z",
        "gnu.tar",
    ] {
        let mut limits = Limits::default();
        limits.max_list_memory = 500;
        let archive = Archive::open_with(common::data(name), limits);
        let result = archive.and_then(|mut a| a.entries().map(<[_]>::len));
        assert!(matches!(result, Err(Error::LimitExceeded(_))), "{name}");
    }
}

/// Stopping also works while the way to an entry is unpacked.
#[test]
fn stop() {
    let stop = Stop::default();
    stop.stop();
    let f = Folder::new("stop");
    let archive = Archive::open(common::data("pax.tar.xz")).unwrap();
    let options = ExtractOptions::default().stop(stop);
    let report = archive.extract(f.out(), &options).unwrap();
    assert!(report.stopped);
    assert_eq!(report.files, 0);
}

/// What can be unpacked comes out of a damaged or cut off archive.
#[test]
fn the_rest_of_a_damaged_archive() {
    let options = ExtractOptions::default().keep_going(true);
    let mut zip = fs::read(common::data("info-zip.zip")).unwrap();
    let at = zip.windows(11).position(|w| w == b"calypso.txt").unwrap();
    zip[at + 2000] ^= 0xFF;
    let f = Folder::new("damaged");
    let archive = Archive::from_reader(Cursor::new(zip), Limits::default()).unwrap();
    let report = archive.extract(f.out(), &options).unwrap();
    assert_eq!(report.failed.len(), 1);
    assert_eq!(report.failed[0].0, "Moonforge/calypso.txt");
    assert_eq!(report.files, common::files().len() as u64 - 1);

    let mut tar = Tar::default().file("a", "1").file("b", "2").0;
    tar.truncate(1536);
    let f = Folder::new("cut");
    let archive = Archive::from_reader(Cursor::new(tar), Limits::default()).unwrap();
    let report = archive.extract(f.out(), &options).unwrap();
    assert_eq!((report.files, report.failed.len()), (1, 1));
}

/// The holes of a sparse file count, though they are not in the archive.
#[test]
fn enormous_holes() {
    let pax = pax(&[
        ("GNU.sparse.size", "9000000000000"),
        ("GNU.sparse.map", "0,1"),
    ]);
    let archive = Tar::default()
        .add(b'x', "pax", "", &pax)
        .file("holes", "1")
        .open();
    let mut walk = archive.walk().unwrap();
    assert_eq!(
        walk.next_entry().unwrap().unwrap().size,
        Some(9_000_000_000_000)
    );
    let error = std::io::copy(&mut walk, &mut std::io::sink()).unwrap_err();
    assert!(matches!(Error::from(error), Error::LimitExceeded(_)));
}
