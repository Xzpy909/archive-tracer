//! Archives that try to write outside of the folder, or to use up all space.

use archive_tracer::{Archive, Error, ExtractOptions, FileOptions, Limits, SkipReason, ZipWriter};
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

    fn open(mut self) -> Archive {
        self.0.extend([0; 1024]);
        Archive::from_reader(Cursor::new(self.0), Limits::default()).unwrap()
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

/// The holes of a sparse file count, though they are not in the archive.
#[test]
fn enormous_holes() {
    let mut pax = Vec::new();
    for (k, v) in [
        ("GNU.sparse.size", "9000000000000"),
        ("GNU.sparse.map", "0,1"),
    ] {
        let line = format!(" {k}={v}\n");
        write!(pax, "{}{line}", line.len() + 2).unwrap();
    }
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
