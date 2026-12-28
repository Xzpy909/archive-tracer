//! Archives that are split into several files.

mod common;

use archive_tracer::{Archive, Error, FileOptions, Format, OpenOptions, ZipWriter};
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let name = format!("archive-tracer-volumes-{name}-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Folder(path)
    }

    /// Cuts an archive into pieces, as many programs do. Returns how many there are.
    fn cut(&self, archive: &str, size: usize) -> usize {
        let file = fs::read(common::data(archive)).unwrap();
        for (i, piece) in file.chunks(size).enumerate() {
            fs::write(self.0.join(format!("{archive}.{:03}", i + 1)), piece).unwrap();
        }
        file.len().div_ceil(size)
    }

    fn open(&self, name: &str) -> archive_tracer::Result<Archive> {
        open(&self.0.join(name))
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open(path: &Path) -> archive_tracer::Result<Archive> {
    Archive::open_with(path, OpenOptions::default().password(common::password("")))
}

/// Compares everything with the files that all archives contain.
fn check(archive: &mut Archive) {
    let mut left = common::files();
    let entries = archive.entries().unwrap().to_vec();
    let mut walk = archive.walk().unwrap();
    for e in &entries {
        assert_eq!(walk.next_entry().unwrap(), Some(e));
        let mut data = Vec::new();
        walk.read_to_end(&mut data).unwrap();
        if e.is_file() {
            let i = left.iter().position(|f| f.0 == e.path).unwrap();
            assert!(left.swap_remove(i).1 == data, "{}", e.path);
        }
    }
    assert!(walk.next_entry().unwrap().is_none());
    assert!(left.is_empty());
}

/// The name of the file that is missing.
fn missing<T>(result: archive_tracer::Result<T>) -> Option<String> {
    match result.err() {
        Some(Error::MissingVolume(name)) => name,
        e => panic!("{e:?}"),
    }
}

#[test]
fn pieces() {
    let f = Folder::new("pieces");
    for name in [
        "lzma2.7z",
        "info-zip.zip",
        "ustar.tar.gz",
        "encrypted-list.7z",
    ] {
        let count = f.cut(name, 5000);
        // Any of them will do.
        for n in [1, 2, count] {
            let mut archive = f.open(&format!("{name}.{n:03}")).unwrap();
            assert_eq!(archive.volumes().len(), count);
            assert!(archive.volumes()[0].ends_with(format!("{name}.001")));
            check(&mut archive);
        }
    }
    // The name of the archive is the one without the number.
    f.cut("unnamed.7z", 50);
    let mut archive = f.open("unnamed.7z.001").unwrap();
    assert_eq!(archive.entries().unwrap()[0].path, "unnamed");
}

#[test]
fn missing_pieces() {
    let f = Folder::new("missing");
    for name in ["lzma2.7z", "info-zip.zip", "pax.tar.xz"] {
        f.cut(name, 5000);
        fs::remove_file(f.0.join(format!("{name}.003"))).unwrap();
        let result = f.open(&format!("{name}.001"));
        let result = result.and_then(|mut a| a.entries().map(drop));
        assert_eq!(missing(result), Some(format!("{name}.003")));
    }
    // This needs the first one to find out what it is.
    fs::remove_file(f.0.join("lzma2.7z.001")).unwrap();
    assert_eq!(missing(f.open("lzma2.7z.002")), Some("lzma2.7z.001".into()));
    // A single piece can also be a whole archive.
    fs::copy(common::data("lzma.7z"), f.0.join("backup.007")).unwrap();
    check(&mut f.open("backup.007").unwrap());
}

#[test]
fn rar() {
    let split = |name: &str| common::data("split").join(name);
    for name in ["rar4.rar", "rar4.r01", "rar5.part01.rar", "rar5.part03.rar"] {
        let mut archive = open(&split(name)).unwrap();
        assert_eq!(archive.format(), Format::Rar);
        assert_eq!(archive.volumes().len(), 3);
        check(&mut archive);
    }
    // One file alone only has some of the entries.
    let one = fs::File::open(split("rar4.rar")).unwrap();
    let mut archive = Archive::from_reader(one, OpenOptions::default()).unwrap();
    assert_eq!(missing(archive.entries()), None);
    assert!(!archive.known_entries().unwrap().is_empty());
}

/// The first file can be a program that unpacks all of them.
#[test]
fn rar_with_a_program() {
    let f = Folder::new("program");
    for (first, program, others) in [
        ("rar4.rar", "rar4.exe", ["rar4.r00", "rar4.r01"]),
        (
            "rar5.part01.rar",
            "rar5.part01.exe",
            ["rar5.part02.rar", "rar5.part03.rar"],
        ),
    ] {
        let split = |name: &str| fs::read(common::data("split").join(name)).unwrap();
        fs::write(
            f.0.join(program),
            [&b"MZ"[..], &[0; 5000], &split(first)].concat(),
        )
        .unwrap();
        for o in others {
            fs::write(f.0.join(o), split(o)).unwrap();
        }
        for name in [program, others[0], others[1]] {
            let mut archive = f.open(name).unwrap();
            assert_eq!(archive.volumes().len(), 3, "{name}");
            check(&mut archive);
        }
    }
}

#[test]
fn missing_rar() {
    for (name, lost) in [
        ("rar5.part01.rar", "rar5.part02.rar"),
        ("rar5.part03.rar", "rar5.part01.rar"),
    ] {
        let f = Folder::new(name);
        fs::copy(common::data("split").join(name), f.0.join(name)).unwrap();
        let mut archive = f.open(name).unwrap();
        assert_eq!(missing(archive.entries()), Some(lost.into()));
        let count = archive.known_entries().unwrap().len();
        // One goes on in another file.
        let read = |i| {
            let mut walk = archive.read_entry(i).unwrap();
            walk.read_to_end(&mut Vec::new()).map_err(Error::from)
        };
        let mut failed: Vec<_> = (0..count).map(read).filter(|r| r.is_err()).collect();
        assert_eq!(failed.len(), 1);
        assert_eq!(missing(failed.remove(0)), Some(lost.into()));
    }
}

/// In a split ZIP archive, all places are in one of the files.
#[test]
fn zip() {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
    let names = ["Moonforge", "Calypso"];
    for name in names {
        let data = name.repeat(1000);
        zip.add_file(name, &FileOptions::default(), data.as_bytes())
            .unwrap();
    }
    let mut file = zip.finish().unwrap().into_inner();
    let find = |file: &[u8], what: &[u8], n: usize| {
        let places = file.windows(4).enumerate().filter(|(_, w)| *w == what);
        places.map(|(i, _)| i).nth(n).unwrap()
    };
    // The second file starts with the second entry.
    let second = find(&file, b"PK\x03\x04", 1);
    let entry = find(&file, b"PK\x01\x02", 1);
    file[entry + 34] = 1;
    file[entry + 42..entry + 46].fill(0);
    let list = find(&file, b"PK\x01\x02", 0);
    let end = find(&file, b"PK\x05\x06", 0);
    (file[end + 4], file[end + 6]) = (1, 1);
    file[end + 16..end + 20].copy_from_slice(&((list - second) as u32).to_le_bytes());

    let f = Folder::new("zip");
    fs::write(f.0.join("album.z01"), &file[..second]).unwrap();
    assert_eq!(missing(f.open("album.z01")), Some("album.zip".into()));
    fs::write(f.0.join("album.zip"), &file[second..]).unwrap();
    for name in ["album.zip", "album.z01"] {
        let archive = f.open(name).unwrap();
        assert_eq!(archive.volumes().len(), 2);
        let mut walk = archive.walk().unwrap();
        for name in names {
            assert_eq!(walk.next_entry().unwrap().unwrap().path, name);
            let mut data = String::new();
            walk.read_to_string(&mut data).unwrap();
            assert!(data == name.repeat(1000));
        }
    }
    fs::remove_file(f.0.join("album.z01")).unwrap();
    assert_eq!(missing(f.open("album.zip")), Some("album.z01".into()));

    // This one says that it has four billion files.
    let mut enormous = b"PK\x06\x07".to_vec();
    enormous.extend([0; 12]);
    enormous.extend([0xFF; 4]);
    enormous.extend(b"PK\x05\x06\xFF\xFF\xFF\xFF");
    enormous.extend([0; 14]);
    fs::write(f.0.join("enormous.zip"), enormous).unwrap();
    assert_eq!(missing(f.open("enormous.zip")), Some("enormous.z01".into()));

    // Other files with such names do not matter.
    fs::write(f.0.join("other.z01"), "x").unwrap();
    assert!(matches!(f.open("other.z01"), Err(Error::UnknownFormat)));
    fs::copy(common::data("info-zip.zip"), f.0.join("other.zip")).unwrap();
    check(&mut f.open("other.zip").unwrap());
}
