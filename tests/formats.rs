//! Reads archives that other programs made.

mod common;

use archive_tracer::{
    Archive, EntryKind, Error, ExtractOptions, FileOptions, Format, Limits, OpenOptions, Profile,
    ZipWriter,
};
use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::time::{Duration, SystemTime};

const FULL: [(&str, Format); 37] = [
    ("info-zip.zip", Format::Zip),
    ("deflate64.zip", Format::Zip),
    ("bzip2.zip", Format::Zip),
    ("lzma.zip", Format::Zip),
    ("xz.zip", Format::Zip),
    ("zstd.zip", Format::Zip),
    ("ustar.tar.gz", Format::TarGz),
    ("pax.tar.xz", Format::TarXz),
    ("ustar.tar.bz2", Format::TarBz2),
    ("ustar.tar.zst", Format::TarZst),
    ("lzma.7z", Format::SevenZ),
    ("lzma2.7z", Format::SevenZ),
    ("ppmd.7z", Format::SevenZ),
    ("bzip2.7z", Format::SevenZ),
    ("zstd.7z", Format::SevenZ),
    ("deflate64.7z", Format::SevenZ),
    ("bcj2.7z", Format::SevenZ),
    ("delta.7z", Format::SevenZ),
    ("arm64.7z", Format::SevenZ),
    ("rar4.rar", Format::Rar),
    ("rar4-ppmd-solid.rar", Format::Rar),
    ("rar4-audio.rar", Format::Rar),
    ("rar4-rgb.rar", Format::Rar),
    ("rar4-itanium.rar", Format::Rar),
    ("rar5.rar", Format::Rar),
    ("rar5-solid.rar", Format::Rar),
    ("encrypted-old.zip", Format::Zip),
    ("encrypted-old-lzma.zip", Format::Zip),
    ("encrypted-aes128.zip", Format::Zip),
    ("encrypted-aes256.zip", Format::Zip),
    ("encrypted.7z", Format::SevenZ),
    ("encrypted-list.7z", Format::SevenZ),
    ("encrypted-bcj2.7z", Format::SevenZ),
    ("rar4-encrypted.rar", Format::Rar),
    ("rar4-encrypted-list.rar", Format::Rar),
    ("rar5-encrypted.rar", Format::Rar),
    ("rar5-encrypted-list.rar", Format::Rar),
];

fn files() -> BTreeMap<String, Vec<u8>> {
    common::files()
        .into_iter()
        .map(|(p, d)| (p.to_owned(), d))
        .collect()
}

#[test]
fn walk_over_everything() {
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(common::TIME);
    for (name, format) in FULL {
        let mut archive = common::open(name);
        assert_eq!(archive.format(), format, "{name}");
        let mut left = files();
        let mut link = None;
        let mut walk = archive.walk().unwrap();
        let mut entries = Vec::new();
        while let Some(e) = walk.next_entry().unwrap() {
            let e = e.clone();
            let mut data = Vec::new();
            walk.read_to_end(&mut data).unwrap();
            assert_eq!(e.modified, Some(time), "{name}: {}", e.path);
            match e.kind {
                EntryKind::File => {
                    assert_eq!(e.size, Some(data.len() as u64));
                    assert_eq!(e.mode, Some(0o644), "{name}: {}", e.path);
                    assert!(left.remove(&e.path).unwrap() == data, "{name}: {}", e.path);
                }
                EntryKind::Symlink => {
                    let target = e.link_target.clone();
                    link = Some((
                        e.path.clone(),
                        target.unwrap_or(String::from_utf8(data).unwrap()),
                    ));
                }
                EntryKind::Directory => assert_eq!(e.mode, Some(0o755)),
                k => panic!("{name}: {k:?}"),
            }
            entries.push(e);
        }
        assert!(left.is_empty(), "{name}: {:?} missing", left.keys());
        assert_eq!(
            link,
            Some(("Moonforge/link".into(), "calypso.txt".into())),
            "{name}"
        );
        assert_eq!(archive.entries().unwrap(), entries, "{name}");
    }
}

#[test]
fn read_single_entries() {
    for (name, _) in FULL {
        let mut archive = common::open(name);
        let entries = archive.entries().unwrap().to_vec();
        for (i, e) in entries
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, e)| e.is_file())
        {
            let mut data = Vec::new();
            archive
                .read_entry(i)
                .unwrap()
                .read_to_end(&mut data)
                .unwrap();
            assert!(files()[&e.path] == data, "{name}: {}", e.path);
        }
        assert!(archive.read_entry(entries.len()).is_err());
    }
}

/// Only reads a part of some entries, and none of others.
#[test]
fn skip_data() {
    for (name, _) in FULL {
        for start in 0..2 {
            let mut walk = common::open(name).walk().unwrap();
            let mut n = start;
            while let Some(e) = walk.next_entry().unwrap() {
                let expected = files().remove(&e.path);
                n += 1;
                if let Some(expected) = expected.filter(|_| n % 2 == 0) {
                    let mut data = vec![0; expected.len().min(1000)];
                    walk.read_exact(&mut data).unwrap();
                    assert!(expected.starts_with(&data), "{name}");
                }
            }
        }
    }
}

#[test]
fn single_files() {
    for (name, inside, format) in [
        ("calypso.txt.gz", "calypso.txt", Format::Gzip),
        ("program.bin.xz", "program.bin", Format::Xz),
        ("program.bin.bz2", "program.bin", Format::Bzip2),
        ("calypso.txt.zst", "calypso.txt", Format::Zstd),
    ] {
        let mut archive = common::open(name);
        assert_eq!(archive.format(), format);
        let entries = archive.entries().unwrap();
        assert_eq!(
            (entries.len(), &entries[0].path[..], entries[0].size),
            (1, inside, None)
        );
        let mut data = Vec::new();
        archive
            .read_entry(0)
            .unwrap()
            .read_to_end(&mut data)
            .unwrap();
        assert!(files()[&format!("Moonforge/{inside}")] == data);
    }
}

/// Several packed files behind each other count as one.
#[test]
fn joined_files() {
    for name in [
        "calypso.txt.gz",
        "program.bin.xz",
        "program.bin.bz2",
        "calypso.txt.zst",
    ] {
        let one = std::fs::read(common::data(name)).unwrap();
        let two = [&one[..], &one, &[0; 8]].concat();
        let read = |file: Vec<u8>| {
            let archive = Archive::from_reader(Cursor::new(file), Limits::default()).unwrap();
            let mut data = Vec::new();
            archive
                .read_entry(0)
                .unwrap()
                .read_to_end(&mut data)
                .map(|_| data)
        };
        let data = read(one.clone()).unwrap();
        assert!(read(two).unwrap() == data.repeat(2));
        // Something else behind it is ignored, but not if it is in front of another part.
        assert!(read([&one[..], b"rubbish"].concat()).unwrap() == data);
        assert!(read([&one[..], b"rubbish", &one].concat()).is_err());
    }
}

/// Zstandard files can have parts for other programs, also at the start.
#[test]
fn skipped_frames() {
    let one = std::fs::read(common::data("calypso.txt.zst")).unwrap();
    let part = |text: &[u8]| {
        let size = (text.len() as u32).to_le_bytes();
        [&[0x53, 0x2A, 0x4D, 0x18], &size, text].concat()
    };
    let parts = [part(b"Whiplash"), part(b""), one, part(&[7; 100_000])];
    let archive = Archive::from_reader(Cursor::new(parts.concat()), Limits::default()).unwrap();
    assert_eq!(archive.format(), Format::Zstd);
    let mut data = Vec::new();
    archive
        .read_entry(0)
        .unwrap()
        .read_to_end(&mut data)
        .unwrap();
    assert!(files()["Moonforge/calypso.txt"] == data);
}

/// A program that unpacks an archive. It has the start of each kind in it, but nothing behind.
fn program() -> Vec<u8> {
    let mut program = b"MZ".to_vec();
    for magic in [
        &b"7z\xBC\xAF\x27\x1C"[..],
        b"Rar!\x1A\x07\0",
        b"Rar!\x1A\x07\x01\0",
    ] {
        program.extend([0; 40]);
        program.extend(magic);
    }
    program.extend([0x90; 70_000]);
    program
}

#[test]
fn in_a_program() {
    for (name, format) in FULL {
        if !matches!(format, Format::SevenZ | Format::Rar | Format::Zip) {
            continue;
        }
        let file = [program(), std::fs::read(common::data(name)).unwrap()].concat();
        let options = OpenOptions::default().password(common::password(name));
        let mut archive = Archive::from_reader(Cursor::new(file.clone()), options).unwrap();
        assert_eq!(archive.format(), format, "{name}");
        archive.check_password().unwrap();
        assert_eq!(
            archive.entries().unwrap(),
            common::open(name).entries().unwrap()
        );
        let mut left = files();
        let mut walk = archive.walk().unwrap();
        while let Some(e) = walk.next_entry().unwrap() {
            let path = e.path.clone();
            let mut data = Vec::new();
            walk.read_to_end(&mut data).unwrap();
            if let Some(expected) = left.remove(&path) {
                assert!(expected == data, "{name}: {path}");
            }
        }
        assert!(left.is_empty());

        // Files that are no programs can have an archive somewhere, too.
        if format != Format::Zip {
            let result = Archive::from_reader(Cursor::new(file[1..].to_vec()), Limits::default());
            assert!(matches!(result, Err(Error::UnknownFormat)));
        }
    }
    let result = Archive::from_reader(Cursor::new(program()), Limits::default());
    assert!(matches!(result, Err(Error::UnknownFormat)));
}

/// The archive in the program is the outer one.
#[test]
fn archive_in_archive_in_a_program() {
    for name in ["lzma.7z", "rar4.rar", "rar5.rar"] {
        // The places in the archive are counted from the start of the program, or of the archive.
        for before in [program(), Vec::new()] {
            let is_apart = before.is_empty();
            let mut out = Cursor::new(before);
            out.set_position(out.get_ref().len() as u64);
            let mut zip = ZipWriter::new(out).unwrap();
            let stored = FileOptions::default().profile(Profile::Stored);
            let inner = std::fs::File::open(common::data(name)).unwrap();
            zip.add_file(name, &stored, inner).unwrap();
            let mut file = zip.finish().unwrap().into_inner();
            if is_apart {
                file = [program(), file].concat();
            }
            let mut archive = Archive::from_reader(Cursor::new(file), Limits::default()).unwrap();
            assert_eq!(archive.format(), Format::Zip);
            assert_eq!(archive.entries().unwrap()[0].path, name);
        }
    }
}

/// A ZIP archive can follow a program that unpacks it.
#[test]
fn zip_behind_other_data() {
    for name in ["info-zip.zip", "lzma.zip"] {
        let file = [
            &b"#!/bin/sh\nexit\n"[..],
            &std::fs::read(common::data(name)).unwrap(),
        ]
        .concat();
        let archive = Archive::from_reader(Cursor::new(file), Limits::default()).unwrap();
        assert_eq!(archive.format(), Format::Zip);
        let mut walk = archive.walk().unwrap();
        while walk.next_entry().unwrap().is_some() {
            std::io::copy(&mut walk, &mut std::io::sink()).unwrap();
        }
    }
}

#[test]
fn extract_everything() {
    let base = std::env::temp_dir().join(format!("archive-tracer-formats-{}", std::process::id()));
    for (name, _) in FULL {
        let folder = base.join(name);
        let archive = common::open(name);
        let report = archive
            .extract(&folder, &ExtractOptions::default())
            .unwrap();
        assert_eq!((report.files, report.skipped.len()), (6, 0), "{name}");
        for (path, data) in files() {
            assert!(std::fs::read(folder.join(path)).unwrap() == data);
        }
        #[cfg(unix)]
        assert_eq!(
            std::fs::read_link(folder.join("Moonforge/link")).unwrap(),
            std::path::Path::new("calypso.txt")
        );
        // Nothing is replaced, unless that is asked for.
        assert!(
            archive
                .extract(&folder, &ExtractOptions::default())
                .is_err()
        );
        let _ = archive
            .extract(&folder, &ExtractOptions::default().overwrite(true))
            .unwrap();
    }
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn unknown_files() {
    for data in [&b""[..], b"x", b"Calypso", &[7; 5000]] {
        let result = Archive::from_reader(Cursor::new(data.to_vec()), Limits::default());
        assert!(matches!(result, Err(Error::UnknownFormat)));
    }
}
