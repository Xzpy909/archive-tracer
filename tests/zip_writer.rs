//! Writes ZIP archives, and reads them again.

mod common;

use archive_tracer::{Archive, Entry, EntryKind, Error, FileOptions, Limits, Profile, ZipWriter};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::time::{Duration, SystemTime};

fn read(zip: Vec<u8>) -> Vec<(Entry, Vec<u8>)> {
    let mut walk = Archive::from_reader(Cursor::new(zip), Limits::default())
        .unwrap()
        .walk()
        .unwrap();
    let mut all = Vec::new();
    while let Some(e) = walk.next_entry().unwrap() {
        let e = e.clone();
        let mut data = Vec::new();
        walk.read_to_end(&mut data).unwrap();
        all.push((e, data));
    }
    all
}

#[test]
fn all_profiles() {
    let mut sizes = Vec::new();
    for p in [
        Profile::Stored,
        Profile::Fastest,
        Profile::Fast,
        Profile::Normal,
        Profile::Small,
        Profile::Smallest,
    ] {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
        for (path, data) in common::files() {
            zip.add_file(path, &FileOptions::default().profile(p), &data[..])
                .unwrap();
        }
        let zip = zip.finish().unwrap().into_inner();
        sizes.push(zip.len());
        let files: Vec<_> = read(zip).into_iter().map(|(e, d)| (e.path, d)).collect();
        assert!(
            files
                == common::files()
                    .into_iter()
                    .map(|(p, d)| (p.to_owned(), d))
                    .collect::<Vec<_>>()
        );
    }
    assert!(sizes.is_sorted_by(|a, b| a >= b), "{sizes:?}");
}

#[test]
fn details_of_entries() {
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(common::TIME + 1);
    let options = FileOptions::default().modified(time);
    let mut zip = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
    zip.add_directory("Moonforge", &options.clone().mode(0o700))
        .unwrap();
    zip.add_symlink("Moonforge/link", "../run", &options)
        .unwrap();
    zip.start_file("run", &options.clone().mode(0o755)).unwrap();
    write!(zip, "one ").unwrap();
    write!(zip, "two").unwrap();
    zip.add_file("žltá", &FileOptions::default(), &b""[..])
        .unwrap();
    let all = read(zip.finish().unwrap().into_inner());
    let summary: Vec<_> = all
        .iter()
        .map(|(e, d)| (&e.path[..], e.kind, e.mode.unwrap(), e.modified, &d[..]))
        .collect();
    let start = SystemTime::UNIX_EPOCH + Duration::from_secs(315_532_800);
    assert_eq!(
        summary,
        [
            (
                "Moonforge/",
                EntryKind::Directory,
                0o700,
                Some(time),
                &b""[..]
            ),
            (
                "Moonforge/link",
                EntryKind::Symlink,
                0o777,
                Some(time),
                b"../run"
            ),
            ("run", EntryKind::File, 0o755, Some(time), b"one two"),
            ("žltá", EntryKind::File, 0o644, Some(start), b""),
        ]
    );
}

/// Data that does not fit in memory needs a header that is written before its size is known.
#[test]
fn large_files() {
    let mut r = common::Random(9);
    let data: Vec<u8> = (0..1_000_000).map(|_| r.below(256) as u8).collect();
    for size in [None, Some(data.len() as u64)] {
        let mut options = FileOptions::default().profile(Profile::Fastest);
        options.size = size;
        // The archive does not have to be at the start.
        let mut out = Cursor::new(b"something else".to_vec());
        out.seek(SeekFrom::End(0)).unwrap();
        let mut zip = ZipWriter::new(out).unwrap();
        zip.add_file("a", &options, &data[..]).unwrap();
        zip.add_file("b", &options.clone().profile(Profile::Stored), &data[..])
            .unwrap();
        let zip = zip.finish().unwrap().into_inner();
        assert!(zip.starts_with(b"something elsePK"));
        for (e, d) in read(zip) {
            assert_eq!(e.size, Some(1_000_000));
            assert!(d == data);
        }
    }
}

#[test]
fn many_entries() {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
    for i in 0..70_000 {
        zip.start_file(
            &format!("{i}"),
            &FileOptions::default().profile(Profile::Stored),
        )
        .unwrap();
    }
    let mut archive = Archive::from_reader(zip.finish().unwrap(), Limits::default()).unwrap();
    let entries = archive.entries().unwrap();
    assert_eq!(
        (entries.len(), &entries[69_999].path[..]),
        (70_000, "69999")
    );
}

#[test]
fn empty_archive() {
    let zip = ZipWriter::new(Cursor::new(Vec::new()))
        .unwrap()
        .finish()
        .unwrap();
    assert_eq!(zip.get_ref().len(), 22);
    assert!(read(zip.into_inner()).is_empty());
}

#[test]
fn impossible_entries() {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
    let o = FileOptions::default();
    zip.add_file("a", &o, &b"1"[..]).unwrap();
    let long = "x".repeat(70_000);
    for path in ["", "/a", "../a", "b//c", "b/", "b\\c", "a", "x\0y", &long] {
        assert!(
            matches!(zip.start_file(path, &o), Err(Error::InvalidInput(_))),
            "{path}"
        );
    }
    assert!(zip.add_directory("a", &o).is_err());
    assert!(zip.write(b"no file").is_err());
    // All of that did no harm.
    zip.add_file("b", &o, &b"2"[..]).unwrap();
    assert_eq!(read(zip.finish().unwrap().into_inner()).len(), 2);

    for size in [1, 3] {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
        assert!(
            zip.add_file("a", &o.clone().size(size), &b"12"[..])
                .is_err()
        );
        assert!(zip.finish().is_err());
    }
}
