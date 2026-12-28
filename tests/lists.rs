//! Lists of entries that are damaged, or that need more than reading what they say.

mod common;

use archive_tracer::{
    Archive, Entry, Error, ExtractOptions, FileOptions, Format, Limits, NameEncoding, ZipWriter,
};
use std::io::{Cursor, Read};
use std::time::{Duration, SystemTime};

fn open(file: Vec<u8>) -> archive_tracer::Result<Archive> {
    Archive::from_reader(Cursor::new(file), Limits::default())
}

fn paths(entries: &[Entry]) -> Vec<&str> {
    entries.iter().map(|e| &e.path[..]).collect()
}

/// An entry of a ZIP archive for `zip`.
#[derive(Default)]
struct Item<'a> {
    name: &'a [u8],
    /// 0 is MS-DOS.
    system: u8,
    attributes: u32,
    extra: &'a [u8],
}

/// Makes a ZIP archive with empty files, as `ZipWriter` does not make such old ones.
fn zip(items: &[Item]) -> Vec<u8> {
    let mut file = Vec::new();
    let mut list = Vec::new();
    for i in items {
        let start = file.len() as u32;
        // 2021-03-04 05:06:08, and then the checksum and both sizes.
        let mut fields = vec![20, 0, 0, 0, 0, 0, 0xC4, 0x28, 0x64, 0x52];
        fields.extend([0; 12]);
        fields.extend((i.name.len() as u16).to_le_bytes());
        file.extend(b"PK\x03\x04");
        file.extend(&fields);
        file.extend([0; 2]);
        file.extend(i.name);
        list.extend(b"PK\x01\x02");
        list.extend([20, i.system]);
        list.extend(&fields);
        list.extend((i.extra.len() as u16).to_le_bytes());
        list.extend([0; 6]);
        list.extend(i.attributes.to_le_bytes());
        list.extend(start.to_le_bytes());
        list.extend(i.name);
        list.extend(i.extra);
    }
    let start = file.len() as u32;
    file.extend(&list);
    file.extend(b"PK\x05\x06\0\0\0\0");
    file.extend([(items.len() as u16).to_le_bytes(); 2].concat());
    file.extend((list.len() as u32).to_le_bytes());
    file.extend(start.to_le_bytes());
    file.extend([0; 2]);
    file
}

fn zip_of_names(names: &[&[u8]]) -> Vec<u8> {
    let items = names.iter().map(|name| Item {
        name,
        ..Item::default()
    });
    zip(&items.collect::<Vec<_>>())
}

#[test]
fn japanese_names() {
    // The second byte of some characters is that of a backslash.
    let names: [&[u8]; 3] = [
        b"\x83\x5C\x83\x74\x83\x67\\\x95\x5C\x8E\x86.txt",
        b"\x94\x5C\x97\xCD.txt",
        b"plain.txt",
    ];
    let mut archive = open(zip_of_names(&names)).unwrap();
    let expected = ["ソフト/表紙.txt", "能力.txt", "plain.txt"];
    assert_eq!(paths(archive.entries().unwrap()), expected);
    let mut walk = archive.walk().unwrap();
    assert_eq!(walk.next_entry().unwrap().unwrap().path, expected[0]);

    archive.set_name_encoding(NameEncoding::Cp437).unwrap();
    assert_eq!(paths(archive.entries().unwrap())[1], "ö/ù═.txt");
}

#[test]
fn chosen_encoding() {
    let mut archive = open(zip_of_names(&[b"\xA7lt\xEC k\x93\xE5.txt"])).unwrap();
    assert_eq!(paths(archive.entries().unwrap()), ["ºlt∞ kôσ.txt"]);
    archive.set_name_encoding(NameEncoding::Cp852).unwrap();
    assert_eq!(paths(archive.entries().unwrap()), ["žltý kôň.txt"]);

    let mut tar = std::fs::read(common::data("gnu.tar")).unwrap();
    // `one`, and the sum of the bytes in the header.
    let at = tar.windows(4).position(|w| w == b"one\0").unwrap();
    tar[at] = 0x9E;
    let header = &mut tar[at..at + 512];
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().map(|b| *b as u32).sum();
    header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    let mut archive = open(tar).unwrap();
    for encoding in [NameEncoding::Windows1250, NameEncoding::Auto] {
        archive.set_name_encoding(encoding).unwrap();
        // The character is the same in both.
        assert!(paths(archive.entries().unwrap()).contains(&"žne"));
    }
    archive.set_name_encoding(NameEncoding::Cp852).unwrap();
    assert!(paths(archive.entries().unwrap()).contains(&"×ne"));
}

/// What is missing from a list is an error, but what is there can be read.
#[test]
fn damaged_lists() {
    let check = |name: &str, file: Vec<u8>, count: usize| {
        let folder =
            std::env::temp_dir().join(format!("archive-tracer-{name}-{}", std::process::id()));
        let mut archive = open(file).unwrap();
        assert!(
            matches!(archive.entries(), Err(Error::Corrupt(_))),
            "{name}"
        );
        assert!(
            matches!(archive.entries(), Err(Error::Corrupt(_))),
            "{name}"
        );
        assert_eq!(archive.known_entries().unwrap().len(), count, "{name}");
        let mut walk = archive.walk().unwrap();
        for _ in 0..count {
            assert!(walk.next_entry().unwrap().is_some());
        }
        assert!(walk.next_entry().is_err(), "{name}");

        let options = ExtractOptions::default().overwrite(true);
        assert!(archive.extract(&folder, &options).is_err(), "{name}");
        let report = archive.extract(&folder, &options.keep_going(true)).unwrap();
        assert!(report.ended_early.is_some() && !report.is_complete());
        std::fs::remove_dir_all(folder).unwrap();
    };

    let names: [&[u8]; 4] = [b"a", b"b", b"c", b"d"];
    let good = zip_of_names(&names);
    assert_eq!(open(good.clone()).unwrap().entries().unwrap().len(), 4);
    let third = good.len() - 22 - 2 * 47;
    let mut file = good.clone();
    file[third] = 0;
    // The others are found without the list.
    check("header.zip", file, 4);
    // Two are missing in the list, but the end still knows about them.
    let mut file = good.clone();
    file.drain(third..third + 2 * 47);
    let at = file.len() - 10;
    file[at] -= 2 * 47;
    check("short.zip", file, 4);
    check("no-list.zip", good[..good.len() - 22 - 4 * 47].to_vec(), 4);
    check("no-end.zip", good[..good.len() - 22].to_vec(), 4);

    // Between the first and the second file, where nothing looks wrong.
    let rar = std::fs::read(common::data("rar5.rar")).unwrap();
    let count = open(rar.clone()).unwrap().entries().unwrap().len();
    let is_cut_between = |n: &usize| {
        let Ok(mut archive) = open(rar[..*n].to_vec()) else {
            return false;
        };
        let mut walk = archive.walk().unwrap();
        while let Ok(Some(_)) = walk.next_entry() {
            if std::io::copy(&mut walk, &mut std::io::sink()).is_err() {
                return false;
            }
        }
        (1..count).contains(&archive.known_entries().unwrap().len())
    };
    let n = (100..rar.len()).find(is_cut_between).unwrap();
    let left = open(rar[..n].to_vec())
        .unwrap()
        .known_entries()
        .unwrap()
        .len();
    check("cut.rar", rar[..n].to_vec(), left);

    let mut tar = std::fs::read(common::data("gnu.tar")).unwrap();
    let count = open(tar.clone()).unwrap().entries().unwrap().len();
    // In the middle of the last header.
    let end = tar.iter().rposition(|b| *b != 0).unwrap();
    tar.truncate(end.next_multiple_of(512) - 512 - 100);
    check("cut.tar", tar, count - 1);
}

/// Programs that write a ZIP archive to a pipe put the sizes behind the data.
#[test]
fn cut_off_zip_with_sizes_behind_data() {
    let crc = 0xCBF4_3926u32.to_le_bytes();
    let entry = |name: &[u8], size: u32| {
        let mut b = b"PK\x03\x04\x14\0\x08\0".to_vec();
        b.extend([0; 10]);
        b.extend([size.to_le_bytes(); 2].concat());
        b.extend([name.len() as u8, 0, 0, 0]);
        b.extend(name);
        b.extend(b"123456789PK\x07\x08");
        b.extend(crc);
        b.extend([9u32.to_le_bytes(); 2].concat());
        b
    };
    // Some only have the checksum there.
    let file = [entry(b"a", 0), entry(b"b", 9), entry(b"c", 0)].concat();
    let read = |archive: &Archive, i| {
        let mut data = Vec::new();
        let mut walk = archive.read_entry(i).unwrap();
        walk.read_to_end(&mut data).map(|_| data)
    };
    let mut archive = open(file.clone()).unwrap();
    let e = archive.known_entries().unwrap();
    assert_eq!(paths(e), ["a", "b", "c"]);
    assert!(e.iter().all(|e| e.size == Some(9)));
    for i in 0..3 {
        assert_eq!(read(&archive, i).unwrap(), b"123456789");
    }
    // Nobody knows where the last one ends now.
    let mut archive = open(file[..file.len() - 10].to_vec()).unwrap();
    assert_eq!(archive.known_entries().unwrap()[2].size, None);
    assert!(read(&archive, 1).is_ok() && read(&archive, 2).is_err());
}

/// Everything in front of the place where the data ends can be used.
#[test]
fn small_cut_off_tar() {
    let tar = std::fs::read(common::data("ustar.tar.gz")).unwrap();
    for part in [2, 5] {
        let mut archive = open(tar[..tar.len() / part].to_vec()).unwrap();
        assert_eq!(archive.format(), Format::TarGz);
        assert!(archive.known_entries().unwrap().len() > 2);
        assert!(archive.entries().is_err());
    }
}

/// More entries than the number in the end has bits for, and something behind the last one.
#[test]
fn unusual_lists() {
    let names: Vec<_> = (0..65_540).map(|i| i.to_string().into_bytes()).collect();
    let names: Vec<_> = names.iter().map(|n| &n[..]).collect();
    let mut archive = open(zip_of_names(&names)).unwrap();
    assert_eq!(archive.entries().unwrap().len(), names.len());

    let mut file = zip_of_names(&names[..3]);
    let end = file.split_off(file.len() - 22);
    file.extend(b"PK\x05\x05\x04\0sign");
    file.extend(end);
    let at = file.len() - 10;
    file[at] += 10;
    assert_eq!(open(file).unwrap().entries().unwrap().len(), 3);
}

/// An empty tar archive only has zeros, but so do other files at their start.
#[test]
fn zeros() {
    let disk = |start: usize| [vec![0; start], vec![1; 1000]].concat();
    for file in [disk(1024), disk(32_768), vec![0; 100], vec![0; 2 << 20]] {
        assert!(matches!(open(file), Err(Error::UnknownFormat)));
    }
    for size in [1024, 10_240] {
        let mut archive = open(vec![0; size]).unwrap();
        assert_eq!(archive.format(), Format::Tar);
        assert!(archive.entries().unwrap().is_empty());
    }
}

/// 7-Zip does not store a name if it packs what another program writes.
#[test]
fn file_without_a_name() {
    let mut archive = Archive::open(common::data("unnamed.7z")).unwrap();
    assert_eq!(paths(archive.entries().unwrap()), ["unnamed"]);
    let mut data = String::new();
    archive
        .read_entry(0)
        .unwrap()
        .read_to_string(&mut data)
        .unwrap();
    assert_eq!(data, "Calypso and Moonforge\n");
    let file = std::fs::read(common::data("unnamed.7z")).unwrap();
    assert_eq!(paths(open(file).unwrap().entries().unwrap()), ["data"]);
}

#[test]
fn times_and_attributes() {
    let time = |seconds| SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
    // When it was modified, last read and made, in steps of 100 ns since 1601.
    let mut ntfs = b"\x0A\0\x20\0\0\0\0\0\x01\0\x18\0".to_vec();
    for t in [1_000_000_000u64, 1_100_000_000, 900_000_000] {
        ntfs.extend(((t + 11_644_473_600) * 10_000_000).to_le_bytes());
    }
    let file = zip(&[
        Item {
            name: b"local",
            attributes: 1,
            ..Item::default()
        },
        Item {
            name: b"exact",
            system: 10,
            attributes: 2,
            extra: &ntfs,
        },
        // Here this only repeats what the permissions say.
        Item {
            name: b"unix",
            system: 3,
            attributes: 0o100444 << 16 | 1,
            ..Item::default()
        },
    ]);
    let mut archive = open(file).unwrap();
    let e = archive.entries().unwrap().to_vec();
    assert_eq!(
        (e[0].modified, e[0].local_time),
        (Some(time(common::TIME)), true)
    );
    assert_eq!(
        (e[1].modified, e[1].local_time),
        (Some(time(1_000_000_000)), false)
    );
    assert_eq!(
        (e[0].created, e[1].created),
        (None, Some(time(900_000_000)))
    );
    let attributes = |e: &Entry| (e.read_only, e.hidden);
    assert_eq!(attributes(&e[0]), (true, false));
    assert_eq!(attributes(&e[1]), (false, true));
    assert_eq!(attributes(&e[2]), (false, false));

    let hour = Duration::from_secs(3600);
    archive.set_local_time(move |t| t - hour).unwrap();
    let mut walk = archive.walk().unwrap();
    let e = walk.next_entry().unwrap().unwrap();
    assert_eq!(
        (e.modified, e.local_time),
        (Some(time(common::TIME) - hour), false)
    );
    let e = walk.next_entry().unwrap().unwrap();
    assert_eq!(e.modified, Some(time(1_000_000_000)));
}

/// RAR has its own ways to store when a file was made.
#[test]
fn times_in_rar() {
    for (name, is_local) in [("rar4.rar", true), ("rar5.rar", false)] {
        let mut archive = Archive::open(common::data(name)).unwrap();
        for e in archive.entries().unwrap() {
            assert_eq!(e.local_time, is_local, "{name}");
        }
    }
}

/// A program can ask, and then go on without the limit.
#[test]
fn change_the_ratio() {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new())).unwrap();
    let data = std::io::repeat(0).take(1_000_000);
    zip.add_file("disk", &FileOptions::default(), data).unwrap();
    let mut limits = Limits::default();
    (limits.free_size, limits.max_ratio) = (1000, Some(10));
    let file = zip.finish().unwrap().into_inner();
    let mut archive = Archive::from_reader(Cursor::new(file), limits).unwrap();
    let read = |archive: &Archive| {
        let mut walk = archive.read_entry(0).unwrap();
        std::io::copy(&mut walk, &mut std::io::sink()).map_err(Error::from)
    };
    assert!(matches!(read(&archive), Err(Error::RatioExceeded)));
    let mut limits = archive.limits().clone();
    limits.max_ratio = None;
    archive.set_limits(limits);
    assert_eq!(read(&archive).unwrap(), 1_000_000);
}
