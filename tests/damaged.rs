//! Changes archives at random. They may give errors or wrong names, but never a panic, and no
//! wrong data where there is a checksum.

mod common;

use archive_tracer::{Archive, Limits, OpenOptions};
use common::Random;
use std::io::{Cursor, Read};

fn read_all(name: &str, file: Vec<u8>) -> archive_tracer::Result<Vec<Vec<u8>>> {
    let mut limits = Limits::default();
    limits.max_size = Some(1 << 22);
    limits.max_memory = 1 << 26;
    let mut archive = Archive::from_reader(
        Cursor::new(file),
        OpenOptions::from(limits).password(common::password(name)),
    )?;
    let _ = archive.check_password();
    let _ = archive.entries();
    let mut walk = archive.walk()?;
    let mut all = Vec::new();
    loop {
        match walk.next_entry() {
            Ok(Some(_)) => {}
            // The only checksum is behind all files.
            Err(e) if name.contains(".tar.") => return Err(e),
            _ => return Ok(all),
        }
        let mut data = Vec::new();
        // Go on after an error, as a program could do that.
        if walk.read_to_end(&mut data).is_ok() {
            all.push(data);
        }
    }
}

fn fixtures() -> Vec<(String, Vec<u8>)> {
    let folder = std::fs::read_dir(common::data("")).unwrap();
    let files = folder
        .map(|f| f.unwrap().path())
        .filter(|p| p.is_file() && p.extension().unwrap() != "md");
    let mut files: Vec<_> = files
        .map(|p| {
            (
                p.file_name().unwrap().to_str().unwrap().to_owned(),
                std::fs::read(p).unwrap(),
            )
        })
        .collect();
    files.sort();
    files
}

/// The checksums of headers would hide most of what can go wrong behind them.
fn repair_checksums(name: &str, file: &mut [u8]) {
    fn crc(data: &[u8]) -> u32 {
        !data.iter().fold(!0u32, |c, b| {
            (0..8).fold(c ^ *b as u32, |c, _| {
                (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg())
            })
        })
    }
    if name.ends_with(".7z") && file.len() > 32 {
        let number = |at: usize| u64::from_le_bytes(file[at..at + 8].try_into().unwrap());
        let start = number(12).saturating_add(32);
        if let Some(h) = file.get(start as usize..start.saturating_add(number(20)) as usize) {
            let c = crc(h);
            file[28..32].copy_from_slice(&c.to_le_bytes());
        }
        let c = crc(&file[12..32]);
        file[8..12].copy_from_slice(&c.to_le_bytes());
    }
    if name.starts_with("rar4") {
        let mut pos = 7;
        while pos + 11 <= file.len() {
            let number = |at: usize| u16::from_le_bytes([file[at], file[at + 1]]) as usize;
            let (flags, size) = (number(pos + 3), number(pos + 5));
            let data = if flags & 0x8000 != 0 {
                number(pos + 7) + (number(pos + 9) << 16)
            } else {
                0
            };
            if size < 7 || pos + size > file.len() {
                break;
            }
            let c = crc(&file[pos + 2..pos + size]) as u16;
            file[pos..pos + 2].copy_from_slice(&c.to_le_bytes());
            pos += size + data;
        }
    }
}

fn rounds(name: &str) -> usize {
    let rounds = std::env::var("ROUNDS").map_or(60, |r| r.parse().unwrap());
    // To make a key from a password takes long.
    if name.contains("encrypted") && !name.ends_with(".zip") {
        rounds / 6
    } else {
        rounds
    }
}

#[test]
fn changed_bytes() {
    std::thread::scope(|s| {
        for (name, original) in fixtures() {
            s.spawn(move || {
                let expected = read_all(&name, original.clone()).unwrap();
                let mut r = Random((original.len() + rounds(&name)) as u64);
                for _ in 0..rounds(&name) {
                    let mut file = original.clone();
                    for _ in 0..1 + r.below(4) {
                        // Headers are often at the start or at the end.
                        let at = match r.below(3) {
                            0 => r.below(file.len()),
                            1 => r.below(file.len().min(300)),
                            _ => file.len() - 1 - r.below(file.len().min(700)),
                        };
                        file[at] = match r.below(4) {
                            0 => 0,
                            1 => 0xFF,
                            2 => file[at] ^ 1 << r.below(8),
                            _ => r.below(256) as u8,
                        };
                    }
                    if r.below(4) > 0 {
                        repair_checksums(&name, &mut file);
                    }
                    let _ = read_all(&name, file);
                }
                // A single wrong bit in the data must not go unnoticed. tar has no checksum.
                if !name.ends_with(".tar") {
                    for _ in 0..rounds(&name) / 4 {
                        let mut file = original.clone();
                        let at = file.len() / 4 + r.below(file.len() / 2);
                        file[at] ^= 1 << r.below(8);
                        for data in read_all(&name, file).unwrap_or_default() {
                            assert!(
                                expected.contains(&data),
                                "{name}: wrong data after a change at {at}"
                            );
                        }
                    }
                }
            });
        }
    });
}

#[test]
fn cut_off() {
    std::thread::scope(|s| {
        for (name, original) in fixtures() {
            s.spawn(move || {
                let mut r = Random(1);
                let expected = read_all(&name, original.clone()).unwrap();
                for _ in 0..rounds(&name) / 2 {
                    let file = original[..r.below(original.len())].to_vec();
                    for data in read_all(&name, file).unwrap_or_default() {
                        assert!(expected.contains(&data), "{name}");
                    }
                }
            });
        }
    });
}
