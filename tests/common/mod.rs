//! The files that all archives in `tests/data` contain.

#![allow(dead_code)]

use std::path::PathBuf;

pub fn data(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

/// The password for the archives in `tests/data` that need one. The others ignore it.
pub fn password(name: &str) -> &'static str {
    match name {
        // Long passwords are special in RAR 4.
        "rar4-encrypted-list.rar" => "Calypso-0123456789-Calypso-0123456789-Calypso",
        _ => "Moonforge7",
    }
}

/// Opens an archive in `tests/data`, with its password.
pub fn open(name: &str) -> archive_tracer::Archive {
    let options = archive_tracer::OpenOptions::default().password(password(name));
    archive_tracer::Archive::open_with(data(name), options).unwrap()
}

/// Random numbers that are the same every time.
pub struct Random(pub u64);

impl Random {
    pub fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(0x5851_F42D_4C95_7F2D)
            .wrapping_add(0x1405_7B7E_F767_814F);
        (self.0 >> 33) as usize % n
    }
}

/// The path and data of each file.
pub fn files() -> Vec<(&'static str, Vec<u8>)> {
    let mut r = Random(1);
    const WORDS: [&str; 12] = [
        "Calypso", "forge", "the", "a", "moon", "drum", "of", "Whiplash", "and", "over", "river",
        "tape",
    ];
    let mut text = String::new();
    while text.len() < 20_000 {
        text += WORDS[r.below(WORDS.len())];
        text += if r.below(9) == 0 { ".\n" } else { " " };
    }
    // Two channels of 16 bits, for the delta filters.
    let sound = (0..6000i32).flat_map(|i| {
        let mut wave = |period: i32| {
            let x = i % period - period / 2;
            (x * (period / 2 - x.abs()) * 4) as i16 + r.below(30) as i16
        };
        let (a, b) = (wave(190).to_le_bytes(), wave(236).to_le_bytes());
        [a[0], a[1], b[0], b[1]]
    });
    let sound = sound.collect();
    // Calls to a few places, for the filters for programs.
    let mut program = Vec::new();
    while program.len() < 30_000 {
        let target = [0x40, 0x1230, 0x5000, 0x5550][r.below(4)] - (program.len() as i32 + 5);
        program.push(0xE8);
        program.extend(target.to_le_bytes());
        program.extend(&[0x48, 0x8B, 0x45, 0xF8, 0x89, 0xC7, 0x0F, 0xB6][..1 + r.below(8)]);
    }
    vec![
        ("Moonforge/calypso.txt", text.into_bytes()),
        ("Moonforge/empty", Vec::new()),
        ("Moonforge/program.bin", program),
        ("Moonforge/sound.raw", sound),
        ("Whiplash/čiara 日本.txt", "Zażółć gęślą jaźń\n".into()),
        ("one", b"1".to_vec()),
    ]
}

/// 2021-03-04 05:06:08 UTC, which even MS-DOS can store.
pub const TIME: u64 = 1_614_834_368;
