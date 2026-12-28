//! Archives with a password that is missing, wrong, or right for damaged data.

mod common;

use archive_tracer::{Archive, Error, ExtractOptions, Limits, OpenOptions, Password};
use std::io::{Cursor, Read};

/// Archives that open without a password.
const DATA: [&str; 8] = [
    "encrypted-old.zip",
    "encrypted-old-lzma.zip",
    "encrypted-aes128.zip",
    "encrypted-aes256.zip",
    "encrypted.7z",
    "encrypted-bcj2.7z",
    "rar4-encrypted.rar",
    "rar5-encrypted.rar",
];
const LIST: [&str; 3] = [
    "encrypted-list.7z",
    "rar4-encrypted-list.rar",
    "rar5-encrypted-list.rar",
];

/// Whether the format makes it possible to know that a password is wrong.
fn is_sure(name: &str) -> bool {
    name.ends_with(".zip") || name.starts_with("rar5")
}

/// Reads everything, and returns the errors.
fn errors(archive: &Archive) -> Vec<Error> {
    let mut walk = archive.walk().unwrap();
    let mut errors = Vec::new();
    while walk.next_entry().unwrap().is_some() {
        if let Err(e) = walk.read_to_end(&mut Vec::new()) {
            errors.push(e.into());
        }
    }
    errors
}

#[test]
fn no_password() {
    for name in DATA {
        let mut archive = Archive::open(common::data(name)).unwrap();
        let entries = archive.entries().unwrap();
        for e in entries.iter().filter(|e| e.is_file() && e.size != Some(0)) {
            assert!(e.encrypted, "{name}: {}", e.path);
        }
        assert!(matches!(archive.check_password(), Err(Error::Encrypted)));
        let errors = errors(&archive);
        assert!(errors.len() >= 5, "{name}");
        assert!(errors.iter().all(|e| matches!(e, Error::Encrypted)));
        // It can be set later.
        archive.set_password(common::password(name));
        archive.check_password().unwrap();
        assert!(self::errors(&archive).is_empty(), "{name}");
    }
    for name in LIST {
        let result = Archive::open(common::data(name));
        assert!(matches!(result, Err(Error::Encrypted)), "{name}");
    }
    // Nothing is encrypted in these.
    for name in ["lzma.7z", "rar5.rar", "info-zip.zip", "ustar.tar.gz"] {
        let archive = Archive::open(common::data(name)).unwrap();
        archive.check_password().unwrap();
    }
}

#[test]
fn wrong_password() {
    let is_right = |name: &str, e: &Error| match e {
        Error::WrongPassword => is_sure(name),
        // The old encryption of ZIP does not notice all of them at once.
        Error::WrongPasswordOrDamaged => !is_sure(name) || name.contains("old"),
        _ => false,
    };
    for name in DATA {
        for password in ["", "moonforge7", "Žltý 日本"] {
            let options = OpenOptions::default().password(password);
            let archive = Archive::open_with(common::data(name), options).unwrap();
            let e = archive.check_password().unwrap_err();
            assert!(is_right(name, &e), "{name}: {e:?}");
            for e in errors(&archive) {
                assert!(is_right(name, &e), "{name}: {e:?}");
            }
        }
    }
    for name in LIST {
        let options = OpenOptions::default().password("Whiplash");
        let result = Archive::open_with(common::data(name), options);
        assert!(result.is_err_and(|e| is_right(name, &e)), "{name}");
    }
}

/// One in 256 wrong passwords gets past the check of the old ZIP encryption. Those must not look
/// right, or like nothing but damage.
#[test]
fn many_wrong_passwords() {
    let mut archive = Archive::open(common::data("encrypted-old.zip")).unwrap();
    let mut unsure = 0;
    for i in 0..3000 {
        archive.set_password(format!("Whiplash{i}"));
        match archive.check_password() {
            Err(Error::WrongPassword) => {}
            Err(Error::WrongPasswordOrDamaged) => unsure += 1,
            other => panic!("{other:?}"),
        }
    }
    assert!((1..60).contains(&unsure), "{unsure}");
}

/// With the right password, damage is not blamed on it where that can be known.
#[test]
fn damaged_data() {
    for name in DATA.iter().chain(&LIST) {
        let mut file = std::fs::read(common::data(name)).unwrap();
        let middle = file.len() / 2;
        file[middle] ^= 1;
        let options = OpenOptions::default().password(common::password(name));
        let archive = Archive::from_reader(Cursor::new(file), options).unwrap();
        archive.check_password().unwrap_or_else(|e| {
            let is_fine = matches!(e, Error::WrongPasswordOrDamaged) && !is_sure(name);
            assert!(is_fine, "{name}: {e:?}");
        });
        let errors = errors(&archive);
        assert!(!errors.is_empty(), "{name}");
        for e in errors {
            match e {
                Error::Checksum | Error::Corrupt(_) => {}
                Error::WrongPasswordOrDamaged => {
                    let can_know = LIST.contains(name) || name.contains("aes") || is_sure(name);
                    assert!(!can_know || name.contains("old"), "{name}");
                }
                e => panic!("{name}: {e:?}"),
            }
        }
    }
}

#[test]
fn other_bytes_for_zip() {
    let mut archive = Archive::open(common::data("encrypted-aes128.zip")).unwrap();
    archive.set_password(Password::new("ž").or_zip_bytes(*b"Moonforge7"));
    archive.check_password().unwrap();
    assert!(errors(&archive).is_empty());
}

#[test]
fn unpack_to_folder() {
    let base = std::env::temp_dir().join(format!("archive-tracer-password-{}", std::process::id()));
    let mut archive = Archive::open(common::data("rar5-encrypted.rar")).unwrap();
    let mut extract = |password: &str| {
        archive.set_password(password);
        archive.extract(&base, &ExtractOptions::default())
    };
    assert!(matches!(extract("Whiplash"), Err(Error::WrongPassword)));
    assert!(!base.join("one").exists());
    let _ = extract("Moonforge7").unwrap();
    assert_eq!(std::fs::read(base.join("one")).unwrap(), b"1");
    std::fs::remove_dir_all(base).unwrap();
}

/// What was possible before passwords were.
#[test]
fn limits_in_place_of_options() {
    let limits = Limits::default();
    Archive::open_with(common::data("rar5.rar"), limits).unwrap();
}
