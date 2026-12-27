//! Writes the files for the archives in `tests/data`. See `tests/data/README.md`.

mod common;

#[test]
#[ignore = "only needed to make new test archives"]
fn write_files() {
    let folder = std::path::PathBuf::from(std::env::var_os("FOLDER").expect("FOLDER is not set"));
    let time = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(common::TIME);
    for (path, data) in common::files() {
        let path = folder.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, data).unwrap();
        std::fs::File::open(&path)
            .unwrap()
            .set_modified(time)
            .unwrap();
    }
}
