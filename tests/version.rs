//! The version that programs see is the one that the changelog describes.

#[test]
fn changelog_is_up_to_date() {
    let newest = include_str!("../CHANGELOG.md")
        .lines()
        .find_map(|l| l.strip_prefix("## "));
    assert_eq!(newest, Some(archive_tracer::VERSION));
}
