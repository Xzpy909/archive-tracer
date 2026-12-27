# Archives for the tests

All of these contain the files that `tests/common/mod.rs` makes, and a link. `calypso.txt.gz` and
`program.bin.xz` contain one of the files, and `gnu.tar` only the small ones.

They were made by Info-ZIP 3.0, GNU tar 1.35, gzip, XZ Utils, 7-Zip 23.01 and RAR 6.23. To make
more, write the files to a folder with

```sh
FOLDER=/tmp/files cargo test --test make_data -- --ignored
ln -s calypso.txt /tmp/files/Moonforge/link
```
