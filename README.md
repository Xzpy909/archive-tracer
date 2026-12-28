# archive-tracer
 
A Rust library that reads common archive formats, such as ZIP, tar, 7z and RAR, and writes ZIP.
 
## Status
 
All formats below can be read, and ZIP can be written. The interface can still change.
[CHANGELOG.md](CHANGELOG.md) has the changes of each version, and a program can read the version that
it uses from `archive_tracer::VERSION`.

```rust
use archive_tracer::{Archive, ExtractOptions, FileOptions, Profile, ZipWriter};

let mut archive = Archive::open("album.7z")?;
for entry in archive.entries()? {
    println!("{}", entry.path);
}
let report = archive.extract("album", &ExtractOptions::default())?;
// `report.skipped` has what was left out because it was not safe.

let mut zip = ZipWriter::create("album.zip")?;
let options = FileOptions::default().profile(Profile::Small);
zip.add_file("notes.txt", &options, std::fs::File::open("notes.txt")?)?;
zip.finish()?;
```

`cargo doc --open` shows the rest. The library needs Rust 1.88. Its only other library is
[extract-tracer](https://github.com/Xzpy909/extract-tracer), which writes the files when unpacking.
 
## Formats
 
| Format | Read | Write |
|---|---|---|
| ZIP | yes | yes |
| tar | yes | no |
| gzip, xz, bzip2 and Zstandard (`.gz`, `.xz`, `.bz2`, `.zst`), also with a tar archive inside | yes | no |
| 7z | yes | no |
| RAR, from version 3 on | yes | no |
 
Archives that are split into several files can be read, too: `album.7z.001` and the like for every
format, RAR archives, and ZIP archives with `album.z01`. Opening one of the files finds the others.
Programs that unpack themselves are read like the ZIP, 7z or RAR archive inside. They are not started.

They are in one library because they share a lot: ZIP and gzip both use DEFLATE, and xz and 7z both
use LZMA2. RAR files can only be read, because the license of the official RAR source code does not
allow using it to make a RAR compressor.
 
## Passwords

ZIP, 7z and RAR archives with a password can be read, also when the list of files is encrypted. New
archives cannot get a password.

```rust
let options = OpenOptions::default().password("Moonforge");
let archive = Archive::open_with("album.7z", options)?;
archive.check_password()?;
```

`Error::Encrypted` means that a password is needed, and `Error::WrongPassword` that it is wrong. In 7z,
RAR 3 and 4, and sometimes in old ZIP archives, nobody can tell a wrong password from damaged data. There
the error is `Error::WrongPasswordOrDamaged`.

The code for this is part of the library, like everything else. It only decrypts, so it does not
have to make keys or random numbers, and tests compare it with published values and with archives of
other programs. For writing encrypted archives, a library that experts have checked would be better.

## What it does
 
- List the contents of an archive, and unpack single files without unpacking everything, as far as
  the format allows it. In a `.tar.gz`, for example, everything before a file has to be unpacked too.
- One interface for all formats, so that a program does not have to know which one it has.
- Several compression profiles for ZIP, from very fast to as small as possible. The files follow the
  official format, so that other programs can open them.
- Archives larger than the memory of the computer.
- Verify the checksums that archives contain.
- Say when a part of an archive is missing, and still list and unpack the rest. A ZIP archive does not
  need its list of files for this, but a 7z archive does.
- Read names in old encodings. Japanese ones are recognized, and a program can choose others.
- When unpacking, a program can decide what happens to files that exist, go on after a damaged file,
  show the progress, and stop.
- A file that cannot be read to its end does not spoil a new ZIP. It is left out, and the rest goes on.
 
## Safety
 
Archives often come from strangers, so the library treats every file as untrusted:
 
- Damaged archives give errors, and never a panic.
- Files cannot be written outside the folder that you unpack to, whatever names or links the archive
  contains.
- Limits on the unpacked size, and on the memory for the list of files, protect against small archives
  that grow enormously.
- A file that exists is only replaced when the new one is complete.
 
## Speed and unsafe code
 
Speed matters here, above all for the fast profiles and for unpacking. So the library uses
`unsafe` code, for example for SIMD instructions, where measurements show that it makes a real
difference. Each such place has a comment that says why it is right, and the rest is safe Rust. The
only other use is to get memory in a way that cannot end the program when there is not enough.
 
## Related projects
 
- [taf-tracer](https://github.com/Xzpy909/taf-tracer) is for the Tracer Archive Format (`.taf`),
  which is not part of this library.
- Tracer Zip, a file manager for archives, is planned as a separate project. It will use both
  libraries.

## License and credits

You can use this library under the [MIT license](LICENSE-MIT) or the
[Apache License 2.0](LICENSE-APACHE), whichever you prefer. [NOTICE](NOTICE) has the copyright, and
the other projects that this one uses.
