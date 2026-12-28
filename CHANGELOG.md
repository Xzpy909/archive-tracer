# Changelog

As long as the version starts with 0, a change of the second number means that programs that use the
library may have to be adapted. A change of the last number does not.

## 0.3.0

- Reads archives with a password: ZIP with the old encryption and with AES, 7z, and RAR, also when
  the list of entries is encrypted. `OpenOptions::password` and `Archive::set_password` set it, and
  `Archive::check_password` tries it.
- `Error::WrongPassword` and `Error::WrongPasswordOrDamaged` are new. The second one is for formats
  where nobody can know which of the two it is.
- Old names in Japanese ZIP and RAR archives are recognized. `Archive::set_name_encoding` chooses
  another encoding for old names, such as those of Central Europe.
- If a list of entries is damaged or cut off, `Archive::entries`, `Walk::next_entry` and unpacking
  give an error at its end. ZIP and RAR archives looked complete before. `Archive::known_entries` has
  the entries that could be found, also for tar archives.
- Images of disks and other files that start with zeros are not taken for empty tar archives any more.
- Files without a name in a 7z archive get the name of the archive.
- `Entry` has `created`, `hidden` and `read_only`, and unpacking on Windows sets them.
- `Entry::local_time` says that a time has no time zone, and `Archive::set_local_time` corrects such
  times.
- `Error::RatioExceeded` is new, and was `Error::LimitExceeded` before. After it, a program can ask,
  and go on with `Archive::set_limits`.
- `Archive::open` reads archives that are split into several files, from any of them.
  `Archive::volumes` has their paths, and `Error::MissingVolume` the name of one that is missing.
- The entries of a ZIP archive can be found without its list, if that is damaged or cut off.
- What was unpacked before damaged data is not lost any more. This is up to 256 KiB, which could be
  several files in a `.tar.gz`.
- Something else behind the data of a gzip or xz file is ignored.
- Reads `.bz2`, `.tar.bz2`, `.zst` and `.tar.zst`, and Zstandard inside of ZIP and 7z archives.
  `Format::Bzip2`, `Format::TarBz2`, `Format::Zstd` and `Format::TarZst` are new.
- Reads 7z and RAR archives inside of programs that unpack them, as it did with ZIP archives.
- Changed: `Error::Encrypted` now means that a password is needed, and that there is none.
- Changed: `Archive::open_with` and `Archive::from_reader` take `OpenOptions` or, as before, `Limits`.
  `Default::default()` has to say which of them it means.

## 0.2.0

- `VERSION` has the version of the library, so that programs can show it.
- When unpacking, a file that exists is only replaced when the new one is complete.
- `Archive::extract_with` lets a program decide what happens to files that exist, go on after a
  damaged file, show the progress, and stop.
- `Limits::max_list_memory` limits the memory for the list of files.
- A file that cannot be read to its end is left out of a new ZIP, and the rest goes on.
  `ZipWriter::discard_file` does the same for data that is written in pieces.
- On Windows, links that are not allowed no longer end the unpacking, names that only differ in upper
  and lower case do not replace each other, and folders keep their dates.
- Changed: the field `ExtractOptions::overwrite` is gone. The method with this name still works.
- Changed: the library extract-tracer is needed now.

## 0.1.0

- Reads ZIP, gzip, tar, xz, 7z and RAR, and writes ZIP.
