# Changelog

As long as the version starts with 0, a change of the second number means that programs that use the
library may have to be adapted. A change of the last number does not.

## 0.3.0

- Reads archives with a password: ZIP with the old encryption and with AES, 7z, and RAR, also when
  the list of entries is encrypted. `OpenOptions::password` and `Archive::set_password` set it, and
  `Archive::check_password` tries it.
- `Error::WrongPassword` and `Error::WrongPasswordOrDamaged` are new. The second one is for formats
  where nobody can know which of the two it is.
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
