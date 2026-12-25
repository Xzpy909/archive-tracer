# archive-tracer
 
A Rust library that reads and writes common archive formats, such as ZIP, tar and 7z.
 
## Status
 
Just started. There is no code yet, and this page describes the plan.
 
## Formats
 
These are planned, roughly in this order:
 
| Format | Read | Write |
|---|---|---|
| ZIP | yes | yes |
| gzip (`.gz`) | yes | yes |
| tar, also as `.tar.gz` and `.tar.xz` | yes | yes |
| xz | yes | yes |
| 7z | yes | yes |
| RAR | yes | no |
 
They are in one library because they share a lot: ZIP and gzip both use DEFLATE, and xz and 7z both
use LZMA2. RAR files can only be read, because the license of the official RAR source code does not
allow using it to make a RAR compressor.
 
## What it will do
 
- List the contents of an archive, and unpack single files without unpacking everything, as far as
  the format allows it. In a `.tar.gz`, for example, everything before a file has to be unpacked too.
- One interface for all formats, so that a program does not have to know which one it has.
- Several compression profiles, from very fast to as small as possible. The files will follow the
  official formats, so that other programs can open them.
- Archives larger than the memory of the computer.
- Verify the checksums that archives contain.
 
## Safety
 
Archives often come from strangers, so the library will treat every file as untrusted:
 
- Damaged archives give errors, and never a panic.
- Files cannot be written outside the folder that you unpack to, whatever names or links the archive
  contains.
- Limits on the unpacked size protect against small archives that grow enormously.
 
## Speed and unsafe code
 
Speed matters here, above all for the fast profiles and for unpacking. So the library may use
`unsafe` code, for example for SIMD instructions, where measurements show that it makes a real
difference. Each such place will have a comment that says why it is right, and the rest will be safe
Rust.
 
## Related projects
 
- [taf-tracer](https://github.com/Xzpy909/taf-tracer) is for the Tracer Archive Format (`.taf`),
  which is not part of this library.
- Tracer Zip, a file manager for archives, is planned as a separate project. It will use both
  libraries.
