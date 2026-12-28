//! The compression methods inside the archives.

pub(crate) mod bcj2;
pub(crate) mod bzip2;
pub(crate) mod deflate;
pub(crate) mod filter;
pub(crate) mod huffman;
pub(crate) mod inflate;
pub(crate) mod input;
pub(crate) mod lzma;
pub(crate) mod ppmd;
pub(crate) mod rar;
pub(crate) mod window;
pub(crate) mod xz;
pub(crate) mod zstd;
