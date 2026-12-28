//! gzip files.

use super::until_zero;
use crate::checksum::crc32;
use crate::codec::inflate::Inflate;
use crate::codec::input::Input;
use crate::codec::window::Decoded;
use crate::error::{Error, Result, corrupt, unsupported};
use std::io::{self, Read};

/// What the header of a gzip file says.
pub(crate) struct Header {
    /// Officially in Latin-1.
    pub(crate) name: Option<Vec<u8>>,
    pub(crate) time: u32,
}

fn header<R: Read>(input: &mut Input<R>) -> Result<Header> {
    let h = input.array::<10>()?;
    if h[..2] != [0x1F, 0x8B] {
        return corrupt("not a gzip header");
    }
    if h[2] != 8 || h[3] & 0xE0 != 0 {
        return unsupported("unknown kind of gzip file");
    }
    let mut crc = crc32(0, &h);
    let mut next = |input: &mut Input<R>| {
        let b = input.byte()?;
        crc = crc32(crc, &[b]);
        Ok::<_, Error>(b)
    };
    let mut name = None;
    if h[3] & 4 != 0 {
        let len = next(input)? as u16 | (next(input)? as u16) << 8;
        for _ in 0..len {
            next(input)?;
        }
    }
    for flag in [8, 16] {
        if h[3] & flag != 0 {
            let mut field = Vec::new();
            loop {
                match next(input)? {
                    0 => break,
                    // Longer names or comments are not of any use, but not wrong either.
                    b if field.len() < 1 << 16 => field.push(b),
                    _ => {}
                }
            }
            if flag == 8 {
                name = Some(until_zero(&field).to_vec());
            }
        }
    }
    if h[3] & 2 != 0 && input.array()? != (crc as u16).to_le_bytes() {
        return corrupt("wrong checksum of a gzip header");
    }
    Ok(Header {
        name,
        time: u32::from_le_bytes([h[4], h[5], h[6], h[7]]),
    })
}

/// Reads what all parts of a gzip file contain.
pub(crate) struct Gzip<R> {
    data: Decoded<Inflate<R>>,
    crc: u32,
    size: u32,
    done: bool,
}

impl<R: Read> Gzip<R> {
    pub(crate) fn new(src: R) -> Result<(Self, Header)> {
        let mut inflate = Inflate::new(src, false);
        let header = header(inflate.input()?)?;
        let data = Decoded::new(inflate, Inflate::<R>::window()?);
        Ok((
            Gzip {
                data,
                crc: 0,
                size: 0,
                done: false,
            },
            header,
        ))
    }

    fn end_of_part(&mut self) -> Result<()> {
        let input = self.data.decoder().input()?;
        let crc = u32::from_le_bytes(input.array()?);
        let size = u32::from_le_bytes(input.array()?);
        if (crc, size) != (self.crc, self.size) {
            return Err(Error::Checksum);
        }
        // There can be zeros at the end, or another part.
        while !input.is_at_end()? {
            if input.buf[input.pos] != 0 {
                input.ensure(2)?;
                if input.buf[input.pos..input.pos + 2] != [0x1F, 0x8B] {
                    // Something else can follow, which is not of any use. But if there is another
                    // part in it, the data before that is damaged.
                    if input.rest_has(&[0x1F, 0x8B, 8])? {
                        return corrupt("wrong data between the parts of a gzip file");
                    }
                    break;
                }
                header(input)?;
                self.data.decoder().restart();
                self.data.restart();
                (self.crc, self.size) = (0, 0);
                return Ok(());
            }
            input.pos += 1;
        }
        self.done = true;
        Ok(())
    }
}

impl<R: Read> Read for Gzip<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while !self.done && !out.is_empty() {
            let n = self.data.read(out)?;
            if n > 0 {
                self.crc = crc32(self.crc, &out[..n]);
                self.size = self.size.wrapping_add(n as u32);
                return Ok(n);
            }
            self.end_of_part()?;
        }
        Ok(0)
    }
}
