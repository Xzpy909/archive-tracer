//! Unpacks xz files.

use super::filter::{Branch, Filter, Filtered};
use super::input::Input;
use super::lzma::Lzma2Decoder;
use super::window::{Decoded, Window};
use crate::checksum::{Sha256, crc32, crc64};
use crate::error::{Error, Result, corrupt, unsupported};
use std::io::{self, Read};

pub(crate) const MAGIC: [u8; 6] = *b"\xFD7zXZ\0";

/// The filters of a block around its LZMA2 data.
enum Chain<R> {
    Lzma2(Box<Decoded<Lzma2Decoder<R>>>),
    Filtered(Box<Filtered<Chain<R>>>),
}

impl<R: Read> Chain<R> {
    fn into_input(self) -> Input<R> {
        match self {
            Chain::Lzma2(d) => d.into_decoder().into_input(),
            Chain::Filtered(f) => f.into_inner().into_input(),
        }
    }
}

impl<R: Read> Read for Chain<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match self {
            Chain::Lzma2(d) => d.read(out),
            Chain::Filtered(f) => f.read(out),
        }
    }
}

enum Check {
    None,
    Crc32(u32),
    Crc64(u64),
    Sha256(Box<Sha256>),
    /// One that has no meaning yet, which is as long as this.
    Unknown,
}

impl Check {
    fn new(kind: u8) -> Self {
        match kind {
            0 => Check::None,
            1 => Check::Crc32(0),
            4 => Check::Crc64(0),
            10 => Check::Sha256(Box::new(Sha256::new())),
            _ => Check::Unknown,
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Check::Crc32(c) => *c = crc32(*c, data),
            Check::Crc64(c) => *c = crc64(*c, data),
            Check::Sha256(s) => s.update(data),
            Check::None | Check::Unknown => {}
        }
    }

    fn matches(self, expected: &[u8]) -> bool {
        match self {
            Check::Crc32(c) => c.to_le_bytes() == expected,
            Check::Crc64(c) => c.to_le_bytes() == expected,
            Check::Sha256(s) => s.finish() == expected,
            Check::None | Check::Unknown => true,
        }
    }
}

struct Block<R> {
    chain: Chain<R>,
    check: Check,
    /// Where the header started.
    start: u64,
    header_size: u64,
    packed: Option<u64>,
    unpacked: Option<u64>,
    size: u64,
}

enum State<R> {
    Stream(Input<R>),
    Block(Box<Block<R>>),
    Done,
}

/// Reads what all streams in an xz file contain.
pub(crate) struct Xz<R> {
    state: State<R>,
    first: bool,
    /// Whether the header of a stream was read, but not its end.
    in_stream: bool,
    check: u8,
    /// The sizes of the blocks so far, to compare with the index.
    blocks: Vec<(u64, u64)>,
    max_memory: u64,
}

fn check_size(kind: u8) -> usize {
    match kind {
        0 => 0,
        _ => 4 << ((kind - 1) / 3),
    }
}

/// Reads a number of variable length.
fn number(mut next: impl FnMut() -> Result<u8>) -> Result<u64> {
    let mut v = 0;
    for i in 0..9 {
        let b = next()?;
        v |= (b as u64 & 127) << (7 * i);
        if b < 128 {
            if b == 0 && i > 0 {
                break;
            }
            return Ok(v);
        }
    }
    corrupt("impossible number in an xz file")
}

impl<R: Read> Xz<R> {
    pub(crate) fn new(src: R, max_memory: u64) -> Self {
        Xz {
            state: State::Stream(Input::new(src)),
            first: true,
            in_stream: false,
            check: 0,
            blocks: Vec::new(),
            max_memory,
        }
    }

    fn stream_header(&mut self, input: &mut Input<R>) -> Result<bool> {
        if !self.first {
            // Zeros can follow a stream, and then another one.
            loop {
                if input.is_at_end()? {
                    return Ok(false);
                }
                if input.buf[input.pos] != 0 {
                    input.ensure(MAGIC.len())?;
                    if input.buf[input.pos..input.pos + MAGIC.len()] == MAGIC {
                        break;
                    }
                    // Something else can follow, which is not of any use. But if there is another
                    // stream in it, the data before that is damaged.
                    if input.rest_has(&MAGIC)? {
                        return corrupt("wrong data between the streams of an xz file");
                    }
                    return Ok(false);
                }
                if input.array::<4>()? != [0; 4] {
                    return corrupt("wrong padding in an xz file");
                }
            }
        }
        self.first = false;
        if input.array()? != MAGIC {
            return corrupt("not an xz stream");
        }
        let flags = input.array::<2>()?;
        if crc32(0, &flags) != u32::from_le_bytes(input.array()?) {
            return corrupt("wrong header of an xz stream");
        }
        if flags[0] != 0 || flags[1] > 15 {
            return unsupported("unknown flags in an xz file");
        }
        self.check = flags[1];
        Ok(true)
    }

    fn block_header(&mut self, mut input: Input<R>) -> Result<Block<R>> {
        let start = input.consumed();
        let first = input.byte()?;
        let header_size = (first as usize + 1) * 4;
        let mut header = [0; 1024];
        header[0] = first;
        input.exact(&mut header[1..header_size])?;
        let (header, crc) = header[..header_size].split_at(header_size - 4);
        if crc32(0, header).to_le_bytes() != crc {
            return corrupt("wrong header of an xz block");
        }
        let flags = header[1];
        if flags & 0x3C != 0 {
            return unsupported("unknown flags in an xz file");
        }
        let mut rest = header[2..].iter();
        let mut next = || {
            rest.next()
                .copied()
                .ok_or(Error::Corrupt("wrong header of an xz block"))
        };
        let packed = if flags & 0x40 != 0 {
            Some(number(&mut next)?)
        } else {
            None
        };
        let unpacked = if flags & 0x80 != 0 {
            Some(number(&mut next)?)
        } else {
            None
        };
        let mut filters = Vec::new();
        let mut dictionary = None;
        for _ in 0..=flags & 3 {
            if dictionary.is_some() {
                return corrupt("wrong order of filters in an xz block");
            }
            let id = number(&mut next)?;
            let size = number(&mut next)?;
            let mut properties = Vec::new();
            for _ in 0..size {
                properties.push(next()?);
            }
            let kind = match (id, &properties[..]) {
                (0x21, &[d]) => {
                    dictionary = Some(Lzma2Decoder::<R>::dictionary_size(d)?);
                    continue;
                }
                (3, &[distance]) => {
                    filters.push(Filter::delta(distance as usize + 1));
                    continue;
                }
                (4, _) => Branch::X86,
                (5, _) => Branch::Ppc,
                (6, _) => Branch::Ia64,
                (7, _) => Branch::Arm,
                (8, _) => Branch::ArmThumb,
                (9, _) => Branch::Sparc,
                (10, _) => Branch::Arm64,
                _ => return unsupported(format!("xz filter {id:#x}")),
            };
            let address = match properties[..] {
                [] => 0,
                [a, b, c, d] => u32::from_le_bytes([a, b, c, d]),
                _ => return corrupt("wrong properties of an xz filter"),
            };
            filters.push(Filter::branch(kind, address));
        }
        let Some(dictionary) = dictionary else {
            return corrupt("an xz block without LZMA2");
        };
        if rest.any(|b| *b != 0) {
            return unsupported("unknown fields in an xz file");
        }
        let window = Window::new(dictionary, self.max_memory)?;
        let mut chain = Chain::Lzma2(Box::new(Decoded::new(Lzma2Decoder::new(input), window)));
        for f in filters.into_iter().rev() {
            chain = Chain::Filtered(Box::new(Filtered::new(chain, f)));
        }
        let header_size = header_size as u64;
        let check = Check::new(self.check);
        Ok(Block {
            chain,
            check,
            start,
            header_size,
            packed,
            unpacked,
            size: 0,
        })
    }

    fn block_end(&mut self, block: Block<R>) -> Result<Input<R>> {
        let Block {
            chain,
            check,
            start,
            header_size,
            packed,
            unpacked,
            size,
        } = block;
        let mut input = chain.into_input();
        let total = input.consumed() - start;
        if packed.is_some_and(|p| p != total - header_size) || unpacked.is_some_and(|u| u != size) {
            return corrupt("wrong size of an xz block");
        }
        for _ in 0..total.wrapping_neg() % 4 {
            if input.byte()? != 0 {
                return corrupt("wrong padding in an xz file");
            }
        }
        let mut expected = [0; 64];
        let expected = &mut expected[..check_size(self.check)];
        input.exact(expected)?;
        if !check.matches(expected) {
            return Err(Error::Checksum);
        }
        self.blocks.push((total + expected.len() as u64, size));
        Ok(input)
    }

    /// Compares the index at the end with the blocks that were read.
    fn index(&mut self, input: &mut Input<R>) -> Result<()> {
        let start = input.consumed();
        let mut crc = 0;
        let mut next = |input: &mut Input<R>| {
            let b = input.byte()?;
            crc = crc32(crc, &[b]);
            Ok(b)
        };
        next(input)?;
        let mut is_right = number(|| next(input))? == self.blocks.len() as u64;
        if is_right {
            for &(packed, unpacked) in &self.blocks {
                is_right &= number(|| next(input))? == packed;
                is_right &= number(|| next(input))? == unpacked;
            }
        }
        while is_right && !(input.consumed() - start).is_multiple_of(4) {
            is_right &= next(input)? == 0;
        }
        self.blocks.clear();
        if !is_right || input.array()? != crc.to_le_bytes() {
            return corrupt("wrong index of an xz file");
        }
        let size = input.consumed() - start;
        let crc = u32::from_le_bytes(input.array()?);
        let footer = input.array::<6>()?;
        let [a, b, c, d, f0, f1] = footer;
        if crc32(0, &footer) != crc
            || (u32::from_le_bytes([a, b, c, d]) as u64 + 1) * 4 != size
            || [f0, f1] != [0, self.check]
            || input.array()? != *b"YZ"
        {
            return corrupt("wrong end of an xz stream");
        }
        Ok(())
    }

    fn fill(&mut self, out: &mut [u8]) -> Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            match std::mem::replace(&mut self.state, State::Done) {
                State::Done => return Ok(0),
                State::Stream(mut input) => {
                    if !self.in_stream && !self.stream_header(&mut input)? {
                        return Ok(0);
                    }
                    input.ensure(1)?;
                    // The index starts with a zero, a block with its size.
                    self.in_stream = input.buf[input.pos] != 0;
                    self.state = if self.in_stream {
                        State::Block(Box::new(self.block_header(input)?))
                    } else {
                        self.index(&mut input)?;
                        State::Stream(input)
                    };
                }
                State::Block(mut block) => {
                    let n = block.chain.read(out)?;
                    if n > 0 {
                        block.check.update(&out[..n]);
                        block.size += n as u64;
                        self.state = State::Block(block);
                        return Ok(n);
                    }
                    self.state = State::Stream(self.block_end(*block)?);
                }
            }
        }
    }
}

impl<R: Read> Read for Xz<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        Ok(self.fill(out)?)
    }
}
