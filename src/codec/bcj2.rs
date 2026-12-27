//! Unpacks BCJ2, a filter of 7z for x86 programs that keeps the targets of jumps in two streams
//! of their own.

use super::input::Input;
use crate::error::{Result, corrupt};
use std::io::{self, Read};

pub(crate) struct Bcj2<R> {
    main: Input<R>,
    call: Input<R>,
    jump: Input<R>,
    choice: Input<R>,
    probs: [u16; 258],
    range: u32,
    code: u32,
    previous: u8,
    /// A target of which not all was read yet.
    target: [u8; 4],
    target_left: usize,
    position: u32,
    started: bool,
}

impl<R: Read> Bcj2<R> {
    pub(crate) fn new([main, call, jump, choice]: [R; 4]) -> Self {
        Bcj2 {
            main: Input::new(main),
            call: Input::new(call),
            jump: Input::new(jump),
            choice: Input::new(choice),
            probs: [1024; 258],
            range: !0,
            code: 0,
            previous: 0,
            target: [0; 4],
            target_left: 0,
            position: 0,
            started: false,
        }
    }

    /// Whether the jump that was just read has its target in another stream.
    fn is_converted(&mut self, b: u8) -> Result<bool> {
        let index = match b {
            0xE8 => self.previous as usize,
            0xE9 => 256,
            _ => 257,
        };
        if self.range < 1 << 24 {
            self.range <<= 8;
            self.code = self.code << 8 | self.choice.byte()? as u32;
        }
        let p = &mut self.probs[index];
        let bound = (self.range >> 11) * *p as u32;
        if self.code < bound {
            self.range = bound;
            *p += (2048 - *p) >> 5;
            Ok(false)
        } else {
            self.range -= bound;
            self.code -= bound;
            *p -= *p >> 5;
            Ok(true)
        }
    }

    fn fill(&mut self, out: &mut [u8]) -> Result<usize> {
        if !self.started {
            let [first, code @ ..] = self.choice.array::<5>()?;
            if first != 0 {
                return corrupt("wrong start of BCJ2 data");
            }
            self.code = u32::from_be_bytes(code);
            self.started = true;
        }
        let mut n = 0;
        while n < out.len() {
            if self.target_left > 0 {
                out[n] = self.target[4 - self.target_left];
                self.target_left -= 1;
                n += 1;
                continue;
            }
            if self.main.is_at_end()? {
                break;
            }
            let b = self.main.byte()?;
            out[n] = b;
            n += 1;
            self.position = self.position.wrapping_add(1);
            if (b & 0xFE == 0xE8 || (self.previous == 0x0F && b & 0xF0 == 0x80))
                && self.is_converted(b)?
            {
                let from = if b == 0xE8 {
                    &mut self.call
                } else {
                    &mut self.jump
                };
                let target = u32::from_be_bytes(from.array()?);
                self.position = self.position.wrapping_add(4);
                self.target = target.wrapping_sub(self.position).to_le_bytes();
                self.target_left = 4;
                self.previous = self.target[3];
                continue;
            }
            self.previous = b;
        }
        Ok(n)
    }
}

impl<R: Read> Read for Bcj2<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        Ok(self.fill(out)?)
    }
}
