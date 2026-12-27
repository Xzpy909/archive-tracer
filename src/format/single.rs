//! Files that only contain packed data, as if it was an archive with one entry.

use super::{Cursor, DynRead};
use crate::entry::Entry;
use crate::error::Result;
use std::io;

pub(crate) struct SingleCursor {
    entry: Option<Entry>,
    data: DynRead,
}

impl SingleCursor {
    pub(crate) fn new(entry: Entry, data: DynRead) -> Self {
        SingleCursor {
            entry: Some(entry),
            data,
        }
    }
}

impl Cursor for SingleCursor {
    fn next(&mut self) -> Result<Option<Entry>> {
        let entry = self.entry.take();
        if entry.is_none() {
            self.data = Box::new(io::empty());
        }
        Ok(entry)
    }

    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.data.read(out)
    }
}
