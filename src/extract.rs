//! Unpacks archives to a folder. The library extract-tracer does everything on the disk.

use crate::archive::{Archive, Walk};
use crate::entry::{Entry, EntryKind};
use crate::error::{Error, Result};
use crate::format::text;
use extract_tracer::{Details, ExtractHandler, ExtractOptions, Extractor, Item, Kind};
use std::io::Read;
use std::path::Path;

/// The longest target of a link that is read from the data of an entry.
const MAX_TARGET: u64 = 1 << 16;

/// What [`Archive::extract`] did.
pub type ExtractReport = extract_tracer::ExtractReport<Error>;

impl Item for Entry {
    fn path(&self) -> &str {
        &self.path
    }

    fn kind(&self) -> Kind {
        match self.kind {
            EntryKind::File => Kind::File,
            EntryKind::Directory => Kind::Directory,
            EntryKind::Symlink => Kind::Symlink,
            EntryKind::HardLink => Kind::HardLink,
            EntryKind::Copy => Kind::Copy,
            EntryKind::Other => Kind::Other,
        }
    }

    fn link_target(&self) -> Option<&str> {
        self.link_target.as_deref()
    }

    fn details(&self) -> Details {
        Details {
            modified: self.modified,
            created: self.created,
            mode: self.mode,
            hidden: self.hidden,
            read_only: self.read_only,
        }
    }
}

impl Archive {
    /// Unpacks everything to a folder, which is made if it does not exist.
    ///
    /// Nothing is written outside of the folder. Entries that would do that are left out, and
    /// listed in the report. After an error, the files that were complete before it stay.
    pub fn extract(
        &self,
        folder: impl AsRef<Path>,
        options: &ExtractOptions,
    ) -> Result<ExtractReport> {
        self.extract_if(folder, options, |_| true)
    }

    /// Unpacks the entries for which `wanted` returns true, like [`extract`](Self::extract).
    pub fn extract_if(
        &self,
        folder: impl AsRef<Path>,
        options: &ExtractOptions,
        mut wanted: impl FnMut(&Entry) -> bool,
    ) -> Result<ExtractReport> {
        self.extract_with(folder, options, &mut wanted)
    }

    /// Unpacks what `handler` wants, like [`extract`](Self::extract). It also decides what to do
    /// with files that exist, and gets to know how far this is.
    pub fn extract_with(
        &self,
        folder: impl AsRef<Path>,
        options: &ExtractOptions,
        handler: &mut dyn ExtractHandler<Entry>,
    ) -> Result<ExtractReport> {
        let mut x = Extractor::new(folder, options)?;
        // Going to an entry can mean to unpack a lot before it, so reading stops too.
        let result = self
            .walk_until(Some(options.stop.clone()))
            .and_then(|walk| extract(walk, &mut x, handler));
        x.finish(result, handler)
    }
}

fn extract(
    mut walk: Walk,
    x: &mut Extractor<Entry, Error>,
    handler: &mut dyn ExtractHandler<Entry>,
) -> Result<()> {
    while !x.is_stopped()
        && let Some(entry) = walk.next_entry()?
    {
        if !handler.wanted(entry) {
            continue;
        }
        let mut entry = entry.clone();
        if entry.kind == EntryKind::Symlink && entry.link_target.is_none() {
            // The target is the data.
            let mut target = Vec::new();
            if let Err(e) = walk.by_ref().take(MAX_TARGET).read_to_end(&mut target) {
                x.fail(&entry, e.into())?;
                continue;
            }
            entry.link_target = Some(text(&target));
        }
        x.entry(&entry, &mut walk, handler)?;
    }
    Ok(())
}
