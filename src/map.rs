//! Remembers which plaintext object became which encrypted one.
//!
//! Only a cache: every entry can be recomputed from the objects themselves.
//! On disk it is a flat, append-only list of (plain, encrypted) id pairs.

use crate::git::Oid;
use anyhow::Result;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const RECORD: usize = 40;

pub struct Map {
    file: File,
    loaded: u64,
    to_enc: HashMap<Oid, Oid>,
    to_plain: HashMap<Oid, Oid>,
    unsaved: Vec<u8>,
}

impl Map {
    pub fn open(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let mut map = Self {
            file,
            loaded: 0,
            to_enc: HashMap::new(),
            to_plain: HashMap::new(),
            unsaved: vec![],
        };
        map.refresh()?;
        Ok(map)
    }

    /// Picks up what other processes saved. Call with the lock held.
    pub fn refresh(&mut self) -> Result<()> {
        let mut buf = vec![];
        self.file.seek(SeekFrom::Start(self.loaded))?;
        self.file.read_to_end(&mut buf)?;
        // An interrupted save can leave part of a record; `save` overwrites it.
        for r in buf.as_chunks::<RECORD>().0 {
            let plain = Oid(r[..20].try_into().expect("20 bytes"));
            let enc = Oid(r[20..].try_into().expect("20 bytes"));
            self.to_enc.insert(plain, enc);
            self.to_plain.insert(enc, plain);
            self.loaded += RECORD as u64;
        }
        Ok(())
    }

    pub fn enc(&self, plain: Oid) -> Option<Oid> {
        self.to_enc.get(&plain).copied()
    }

    pub fn plain(&self, enc: Oid) -> Option<Oid> {
        self.to_plain.get(&enc).copied()
    }

    pub fn insert(&mut self, plain: Oid, enc: Oid) {
        let known = self.to_plain.insert(enc, plain) == Some(plain);
        if !known || self.to_enc.get(&plain) != Some(&enc) {
            self.to_enc.insert(plain, enc);
            self.unsaved.extend_from_slice(&plain.0);
            self.unsaved.extend_from_slice(&enc.0);
        }
    }

    /// Call with the lock held, once the encrypted objects are stored.
    pub fn save(&mut self) -> Result<()> {
        self.file.seek(SeekFrom::Start(self.loaded))?;
        self.file.write_all(&self.unsaved)?;
        self.loaded += self.unsaved.len() as u64;
        self.unsaved.clear();
        Ok(())
    }
}
