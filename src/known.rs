//! The repository keys accepted on this machine, by URL. Shared by all clones,
//! like SSH's `known_hosts`.

use anyhow::{Context, Result};
use std::fs::{self, DirBuilder, File};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

const HEADER: &str = "\
# The repository key that fit accepts from each server repository, the ones it
# replaced, and the URL. See: git fit trust
";

/// Lines of accepted fingerprints, replaced ones, and a URL. Fingerprints are
/// separated by commas, and none at all is a dash.
pub struct Known {
    path: PathBuf,
}

/// What's known about one server repository. Newest fingerprints first.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Entry {
    /// More than one if we don't know whether replacing the key worked.
    pub accepted: Vec<String>,
    /// Keys that gave way to the accepted one. A clone that remembers one of
    /// these has merely not been used since.
    pub replaced: Vec<String>,
}

impl Entry {
    pub fn mentions(&self, id: &str) -> bool {
        self.accepted.iter().chain(&self.replaced).any(|i| i == id)
    }

    /// Accepts this key and no other. It replaced the ones accepted so far, and
    /// these.
    pub fn accept(&mut self, id: &str, others: &[String]) {
        let old = [&self.accepted, others, &self.replaced].concat();
        self.accepted = vec![id.to_owned()];
        self.replaced = vec![];
        for old in old {
            if !self.mentions(&old) {
                self.replaced.push(old);
            }
        }
    }

    /// This key never made it to the server.
    pub fn forget(&mut self, id: &str) {
        self.accepted.retain(|i| i != id);
        self.replaced.retain(|i| i != id);
    }
}

impl Known {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn get(&self, url: &str) -> Result<Option<Entry>> {
        self.find(&self.read()?, url)
    }

    /// Changes what's known about a URL. If nothing is accepted after that,
    /// forgets it.
    pub fn update(&self, url: &str, change: impl Fn(&mut Entry)) -> Result<()> {
        let changed = |text: &str| {
            let old = self.find(text, url)?.unwrap_or_default();
            let mut new = old.clone();
            change(&mut new);
            anyhow::Ok((new != old).then_some(new))
        };
        // Usually there's nothing to do. That has to work where nothing can be
        // written.
        if changed(&self.read()?)?.is_none() {
            return Ok(());
        }
        let name = || self.path.display().to_string();
        let dir = self.path.parent().context("not a file name")?;
        let mut builder = DirBuilder::new();
        let made = builder.recursive(true).mode(0o700).create(dir);
        made.with_context(name)?;
        // Other clones may be at it too.
        let lock = File::create(self.path.with_extension("lock")).with_context(name)?;
        lock.lock().with_context(name)?;
        let old = self.read()?;
        let Some(entry) = changed(&old)? else {
            return Ok(());
        };

        let mut new = match old.is_empty() {
            true => HEADER.to_owned(),
            false => String::new(),
        };
        for line in old.lines() {
            if parse(line).is_none_or(|(_, u)| u != url) {
                new += &format!("{line}\n");
            }
        }
        if !entry.accepted.is_empty() {
            let replaced = match entry.replaced.is_empty() {
                true => "-".to_owned(),
                false => entry.replaced.join(","),
            };
            new += &format!("{} {replaced} {url}\n", entry.accepted.join(","));
        }
        // If it's a link, keep it one.
        let path = fs::canonicalize(&self.path).unwrap_or_else(|_| self.path.clone());
        let mut file = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(dir))?;
        file.write_all(new.as_bytes()).with_context(name)?;
        file.as_file().sync_all().with_context(name)?;
        file.persist(path).with_context(name)?;
        Ok(())
    }

    fn find(&self, text: &str, url: &str) -> Result<Option<Entry>> {
        for (number, line) in text.lines().enumerate() {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            // Skipping it could mean accepting any key.
            let (entry, u) = parse(line).with_context(|| {
                let file = self.path.display();
                format!("line {} of {file} makes no sense", number + 1)
            })?;
            if u == url {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    fn read(&self) -> Result<String> {
        match fs::read_to_string(&self.path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(String::new()),
            text => text.with_context(|| self.path.display().to_string()),
        }
    }
}

fn parse(line: &str) -> Option<(Entry, &str)> {
    let mut fields = line.splitn(3, ' ');
    let mut ids = || -> Option<Vec<String>> {
        match fields.next()? {
            "-" => Some(vec![]),
            ids => {
                let all: Vec<String> = ids.split(',').map(str::to_owned).collect();
                all.iter().all(|id| is_fingerprint(id)).then_some(all)
            }
        }
    };
    let entry = Entry {
        accepted: ids()?,
        replaced: ids()?,
    };
    let url = fields.next()?;
    (!entry.accepted.is_empty() && !url.is_empty()).then_some((entry, url))
}

fn is_fingerprint(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> String {
        format!("{n:032x}")
    }

    #[test]
    fn keeps_one_entry_per_url() {
        let dir = tempfile::tempdir().unwrap();
        let known = Known::new(dir.path().join("fit/known_keys"));
        assert_eq!(known.get("a").unwrap(), None);
        // Doesn't even make the directory.
        known.update("a", |_| {}).unwrap();
        known.update("a", |e| e.forget(&id(1))).unwrap();
        assert!(!dir.path().join("fit").exists());

        known.update("a", |e| e.accept(&id(1), &[])).unwrap();
        let both = Entry {
            accepted: vec![id(2), id(1)],
            replaced: vec![],
        };
        known.update("with a space", |e| *e = both.clone()).unwrap();
        known.update("a", |e| e.accept(&id(3), &[id(2)])).unwrap();
        let a = known.get("a").unwrap().unwrap();
        assert_eq!((a.accepted, a.replaced), (vec![id(3)], vec![id(1), id(2)]));
        assert_eq!(known.get("with a space").unwrap(), Some(both));
        assert_eq!(known.get("space").unwrap(), None);
        // Going back is possible, if it's wanted.
        known.update("a", |e| e.accept(&id(1), &[])).unwrap();
        let a = known.get("a").unwrap().unwrap();
        assert_eq!((a.accepted, a.replaced), (vec![id(1)], vec![id(3), id(2)]));
        known.update("a", |e| e.forget(&id(1))).unwrap();
        assert_eq!(known.get("a").unwrap(), None);
        let text = fs::read_to_string(&known.path).unwrap();
        assert_eq!(
            text,
            format!("{HEADER}{},{} - with a space\n", id(2), id(1))
        );
    }

    #[test]
    fn does_not_overlook_what_it_can_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let known = Known::new(dir.path().join("known_keys"));
        for line in ["what", "- - url", "abc - url", &format!("{} url", id(1))] {
            fs::write(&known.path, format!("# fine\n\n{line}\n")).unwrap();
            let error = known.get("url").unwrap_err().to_string();
            assert!(error.contains("line 3 of "), "{error}");
            assert!(known.update("url", |e| e.accept(&id(1), &[])).is_err());
        }
    }
}
