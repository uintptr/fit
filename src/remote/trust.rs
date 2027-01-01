//! Which repository key to accept from the server.
//!
//! Anyone can encrypt a key of their own choosing to our public key. If the
//! server swaps the key, using the new one would hand over whatever we push next.

use super::Remote;
use super::url::{file_name, is_local, unique_name, without_password};
use crate::identity::Note;
use crate::known::{Entry, Known};
use anyhow::{Context, Result, bail, ensure};
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

/// What we remember about the server repository's key.
pub(super) struct Memory {
    /// Together with all other clones on this machine.
    shared: Option<Entry>,
    /// In this clone: the fingerprints it accepts, newest first.
    clone: Option<Vec<String>>,
}

impl Memory {
    /// What all clones know, if it builds on what this one knows. It can also
    /// come from a clone that had nothing to compare the server's key with, and
    /// that's no reason to drop a key that has proven itself here.
    fn shared(&self) -> Option<&Entry> {
        let entry = self.shared.as_ref()?;
        let fits = match self.clone.as_deref() {
            None | Some([]) => true,
            Some(ids) => ids.iter().any(|id| entry.mentions(id)),
        };
        fits.then_some(entry)
    }

    fn can_share(&self) -> bool {
        self.shared.is_none() || self.shared().is_some()
    }

    /// Fingerprints of the keys to accept. None before the first contact. More
    /// than one, newest first, if we don't know whether replacing it worked.
    pub fn accepted(&self) -> Option<&[String]> {
        match self.shared() {
            // The clone may not have been used since the key was rotated.
            Some(entry) => Some(&entry.accepted),
            None => self.clone.as_deref(),
        }
    }

    /// Keys that the accepted one has replaced.
    fn replaced(&self) -> &[String] {
        self.shared().map_or(&[], |entry| &entry.replaced)
    }

    /// Whether this clone can have things that were encrypted with another key.
    fn is_behind(&self, id: &str) -> bool {
        self.clone.as_ref().is_some_and(|ids| *ids != [id])
    }

    /// All keys that the repository has had, as far as we know.
    pub fn history(&self) -> Vec<String> {
        [self.accepted().unwrap_or_default(), self.replaced()].concat()
    }
}

impl Remote {
    /// Opens the key in the mirror, if there is one, and checks that it's the
    /// one we know. `start_over` accepts that there's none any more.
    pub(super) fn unlock(&mut self, start_over: bool) -> Result<()> {
        self.key = None;
        let memory = self.memory()?;
        let Some(key) = self.open_key()? else {
            ensure!(
                start_over || memory.accepted().is_none(),
                "the repository on the server is gone: it has been emptied or recreated.\n\
                 To set it up again, with a new key and only the people you add, run\n\
                 \x20 git fit init [--add <key>]... {}",
                self.init_arguments()
            );
            return Ok(());
        };
        let id = key.cipher.id().to_owned();
        let known = match memory.accepted() {
            None => {
                self.check_first_contact(&id)?;
                true
            }
            // If there are others, we replaced the key but didn't hear back. Now
            // that we know it worked, the old one is no good any more.
            Some([first, ..]) if *first == id => true,
            // The other way around, it may still be about to work.
            Some(ids) if ids.contains(&id) => {
                self.key = Some(key);
                return Ok(());
            }
            Some(_) => self.is_successor(&id, &memory)?,
        };
        if !known {
            let argument = match &memory.clone {
                Some(_) => self.argument(),
                // Git deletes a new clone if this fails.
                None => format!(" fit::{}", self.url_to_type()),
            };
            bail!(
                "the repository key on the server has CHANGED since last time.\n\
                 If it was rotated, and `git fit rotate` showed the fingerprint\n\
                 \x20 {id}\n\
                 then accept it with\n\
                 \x20 git fit trust {id}{argument}\n\
                 Otherwise, someone may be trying to read what you push."
            );
        }
        if memory.accepted().is_some_and(|ids| !ids.contains(&id)) {
            eprintln!("fit: the repository key was rotated, with one of your identities");
        }
        self.settle(&id, &memory)?;
        self.key = match memory.is_behind(&id) {
            true => {
                drop(key);
                self.clean_up();
                self.open_key()?
            }
            false => Some(key),
        };
        Ok(())
    }

    /// Accepts the key now on the server, if it has this fingerprint. Otherwise
    /// returns the one it has.
    pub fn trust(&mut self, fingerprint: &str) -> Result<Option<String>> {
        let _lock = self.lock()?;
        self.update_mirror()?;
        let key = self
            .open_key()?
            .context("nothing has been pushed there yet")?;
        if key.cipher.id() != fingerprint {
            return Ok(Some(key.cipher.id().to_owned()));
        }
        drop(key);
        let memory = self.memory()?;
        let others = memory.clone.as_deref().unwrap_or_default();
        // The user has the last word, whatever anyone knew before.
        let shared = self.share(|entry| entry.accept(fingerprint, others));
        if self.temp.is_some() {
            shared.context("there's no clone here either to remember the key")?;
        } else if let Err(e) = shared {
            warn_not_shared(&e);
        }
        self.remember(&[fingerprint.to_owned()])?;
        if memory.is_behind(fingerprint) {
            self.clean_up();
        }
        Ok(None)
    }

    // ---- memory ----

    pub(super) fn memory(&self) -> Result<Memory> {
        let shared = match self.known() {
            Ok(known) => known.get(&self.unique_name())?,
            // There's nowhere to keep it.
            Err(_) => None,
        };
        let clone = match fs::read_to_string(self.dir.join("trusted")) {
            Ok(ids) => Some(ids.lines().map(str::to_owned).collect()),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(e).context("can't read the trusted fingerprint"),
        };
        Ok(Memory { shared, clone })
    }

    /// From now on, accepts the server's current key and no other.
    fn settle(&self, id: &str, seen: &Memory) -> Result<()> {
        if seen.can_share() {
            let before = seen.shared.clone().unwrap_or_default();
            let others = seen.clone.as_deref().unwrap_or_default();
            let shared = self.share(|entry| {
                // If it's different by now, another clone is ahead of us.
                if *entry == before {
                    entry.accept(id, others);
                }
            });
            // Once is enough.
            if let (Err(e), None) = (shared, &seen.clone) {
                warn_not_shared(&e);
            }
        }
        self.remember(&[id.to_owned()])
    }

    /// Before the server gets a new key: accepts both, until we know which one
    /// it has.
    pub(super) fn expect(&self, new: &str) -> Result<()> {
        let seen = self.memory()?;
        let old = seen.accepted().unwrap_or_default();
        if seen.can_share() {
            let shared = self.share(|entry| {
                if entry.accepted.is_empty() {
                    entry.accepted = old.to_vec();
                }
                if !entry.mentions(new) {
                    entry.accepted.insert(0, new.to_owned());
                }
            });
            if let Err(e) = shared {
                warn_not_shared(&e);
            }
        }
        self.remember(&[&[new.to_owned()], old].concat())
    }

    /// The server has the new key. The old one is no good from here on, even if
    /// the server brings it back.
    pub(super) fn confirm(&self, new: &str) -> Result<()> {
        self.remember(&[new.to_owned()])?;
        self.share(|entry| {
            if entry.mentions(new) {
                entry.accept(new, &[]);
            }
        })
    }

    /// The new key never got to the server.
    pub(super) fn forget(&self, new: &str) -> Result<()> {
        let mut clone = self.memory()?.clone.unwrap_or_default();
        clone.retain(|id| id != new);
        self.remember(&clone)?;
        self.share(|entry| entry.forget(new))
    }

    /// Keeps these fingerprints in the clone. With none, the next contact is the
    /// first again.
    fn remember(&self, ids: &[String]) -> Result<()> {
        let path = self.dir.join("trusted");
        let text = ids.join("\n");
        match fs::read_to_string(&path) {
            Ok(now) if now == text && !ids.is_empty() => return Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound && ids.is_empty() => return Ok(()),
            _ => {}
        }
        if ids.is_empty() {
            return Ok(fs::remove_file(path)?);
        }
        let new = self.dir.join("trusted.new");
        let mut file = File::create(&new)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        Ok(fs::rename(new, path)?)
    }

    /// Changes what all clones on this machine know.
    fn share(&self, change: impl Fn(&mut Entry)) -> Result<()> {
        self.known()?.update(&self.unique_name(), change)
    }

    fn known(&self) -> Result<Known> {
        Ok(Known::new(config_dir()?.join("known_keys")))
    }

    /// Deletes what was encrypted with older keys. No key may be open.
    fn clean_up(&self) {
        if let Err(e) = self.forget_objects() {
            // It only takes up space.
            eprintln!("fit: warning: {}: {e:#}", self.leftovers());
        }
    }

    /// What to call the server repository in identity files.
    pub(super) fn place(&self) -> String {
        without_password(&self.absolute_url())
    }

    /// What to call it where mixing it up with another one would be bad.
    fn unique_name(&self) -> String {
        unique_name(&self.absolute_url())
    }

    /// Relative paths mean something else in every directory.
    fn absolute_url(&self) -> String {
        if !is_local(&self.url) {
            return self.url.clone();
        }
        let path = Path::new(&self.url);
        let full = fs::canonicalize(path).or_else(|_| std::path::absolute(path));
        let full = full.unwrap_or_else(|_| path.to_owned());
        full.to_string_lossy().into_owned()
    }

    // ---- what identities say ----

    /// Whether this key replaced one that we accept: then the user's identity for
    /// it says so. Never the other way around, so a server can't go back to a key
    /// that may have leaked.
    fn is_successor(&self, id: &str, memory: &Memory) -> Result<bool> {
        let notes = self.identities()?.notes()?;
        let is_old = |id: &str| {
            memory.replaced().iter().any(|i| i == id)
                || notes.iter().any(|n| n.replaces.iter().any(|i| i == id))
        };
        let known = memory.accepted().unwrap_or_default();
        let mut made_for_it = notes.iter().filter(|n| n.key == id);
        Ok(!is_old(id) && made_for_it.any(|n| n.replaces.iter().any(|i| known.contains(i))))
    }

    /// Without any memory of this server, all we have to go by is what identity
    /// files say. All of them, whether or not they open the key: the server
    /// picks who can.
    fn check_first_contact(&self, id: &str) -> Result<()> {
        let identities = self.identities()?;
        identities
            .check_readable()
            .context("can't check which key to expect from the server")?;
        let mut notes = identities.notes()?;
        notes.retain(|n| !n.key.is_empty());
        let replaces = |n: &Note, id: &str| n.replaces.iter().any(|i| i == id);
        // Rotating leaves the old identity behind. It no longer counts. There can
        // still be several that do, for example if two people took turns.
        let current = || {
            let is_old = |n: &Note| notes.iter().any(|m| replaces(m, &n.key));
            notes.iter().filter(move |n| !is_old(n))
        };

        let place = self.place();
        let mut expected: Vec<&Note> = current().filter(|n| n.url == place).collect();
        let is_certain = !expected.is_empty();
        if !is_certain {
            // It may have been made under another URL for the same repository. URLs
            // say too little to rule that out, so the user has to. Many servers
            // don't care about case.
            let name = file_name(&place);
            let is_alike = |n: &&Note| file_name(&n.url).eq_ignore_ascii_case(&name);
            let named = current().filter(|n| !n.url.is_empty());
            expected = named.filter(is_alike).collect();
        }
        if expected.iter().any(|n| n.key == id) {
            return Ok(());
        }
        if expected.is_empty() {
            if let Some(other) = current().find(|n| n.key == id) {
                let whose = match other.url.as_str() {
                    "" => &other.place,
                    url => url,
                };
                eprintln!("fit: note: this has the same key as {whose}");
                return Ok(());
            }
            expected = current().filter(|n| replaces(n, id)).collect();
        }
        // If one was made to replace this very key, that says the most.
        let telling = expected.iter().find(|n| replaces(n, id));
        let Some(note) = telling.or(expected.first()) else {
            // Nobody told us anything.
            return Ok(());
        };
        if !is_certain && telling.is_none() {
            bail!(
                "this has the same name as another repository of yours, but not the same key.\n\
                 \x20 here:  {id}\n\
                 \x20 there: {}\n\
                 \x20   for {}, says\n\
                 \x20   {}\n\
                 If they are two different repositories, for example because someone shares\n\
                 this one with you, accept its key with\n\
                 \x20 git fit trust {id} fit::{}\n\
                 If it should be the same one, don't: someone may be trying to read what you\n\
                 push. `git fit info` shows the right key to those who have access.",
                note.key,
                note.url,
                note.place,
                self.url_to_type()
            );
        }
        let why = match telling {
            Some(_) => {
                "That one was made to replace the one on the server. So either rotating failed,\n\
                 or the server has gone back to an older key.\n"
            }
            None => "",
        };
        bail!(
            "the repository key on the server ISN'T THE ONE expected here.\n\
             \x20 on the server: {id}\n\
             \x20 expected:      {}\n\
             \x20   for {}, says\n\
             \x20   {}\n\
             {why}\
             If you're sure that the one on the server is right, for example because that's\n\
             the fingerprint `git fit rotate` showed someone else, accept it with\n\
             \x20 git fit trust {id} fit::{}\n\
             Otherwise, someone may be trying to read what you push.",
            note.key,
            note.url,
            note.place,
            self.url_to_type()
        )
    }
}

fn warn_not_shared(e: &anyhow::Error) {
    eprintln!("fit: warning: can't remember the key for other clones: {e:#}");
}

/// Where the user's files for fit are.
pub(super) fn config_dir() -> Result<PathBuf> {
    let config = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => Path::new(&std::env::var_os("HOME").context("HOME isn't set")?).join(".config"),
    };
    Ok(config.join("fit"))
}
