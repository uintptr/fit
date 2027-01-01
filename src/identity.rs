//! The user's age identities, one per repository: files in a directory, and
//! whatever a command from the settings prints.

use crate::command;
use crate::remote::file_name;
use age::secrecy::ExposeSecret;
use age::{Identity, IdentityFile, Recipient};
use anyhow::{Context, Result, anyhow, bail, ensure};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

// Lines we add to identity files. To age, they're comments.
const OUR_HEADER: &str = "# fit identity for ";
/// Also in files made by age-keygen.
const CREATED: &str = "# created: ";
/// The fingerprint of the repository key that the identity was made for.
const REPOSITORY_KEY: &str = "# repository key: ";
/// The fingerprints of the keys that this one came after, newest first. Lets the
/// user's other machines tell a rotation from a swapped key. Dates can't do that:
/// clocks can be wrong.
const REPLACES: &str = "# replaces: ";

/// How many of those to list. Password managers have limits.
const MAX_REPLACED: usize = 50;

// What to call commands in messages. They may have a token in them.
const READ: &str = "fit.readCommand";
const SAVE: &str = "fit.saveCommand";

/// An identity file, or one of the identities that the read command printed.
#[derive(Clone)]
pub struct Stored {
    /// Usually the repository's name and the beginning of its key's fingerprint.
    pub name: String,
    place: Place,
    text: Zeroizing<String>,
}

#[derive(Clone)]
enum Place {
    File(PathBuf),
    /// Where the read command finds it.
    Command,
}

impl fmt::Display for Stored {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match &self.place {
            Place::File(path) => write!(f, "{}", path.display()),
            Place::Command => write!(f, "{} (from {READ})", self.name),
        }
    }
}

impl Stored {
    pub fn is_file(&self) -> bool {
        matches!(self.place, Place::File(_))
    }

    pub fn public_keys(&self) -> Result<Vec<String>> {
        let mut out = vec![];
        self.parse()?.write_recipients_file(&mut out)?;
        Ok(String::from_utf8(out)?.lines().map(str::to_owned).collect())
    }

    /// When the identity was made, if known. If there are several in the file,
    /// the one made for the repository key with this fingerprint.
    pub fn created(&self, key: &str) -> Option<String> {
        let mut notes = self.notes();
        let right = notes.iter().position(|n| n.key == key);
        let only = (notes.len() == 1).then_some(0);
        let note = notes.swap_remove(right.or(only)?);
        (!note.created.is_empty()).then_some(note.created)
    }

    /// What's said about each identity in it.
    pub fn notes(&self) -> Vec<Note> {
        let mut notes = vec![];
        let mut note = Note::default();
        for line in self.text.lines() {
            if let Some(ids) = line.strip_prefix(REPLACES) {
                note.replaces = ids.split(',').map(|id| id.trim().to_owned()).collect();
            }
            for (label, field) in [
                (OUR_HEADER, &mut note.url),
                (CREATED, &mut note.created),
                (REPOSITORY_KEY, &mut note.key),
            ] {
                if let Some(value) = line.strip_prefix(label) {
                    value.trim().clone_into(field);
                }
            }
            // They come before the secret key they're about.
            if is_secret(line) {
                note.place = self.to_string();
                notes.push(std::mem::take(&mut note));
            }
        }
        notes
    }

    fn secrets(&self) -> impl Iterator<Item = &str> {
        self.text.lines().filter(|l| is_secret(l))
    }

    fn has_any_of(&self, other: &Stored) -> bool {
        self.secrets()
            .any(|mine| other.secrets().any(|s| s == mine))
    }

    fn parse(&self) -> Result<IdentityFile<age::NoCallbacks>> {
        Ok(IdentityFile::from_buffer(self.text.as_bytes())?)
    }

    fn decrypt(&self, sealed: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let ids = self.parse()?.into_identities()?;
        let decryptor = age::Decryptor::new(sealed)?;
        match decryptor.decrypt(ids.iter().map(|i| i.as_ref() as &dyn Identity)) {
            Ok(mut reader) => {
                let mut plain = Zeroizing::new(vec![]);
                reader.read_to_end(&mut plain)?;
                Ok(Some(plain))
            }
            Err(age::DecryptError::NoMatchingKeys) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

/// Everything else in an identity file is a comment or blank.
fn is_secret(line: &str) -> bool {
    !line.is_empty() && !line.starts_with('#')
}

/// What's said about one identity. Empty where nothing is.
#[derive(Default)]
pub struct Note {
    /// Where that is, to show.
    pub place: String,
    /// The repository it was made for.
    pub url: String,
    /// The fingerprint of the repository key it was made for.
    pub key: String,
    /// The fingerprints of the keys that one came after.
    pub replaces: Vec<String>,
    pub created: String,
}

pub struct Identities {
    dir: PathBuf,
    /// Prints more identities.
    read: Option<String>,
    /// Keeps a new one, in place of a file.
    save: Option<String>,
    /// Run the read command even if a file will do.
    thorough: bool,
    /// What the read command printed. It can be slow, or ask for a password.
    printed: RefCell<Option<Vec<Stored>>>,
}

/// What's in the directory.
#[derive(Default)]
struct Files {
    good: Vec<Stored>,
    /// What's wrong with the others.
    problems: String,
    /// Those that may be identities, for all we know.
    unreadable: Vec<String>,
}

impl Identities {
    pub fn new(dir: PathBuf, read: Option<String>, save: Option<String>, thorough: bool) -> Self {
        Self {
            dir,
            read,
            save,
            thorough,
            printed: RefCell::new(None),
        }
    }

    fn files(&self) -> Result<Files> {
        let mut files = Files::default();
        let entries = match fs::read_dir(&self.dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(files),
            entries => entries.with_context(|| self.dir.display().to_string())?,
        };
        let mut paths = vec![];
        for entry in entries {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "txt") {
                paths.push(path);
            }
        }
        paths.sort();
        for path in paths {
            let text = match fs::read_to_string(&path) {
                Ok(text) => text,
                Err(e) => {
                    let problem = format!("{}: {e}", path.display());
                    files.problems += &format!("\nskipped {problem}");
                    if ![ErrorKind::InvalidData, ErrorKind::IsADirectory].contains(&e.kind()) {
                        files.unreadable.push(problem);
                    }
                    continue;
                }
            };
            let name = path.file_stem().unwrap_or_default();
            files.good.push(Stored {
                name: name.to_string_lossy().into(),
                place: Place::File(path),
                text: Zeroizing::new(text),
            });
        }
        Ok(files)
    }

    /// The identities from the read command, other than those in these files.
    fn printed(&self, files: &[Stored]) -> Result<Vec<Stored>> {
        let Some(read) = &self.read else {
            return Ok(vec![]);
        };
        if self.printed.borrow().is_none() {
            let text = command::run(READ, read, None, None).context("can't read identities")?;
            self.printed.replace(Some(split(&text)));
        }
        let printed = self.printed.borrow();
        let new = |s: &&Stored| !files.iter().any(|f| s.has_any_of(f));
        Ok(printed.iter().flatten().filter(new).cloned().collect())
    }

    /// Decrypts, and returns the identities that can.
    pub fn decrypt(&self, sealed: &[u8]) -> Result<(Vec<Stored>, Zeroizing<Vec<u8>>)> {
        let Files {
            good: files,
            mut problems,
            ..
        } = self.files()?;
        let mut fitting = vec![];
        let mut result = None;
        let mut attempt = |candidates: Vec<Stored>| {
            for stored in candidates {
                match stored.decrypt(sealed) {
                    Ok(Some(plain)) => {
                        result = Some(plain);
                        fitting.push(stored);
                    }
                    Ok(None) => {}
                    Err(e) => problems += &format!("\nskipped {stored}: {e:#}"),
                }
            }
            result.is_some()
        };
        if !attempt(files.clone()) || self.thorough {
            attempt(self.printed(&files)?);
        }
        let command = match &self.read {
            Some(_) => format!(" or from {READ}"),
            None => String::new(),
        };
        match result {
            Some(plain) => Ok((fitting, plain)),
            None => bail!(
                "no identity in {}{command} opens this repository.\n\
                 Copy its identity file there from a machine that has it, or have someone with\n\
                 access add your age public key: git fit rotate --add <key>{problems}",
                self.dir.display()
            ),
        }
    }

    /// Where each public key's identity is, for those we have.
    pub fn public_keys(&self) -> Result<HashMap<String, String>> {
        let mut keys = HashMap::new();
        let files = self.files()?.good;
        for stored in self.printed(&files)?.iter().chain(&files) {
            for key in stored.public_keys().unwrap_or_default() {
                keys.insert(key, stored.to_string());
            }
        }
        Ok(keys)
    }

    /// What's said about all the identities we have. Two copies of one may not
    /// say the same.
    pub fn notes(&self) -> Result<Vec<Note>> {
        let mut all = self.files()?.good;
        all.extend(self.printed(&[])?);
        Ok(all.iter().flat_map(Stored::notes).collect())
    }

    /// Fails if there are files that could say something, but can't be read.
    pub fn check_readable(&self) -> Result<()> {
        let unreadable = self.files()?.unreadable;
        ensure!(unreadable.is_empty(), "{}", unreadable.join("\n"));
        Ok(())
    }

    /// Makes a new identity, to open the repository key with this fingerprint,
    /// which comes after those others, newest first. Returns it, to be saved, and its public
    /// key.
    pub fn generate(
        &self,
        name: &str,
        url: &str,
        key: &str,
        replaces: &[String],
    ) -> Result<(Stored, String)> {
        let id = age::pq::Identity::generate();
        let public = id.to_public().to_string();
        let secret = id.to_string();
        let secret = secret.expose_secret();
        let created = timestamp(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs());
        let mut old: Vec<&str> = vec![];
        for id in replaces {
            if !id.is_empty() && !old.contains(&id.as_str()) && old.len() < MAX_REPLACED {
                old.push(id);
            }
        }
        let replaces = match &old[..] {
            [] => String::new(),
            ids => format!("{REPLACES}{}\n", ids.join(",")),
        };
        let text = Zeroizing::new(format!(
            "{OUR_HEADER}{url}\n{CREATED}{created}\n{REPOSITORY_KEY}{key}\n{replaces}\
             # public key: {public}\n{secret}\n"
        ));
        let place = match (&self.save, &self.read) {
            (None, _) => Place::File(self.dir.join(format!("{name}.txt"))),
            (Some(_), Some(_)) => Place::Command,
            (Some(_), None) => bail!(
                "{SAVE} is set, but {READ} isn't, so there would be no way to get at the new\n\
                 identity"
            ),
        };
        let name = name.to_owned();
        Ok((Stored { name, place, text }, public))
    }

    /// Keeps a new identity, and makes sure that it's there.
    pub fn save(&self, new: &Stored) -> Result<()> {
        let path = match &new.place {
            Place::File(path) => path,
            Place::Command => {
                let save = self.save.as_deref().context("no command to save with")?;
                command::run(SAVE, save, Some(&saved_name(new)), Some(&new.text))
                    .context("can't save the new identity, so nothing has been changed")?;
                return self.check_saved(new).map_err(|e| {
                    let rest = self.discard(new);
                    anyhow!("{e:#}\nSo nothing has been changed on the server.{rest}")
                });
            }
        };
        let name = || path.display().to_string();
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .with_context(|| self.dir.display().to_string())?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(name)?;
        let text = new.text.as_bytes();
        let written = file.write_all(text).and_then(|()| file.sync_all());
        if written.is_err() {
            fs::remove_file(path).ok();
        }
        written.with_context(name)
    }

    fn check_saved(&self, new: &Stored) -> Result<()> {
        self.printed.take();
        ensure!(
            self.printed(&[])?.iter().any(|s| s.has_any_of(new)),
            "{READ} doesn't print the new identity, {}, that {SAVE} has just saved",
            saved_name(new)
        );
        Ok(())
    }

    /// Gets rid of a saved identity that turned out not to be needed: it would
    /// look like the repository's latest. Returns what's left for the user to do.
    pub fn discard(&self, new: &Stored) -> String {
        match &new.place {
            Place::File(path) => match fs::remove_file(path) {
                Ok(()) => String::new(),
                Err(e) => format!("\nDelete {new}: it isn't in use ({e})"),
            },
            Place::Command => format!(
                "\nDelete {} from where {SAVE} put it: it isn't in use",
                saved_name(new)
            ),
        }
    }
}

/// What to call an identity among everything else that the save command keeps.
fn saved_name(new: &Stored) -> String {
    format!("fit/{}", new.name)
}

/// Takes apart what the read command printed: each identity is a secret key and
/// the comments before it. Ones that are there several times only count once.
fn split(text: &str) -> Vec<Stored> {
    let mut all: Vec<Stored> = vec![];
    let mut start = Zeroizing::new(String::new());
    for line in text.lines() {
        start.push_str(line);
        start.push('\n');
        if !is_secret(line) {
            continue;
        }
        let mut stored = Stored {
            name: String::new(),
            place: Place::Command,
            text: std::mem::take(&mut start),
        };
        let note = stored.notes().pop().unwrap_or_default();
        stored.name = match (&*note.url, note.key.get(..8)) {
            ("", _) => match stored.public_keys().unwrap_or_default().first() {
                Some(key) => format!("{}...", key.chars().take(20).collect::<String>()),
                None => "something else".to_owned(),
            },
            (url, None) => file_name(url),
            (url, Some(key)) => format!("{}-{key}", file_name(url)),
        };
        match all.iter_mut().find(|s| s.has_any_of(&stored)) {
            // Keep the one that says more.
            Some(same) if stored.text.len() > same.text.len() => *same = stored,
            Some(_) => {}
            None => all.push(stored),
        }
    }
    all
}

/// Seconds since 1970 as a date and time, in UTC.
fn timestamp(seconds: u64) -> String {
    let (days, time) = (seconds / 86400, seconds % 86400);
    // Counting years from March puts leap days at the end of them. 400 of them
    // always have the same length.
    let days = days + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let (month, next) = match month {
        0..=9 => (month + 3, 0),
        _ => (month - 9, 1),
    };
    let year = era * 400 + year + next;
    let (h, m, s) = (time / 3600, time / 60 % 60, time % 60);
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z")
}

pub fn parse_recipient(key: &str) -> Result<age::pq::Recipient> {
    if let Ok(r) = key.parse() {
        return Ok(r);
    }
    if key.starts_with("age1") && !key.starts_with("age1pq1") {
        bail!("{key} isn't a post-quantum age key (age1pq1...); a current age-keygen makes those");
    }
    bail!("{key:?} isn't an age public key")
}

pub fn encrypt(recipients: &[String], plain: &[u8]) -> Result<Vec<u8>> {
    let recipients = recipients
        .iter()
        .map(|r| parse_recipient(r))
        .collect::<Result<Vec<_>>>()?;
    let encryptor = age::Encryptor::with_recipients(recipients.iter().map(|r| r as &dyn Recipient))
        .map_err(|e| anyhow!("age: {e}"))?;
    let mut out = vec![];
    let mut w = encryptor.wrap_output(&mut out)?;
    w.write_all(plain)?;
    w.finish()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps() {
        for (seconds, text) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_709_251_199, "2024-02-29T23:59:59Z"),
            (1_798_761_599, "2026-12-31T23:59:59Z"),
            (1_798_761_600, "2027-01-01T00:00:00Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
        ] {
            assert_eq!(timestamp(seconds), text);
        }
    }
}
