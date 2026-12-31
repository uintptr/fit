//! The age identities on this machine: a directory with one file per repository.

use age::secrecy::ExposeSecret;
use age::{Identity, IdentityFile, Recipient};
use anyhow::{Context, Result, anyhow, bail};
use std::collections::HashMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const OUR_HEADER: &str = "# fit identity for ";

pub struct Identities {
    dir: PathBuf,
}

impl Identities {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn files(&self) -> Result<Vec<PathBuf>> {
        let entries = match fs::read_dir(&self.dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(vec![]),
            entries => entries.with_context(|| self.dir.display().to_string())?,
        };
        let mut files = vec![];
        for entry in entries {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "txt") {
                files.push(path);
            }
        }
        files.sort();
        Ok(files)
    }

    /// Decrypts, and returns the files of all identities that can.
    pub fn decrypt(&self, sealed: &[u8]) -> Result<(Vec<PathBuf>, Zeroizing<Vec<u8>>)> {
        let mut problems = String::new();
        let mut fitting = vec![];
        let mut result = None;
        for path in self.files()? {
            match decrypt_with(&path, sealed) {
                Ok(Some(plain)) => {
                    result = Some(plain);
                    fitting.push(path);
                }
                Ok(None) => {}
                Err(e) => problems += &format!("\nskipped {}: {e:#}", path.display()),
            }
        }
        match result {
            Some(plain) => Ok((fitting, plain)),
            None => bail!(
                "no identity in {} opens this repository.\n\
                 Copy its identity file there from a machine that has it, or have someone with\n\
                 access add your age public key: git fit rotate --add <key>{problems}",
                self.dir.display()
            ),
        }
    }

    /// Which file each public key's identity is in, for those on this machine.
    pub fn public_keys(&self) -> Result<HashMap<String, PathBuf>> {
        let mut keys = HashMap::new();
        for path in self.files()? {
            for key in public_keys_in(&path).unwrap_or_default() {
                keys.insert(key, path.clone());
            }
        }
        Ok(keys)
    }

    /// Makes a new identity. Returns its file and public key.
    pub fn create(&self, name: &str, url: &str) -> Result<(PathBuf, String)> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .with_context(|| self.dir.display().to_string())?;
        let id = age::pq::Identity::generate();
        let public = id.to_public().to_string();
        let path = self.dir.join(format!("{name}.txt"));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| path.display().to_string())?;
        let secret = id.to_string();
        writeln!(file, "{OUR_HEADER}{url}")?;
        writeln!(file, "# public key: {public}")?;
        writeln!(file, "{}", secret.expose_secret())?;
        file.sync_all()?;
        Ok((path, public))
    }
}

pub fn public_keys_in(path: &Path) -> Result<Vec<String>> {
    let mut out = vec![];
    parse(path)?.write_recipients_file(&mut out)?;
    Ok(String::from_utf8(out)?.lines().map(str::to_owned).collect())
}

/// Whether we made this file, as opposed to someone using age-keygen.
pub fn is_ours(path: &Path) -> bool {
    fs::read_to_string(path).is_ok_and(|text| text.starts_with(OUR_HEADER))
}

fn parse(path: &Path) -> Result<IdentityFile<age::NoCallbacks>> {
    let path = path.to_str().context("path isn't UTF-8")?;
    Ok(IdentityFile::from_file(path.to_owned())?)
}

fn decrypt_with(path: &Path, sealed: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let ids = parse(path)?.into_identities()?;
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
