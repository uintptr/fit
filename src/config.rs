//! What's stored next to the repository key, encrypted with it.

use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;

/// Git allows almost any bytes in ref names, not just UTF-8.
pub type RefName = Vec<u8>;

#[derive(Default)]
pub struct Config {
    /// The age public keys that can open the repository key.
    pub recipients: Vec<String>,
    /// Server ref names that don't follow from the current key, and what they
    /// stand for. Rotating keeps the names refs had, since servers tend to
    /// refuse deleting the default branch.
    pub names: BTreeMap<String, RefName>,
}

impl Config {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![];
        for r in &self.recipients {
            out.extend_from_slice(format!("recipient {r}\n").as_bytes());
        }
        for (enc, real) in &self.names {
            out.extend_from_slice(format!("ref {enc} ").as_bytes());
            out.extend_from_slice(real);
            out.push(b'\n');
        }
        out
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut config = Self::default();
        for line in data.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let mut fields = line.splitn(3, |&b| b == b' ');
            let mut next = || fields.next().context("bad repository config");
            match next()? {
                b"recipient" => {
                    let key = String::from_utf8(next()?.to_vec())?;
                    config.recipients.push(key);
                }
                b"ref" => {
                    let enc = String::from_utf8(next()?.to_vec())?;
                    config.names.insert(enc, next()?.to_vec());
                }
                _ => bail!("unknown repository setting (made by a newer fit?)"),
            }
        }
        Ok(config)
    }
}
