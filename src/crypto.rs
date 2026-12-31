//! Keys and ciphers.
//!
//! A repository has one random master key. `age` encrypts that key to the
//! recipients; everything else uses AES-SIV keys derived from it. SIV is
//! deterministic, which is what keeps unchanged files unchanged on the server.

use crate::identity::{self, Identities};
use aes_siv::{KeyInit, siv::Aes256Siv};
use anyhow::{Context, Result, anyhow, bail};
use data_encoding::{BASE32_NOPAD, BASE64, HEXLOWER};
use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use hkdf::Hkdf;
use sha2::Sha256;
use std::io::{Read, Write};
use std::path::PathBuf;
use zeroize::Zeroizing;

const KEY_MAGIC: &[u8] = b"fit-repo-key-v1\n";
const MASTER_LEN: usize = 32;

const RAW: u8 = 0;
const ZLIB: u8 = 1;

/// Names are padded to a multiple of this, to blur their length.
const NAME_PAD: usize = 16;

/// Servers store refs as files, whose names can't exceed 255 bytes.
const REF_PIECE: usize = 200;

pub struct Master(Zeroizing<[u8; MASTER_LEN]>);

impl Master {
    pub fn generate() -> Result<Self> {
        let mut key = Zeroizing::new([0u8; MASTER_LEN]);
        getrandom::fill(&mut key[..]).map_err(|e| anyhow!("no system randomness: {e}"))?;
        Ok(Self(key))
    }

    /// Encrypts the key to age public keys.
    pub fn wrap(&self, recipients: &[String]) -> Result<Vec<u8>> {
        identity::encrypt(
            recipients,
            &Zeroizing::new([KEY_MAGIC, &self.0[..]].concat()),
        )
    }

    /// Also returns the files of the identities that open it.
    pub fn unwrap(wrapped: &[u8], identities: &Identities) -> Result<(Self, Vec<PathBuf>)> {
        let (files, plain) = identities.decrypt(wrapped)?;
        let key = plain
            .strip_prefix(KEY_MAGIC)
            .and_then(|k| <[u8; MASTER_LEN]>::try_from(k).ok())
            .context("unknown repository key format (made by a newer fit?)")?;
        Ok((Self(Zeroizing::new(key)), files))
    }
}

/// What a ciphertext is for. Authenticated, so the server can't pass one kind
/// off as another.
#[derive(Clone, Copy)]
pub enum Domain {
    Blob,
    Name,
    Commit,
    Tag,
    /// Which object a ref points to.
    Target,
    Config,
}

impl Domain {
    fn label(self) -> &'static [u8] {
        match self {
            Domain::Blob => b"blob",
            Domain::Name => b"name",
            Domain::Commit => b"commit",
            Domain::Tag => b"tag",
            Domain::Target => b"target",
            Domain::Config => b"config",
        }
    }
}

pub struct Cipher {
    siv: Aes256Siv,
    id: String,
}

impl Cipher {
    pub fn new(master: &Master) -> Self {
        let hk = Hkdf::<Sha256>::new(None, &master.0[..]);
        let mut key = Zeroizing::new([0u8; 64]);
        hk.expand(b"fit v1 aes-siv", &mut key[..])
            .expect("valid length");
        let mut id = [0u8; 16];
        hk.expand(b"fit v1 key id", &mut id).expect("valid length");
        Self {
            siv: Aes256Siv::new_from_slice(&key[..]).expect("valid length"),
            id: HEXLOWER.encode(&id),
        }
    }

    /// Identifies the key without revealing it.
    pub fn id(&self) -> &str {
        &self.id
    }

    fn seal(&mut self, domain: Domain, plain: &[u8]) -> Vec<u8> {
        self.siv
            .encrypt([domain.label()], plain)
            .expect("one header")
    }

    /// The server's name for a ref, without its `space`, such as `refs/heads/`.
    pub fn seal_ref(&mut self, space: &str, name: &[u8]) -> String {
        let headers = [&b"ref"[..], space.as_bytes()];
        let sealed = self.siv.encrypt(headers, &pad(name)).expect("two headers");
        let sealed = encode_name(&sealed);
        // Pieces can't clash with other refs' names: the first is already unique.
        let pieces: Vec<&str> = (0..sealed.len())
            .step_by(REF_PIECE)
            .map(|i| &sealed[i..sealed.len().min(i + REF_PIECE)])
            .collect();
        pieces.join("/")
    }

    /// None if it isn't a name this key made.
    pub fn open_ref(&mut self, space: &str, sealed: &[u8]) -> Option<Vec<u8>> {
        let joined: Vec<u8> = sealed.iter().copied().filter(|&b| b != b'/').collect();
        let headers = [&b"ref"[..], space.as_bytes()];
        let name = unpad(
            self.siv
                .decrypt(headers, &decode_name(&joined).ok()?)
                .ok()?,
        );
        // Exactly one spelling is right.
        (self.seal_ref(space, &name).as_bytes() == sealed).then_some(name)
    }

    fn open(&mut self, domain: Domain, sealed: &[u8]) -> Result<Vec<u8>> {
        self.siv
            .decrypt([domain.label()], sealed)
            .map_err(|_| anyhow!("decryption failed: wrong key or tampered data"))
    }

    pub fn seal_blob(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        // Ciphertext doesn't compress, so this is the only chance to.
        let mut z = ZlibEncoder::new(vec![ZLIB], Compression::default());
        z.write_all(data)?;
        let mut plain = z.finish()?;
        if plain.len() > data.len() {
            plain.clear();
            plain.push(RAW);
            plain.extend_from_slice(data);
        }
        Ok(self.seal(Domain::Blob, &plain))
    }

    pub fn open_blob(&mut self, sealed: &[u8]) -> Result<Vec<u8>> {
        let plain = self.open(Domain::Blob, sealed)?;
        match plain.split_first() {
            Some((&RAW, data)) => Ok(data.to_vec()),
            Some((&ZLIB, data)) => {
                let mut out = vec![];
                ZlibDecoder::new(data).read_to_end(&mut out)?;
                Ok(out)
            }
            _ => bail!("unknown blob format (made by a newer fit?)"),
        }
    }

    /// For commits and tags, which travel inside a message body, and the config.
    pub fn seal_text(&mut self, domain: Domain, data: &[u8]) -> String {
        BASE64.encode(&self.seal(domain, data))
    }

    pub fn open_text(&mut self, domain: Domain, text: &[u8]) -> Result<Vec<u8>> {
        let sealed = BASE64
            .decode(text.trim_ascii())
            .context("not a fit object")?;
        self.open(domain, &sealed)
    }

    /// For a file's name and mode.
    pub fn seal_name(&mut self, name: &[u8]) -> String {
        encode_name(&self.seal(Domain::Name, &pad(name)))
    }

    pub fn open_name(&mut self, sealed: &[u8]) -> Result<Vec<u8>> {
        Ok(unpad(self.open(Domain::Name, &decode_name(sealed)?)?))
    }
}

/// Names never contain zeros.
fn pad(name: &[u8]) -> Vec<u8> {
    let mut padded = name.to_vec();
    padded.resize(name.len().next_multiple_of(NAME_PAD), 0);
    padded
}

fn unpad(mut name: Vec<u8>) -> Vec<u8> {
    let len = name.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    name.truncate(len);
    name
}

/// Lowercase base32 is safe in file and ref names, even on a case-insensitive
/// filesystem.
fn encode_name(sealed: &[u8]) -> String {
    BASE32_NOPAD.encode(sealed).to_ascii_lowercase()
}

fn decode_name(name: &[u8]) -> Result<Vec<u8>> {
    BASE32_NOPAD
        .decode(&name.to_ascii_uppercase())
        .context("not a fit name")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cipher() -> Cipher {
        Cipher::new(&Master(Zeroizing::new([7; 32])))
    }

    #[test]
    fn blobs_round_trip() {
        let mut c = cipher();
        for data in [&b""[..], b"x", b"hello", &[0; 5000], &[255; 17]] {
            let sealed = c.seal_blob(data).unwrap();
            assert_eq!(sealed, c.seal_blob(data).unwrap(), "must be deterministic");
            assert_eq!(c.open_blob(&sealed).unwrap(), data);
        }
    }

    #[test]
    fn tampering_and_wrong_domain_fail() {
        let mut c = cipher();
        let mut sealed = c.seal_blob(b"hello").unwrap();
        assert!(c.open(Domain::Commit, &sealed).is_err());
        sealed[3] ^= 1;
        assert!(c.open_blob(&sealed).is_err());
    }

    #[test]
    fn names_round_trip_and_hide_length() {
        let mut c = cipher();
        for name in [&b"100644 a"[..], b"100755 \xff\xfe odd", &[b'n'; 255]] {
            let sealed = c.seal_name(name);
            assert_eq!(c.open_name(sealed.as_bytes()).unwrap(), name);
        }
        assert_eq!(
            c.seal_name(b"100644 a").len(),
            c.seal_name(b"100644 longer").len()
        );
    }

    #[test]
    fn ref_names_have_one_spelling_and_place() {
        let mut c = cipher();
        for name in [&b"main"[..], b"caf\xe9/x", &[b'n'; 2000]] {
            let sealed = c.seal_ref("refs/heads/", name);
            assert!(
                sealed
                    .split('/')
                    .all(|p| (1..=REF_PIECE).contains(&p.len()))
            );
            let sealed = sealed.as_bytes();
            assert_eq!(c.open_ref("refs/heads/", sealed).unwrap(), name);
            assert_eq!(c.open_ref("refs/tags/", sealed), None);
            assert_eq!(
                c.open_ref("refs/heads/", &sealed.to_ascii_uppercase()),
                None
            );
            assert_eq!(
                c.open_ref("refs/heads/", &[&sealed[..9], b"/", &sealed[9..]].concat()),
                None
            );
        }
    }
}
