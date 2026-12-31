//! Translates git objects between their plaintext and encrypted forms.
//!
//! | object | encrypted form                                                   |
//! |--------|------------------------------------------------------------------|
//! | blob   | sealed contents                                                  |
//! | tree   | same shape, with each entry's "mode name" sealed into its name   |
//! | commit | encrypted tree and parents, original commit sealed in its message |
//! | tag    | encrypted target, original tag sealed in its message             |
//!
//! Decrypting gives back the original bytes, so the original ids too.
//!
//! Refs on the server don't point to these directly: see `seal_target`.

use crate::crypto::{Cipher, Domain};
use crate::git::{CatFile, Kind, Oid, PackWriter, Repo};
use crate::map::Map;
use anyhow::{Context, Result, bail, ensure};
use flate2::Compression;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

/// Shown to the server in place of the real author and date.
const WHO: &str = "fit <fit@localhost> 0 +0000";

pub struct Codec<'a> {
    plain: &'a Repo,
    enc: &'a Repo,
    plain_objects: CatFile,
    enc_objects: CatFile,
    cipher: &'a mut Cipher,
    map: &'a mut Map,
}

impl<'a> Codec<'a> {
    pub fn new(
        plain: &'a Repo,
        enc: &'a Repo,
        cipher: &'a mut Cipher,
        map: &'a mut Map,
    ) -> Result<Self> {
        Ok(Self {
            plain_objects: plain.cat_file()?,
            enc_objects: enc.cat_file()?,
            plain,
            enc,
            cipher,
            map,
        })
    }

    // ---- encrypting ----

    /// Encrypts `tip` and everything it needs that has no encrypted form yet.
    /// `known` are commits the server has, used to keep the history walk short.
    pub fn encrypt(&mut self, tip: Oid, known: &[Oid], pack: &mut PackWriter) -> Result<Oid> {
        if let Some(enc) = self.map.enc(tip) {
            return Ok(enc);
        }
        let (kind, raw) = self.plain_objects.read(tip)?;
        match kind {
            Kind::Commit => self.encrypt_history(tip, known, pack),
            Kind::Tree => self.encrypt_tree(tip, pack),
            Kind::Blob => self.encrypt_blob(tip, pack),
            Kind::Tag => {
                let target = Oid::parse(header(&raw, "object")?)?;
                let target_enc = self.encrypt(target, known, pack)?;
                let kind = String::from_utf8_lossy(header(&raw, "type")?).into_owned();
                let body = self.cipher.seal_text(Domain::Tag, &raw);
                let out =
                    format!("object {target_enc}\ntype {kind}\ntag fit\ntagger {WHO}\n\n{body}\n");
                self.emit(tip, Kind::Tag, out.as_bytes(), pack)
            }
        }
    }

    fn encrypt_history(&mut self, tip: Oid, known: &[Oid], pack: &mut PackWriter) -> Result<Oid> {
        let mut commits = self.unmapped_commits(tip, known)?;
        if !self.is_closed(&commits)? {
            // Something branches off below `known`, at a commit that got here
            // some other way than through us.
            commits = self.unmapped_commits(tip, &[])?;
            ensure!(
                self.is_closed(&commits)?,
                "history is incomplete; if this is a shallow clone, run: git fetch --unshallow"
            );
        }
        for commit in commits {
            let (_, raw) = self.plain_objects.read(commit)?;
            let (tree, parents) = links(&raw)?;
            let mut out = format!("tree {}\n", self.encrypt_tree(tree, pack)?);
            for p in parents {
                let p = self.map.enc(p).context("parent not encrypted")?;
                out += &format!("parent {p}\n");
            }
            let body = self.cipher.seal_text(Domain::Commit, &raw);
            out += &format!("author {WHO}\ncommitter {WHO}\n\n{body}\n");
            self.emit(commit, Kind::Commit, out.as_bytes(), pack)?;
        }
        self.map.enc(tip).context("tip not encrypted")
    }

    /// Parents come before their children.
    fn unmapped_commits(&self, tip: Oid, known: &[Oid]) -> Result<Vec<Oid>> {
        let mut revs = format!("{tip}\n");
        for k in known {
            revs += &format!("^{k}\n");
        }
        let out = self.plain.run_with(
            &["rev-list", "--topo-order", "--reverse", "--stdin"],
            revs.as_bytes(),
        )?;
        let all = parse_oids(&out)?;
        Ok(all
            .into_iter()
            .filter(|&c| self.map.enc(c).is_none())
            .collect())
    }

    /// Whether every parent is either in the list or already encrypted.
    fn is_closed(&mut self, commits: &[Oid]) -> Result<bool> {
        let listed: HashSet<Oid> = commits.iter().copied().collect();
        for &c in commits {
            let (_, parents) = links(&self.plain_objects.read(c)?.1)?;
            if parents
                .iter()
                .any(|p| !listed.contains(p) && self.map.enc(*p).is_none())
            {
                return Ok(false);
            }
        }
        Ok(!commits.is_empty())
    }

    fn encrypt_tree(&mut self, oid: Oid, pack: &mut PackWriter) -> Result<Oid> {
        if let Some(enc) = self.map.enc(oid) {
            return Ok(enc);
        }
        let (_, raw) = self.plain_objects.read(oid)?;
        let entries = parse_tree(&raw)?;
        ensure!(
            write_tree(entries.clone()) == raw,
            "tree {oid} isn't sorted the way git sorts trees, so it can't be restored exactly"
        );
        let mut out = vec![];
        for e in entries {
            let mut label = [e.mode.as_slice(), b" ", &e.name].concat();
            let (mode, target) = match e.mode.as_slice() {
                b"40000" | b"040000" => (&b"40000"[..], self.encrypt_tree(e.oid, pack)?),
                b"160000" => {
                    // A submodule commit isn't an object we have. Keep its id in
                    // the label, and point at an empty blob instead.
                    label.push(0);
                    label.extend_from_slice(e.oid.to_string().as_bytes());
                    (&b"100644"[..], self.encrypt_empty_blob(pack)?)
                }
                _ => (&b"100644"[..], self.encrypt_blob(e.oid, pack)?),
            };
            out.push(Entry {
                mode: mode.to_vec(),
                name: self.cipher.seal_name(&label).into_bytes(),
                oid: target,
            });
        }
        self.emit(oid, Kind::Tree, &write_tree(out), pack)
    }

    fn encrypt_blob(&mut self, oid: Oid, pack: &mut PackWriter) -> Result<Oid> {
        if let Some(enc) = self.map.enc(oid) {
            return Ok(enc);
        }
        let (_, raw) = self.plain_objects.read(oid)?;
        let sealed = self.cipher.seal_blob(&raw)?;
        self.emit(oid, Kind::Blob, &sealed, pack)
    }

    fn encrypt_empty_blob(&mut self, pack: &mut PackWriter) -> Result<Oid> {
        let oid = Oid::of(Kind::Blob, b"");
        if let Some(enc) = self.map.enc(oid) {
            return Ok(enc);
        }
        let sealed = self.cipher.seal_blob(b"")?;
        self.emit(oid, Kind::Blob, &sealed, pack)
    }

    fn emit(&mut self, plain: Oid, kind: Kind, data: &[u8], pack: &mut PackWriter) -> Result<Oid> {
        // Sealed blobs don't compress. The rest is partly text.
        let level = match kind {
            Kind::Blob => Compression::none(),
            _ => Compression::fast(),
        };
        let enc = pack.add(kind, data, level)?;
        self.map.insert(plain, enc);
        Ok(enc)
    }

    // ---- refs ----

    /// Makes what a ref on the server points to: an object leading to the real
    /// target, with a sealed statement that this ref means that target. Without
    /// it, the server could point any ref at anything it has.
    ///
    /// `previous` is what the ref pointed to before, if this is a fast-forward.
    /// Including it makes it one for the server as well.
    pub fn seal_target(
        &mut self,
        name: &[u8],
        plain: Oid,
        previous: Option<Oid>,
        pack: &mut PackWriter,
    ) -> Result<Oid> {
        let enc = self.map.enc(plain).context("target not encrypted")?;
        let statement = [name, b"\0", plain.to_string().as_bytes()].concat();
        let body = self.cipher.seal_text(Domain::Target, &statement);
        let (kind, data) = self.enc_objects.read(enc)?;
        // Branches have to point to commits.
        if kind == Kind::Commit && name.starts_with(b"refs/heads/") {
            let mut out = format!("tree {}\nparent {enc}\n", links(&data)?.0);
            if let Some(p) = previous {
                out += &format!("parent {p}\n");
            }
            out += &format!("author {WHO}\ncommitter {WHO}\n\n{body}\n");
            return pack.add(Kind::Commit, out.as_bytes(), Compression::fast());
        }
        let kind = kind.name();
        let out = format!("object {enc}\ntype {kind}\ntag fit\ntagger {WHO}\n\n{body}\n");
        pack.add(Kind::Tag, out.as_bytes(), Compression::fast())
    }

    /// The plaintext and encrypted ids of what a ref on the server stands for.
    pub fn open_target(&mut self, name: &[u8], tip: Oid) -> Result<(Oid, Oid)> {
        let (kind, data) = self.enc_objects.read(tip)?;
        let enc = match kind {
            Kind::Commit => *links(&data)?.1.first().context("not from fit")?,
            Kind::Tag => Oid::parse(header(&data, "object")?)?,
            _ => bail!("not from fit"),
        };
        let statement = message(&data)
            .and_then(|m| self.cipher.open_text(Domain::Target, m))
            .context("not from fit")?;
        let nul = statement.iter().rposition(|&b| b == 0).context("bad ref")?;
        let plain = Oid::parse(&statement[nul + 1..])?;
        ensure!(
            &statement[..nul] == name && self.plain_id(enc)? == plain,
            "altered on the server"
        );
        Ok((plain, enc))
    }

    // ---- decrypting ----

    /// Decrypts everything reachable from `wants` that this repository lacks.
    /// Also those of `tags` that point at something this repository has, or is
    /// about to.
    pub fn decrypt(&mut self, wants: &[Oid], tags: &[Oid], pack: &mut PackWriter) -> Result<()> {
        let mut revs = String::new();
        for w in wants {
            revs += &format!("{w}\n");
        }
        for h in self.haves()? {
            revs += &format!("^{h}\n");
        }
        let out = self.enc.run_with(
            &["rev-list", "--objects", "--no-object-names", "--stdin"],
            revs.as_bytes(),
        )?;
        let mut oids = parse_oids(&out)?;
        self.add_followed_tags(&mut oids, tags)?;

        // Contents first, so that by the time a tree or commit is decrypted, the
        // ids it refers to are already known.
        let kinds = self.enc.kinds(&oids)?;
        for pass in [Kind::Blob, Kind::Tree, Kind::Commit, Kind::Tag] {
            for (&enc, _) in oids
                .iter()
                .zip(&kinds)
                .rev()
                .filter(|(_, k)| **k == Some(pass))
            {
                let (kind, raw) = self
                    .decrypt_object(enc)
                    .with_context(|| format!("encrypted object {enc}"))?;
                let plain = pack.add(kind, &raw, Compression::default())?;
                self.map.insert(plain, enc);
            }
        }
        Ok(())
    }

    /// Adds annotated tags. Git then creates the refs, as it does with an
    /// ordinary remote.
    fn add_followed_tags(&mut self, oids: &mut Vec<Oid>, tags: &[Oid]) -> Result<()> {
        let mut listed: HashSet<Oid> = oids.iter().copied().collect();
        // Each tag, any tags it points to, and what's behind them all.
        let mut chains = vec![];
        for (&tag, kind) in tags.iter().zip(self.enc.kinds(tags)?) {
            let (mut kind, mut next, mut chain) = (kind, tag, vec![]);
            while kind == Some(Kind::Tag) {
                chain.push(next);
                let (_, raw) = self.enc_objects.read(next)?;
                next = Oid::parse(header(&raw, "object")?)?;
                kind = Some(Kind::parse(std::str::from_utf8(header(&raw, "type")?)?)?);
            }
            if !chain.is_empty() {
                chains.push((chain, next, self.plain_id(next)?));
            }
        }
        let targets: Vec<Oid> = chains.iter().map(|c| c.2).collect();
        for ((chain, target, _), present) in chains.iter().zip(self.plain.kinds(&targets)?) {
            if listed.contains(target) || present.is_some() {
                oids.extend(chain.iter().filter(|t| listed.insert(**t)));
            }
        }
        Ok(())
    }

    /// Encrypted ids of the newest commits that this repository's own refs
    /// reach. Only what refs reach is certain to be complete: anything else may
    /// be half garbage-collected.
    fn haves(&self) -> Result<HashSet<Oid>> {
        let out = self.plain.run(&["rev-list", "--all", "--parents"])?;
        let mut parents: HashMap<Oid, Vec<Oid>> = HashMap::new();
        let mut inner = HashSet::new();
        for line in out.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let mut ids = line.split(|&b| b == b' ').map(Oid::parse);
            let commit = ids.next().context("empty line")??;
            let ps = ids.collect::<Result<Vec<_>>>()?;
            inner.extend(ps.iter().copied());
            parents.insert(commit, ps);
        }
        let mut todo: Vec<Oid> = parents
            .keys()
            .filter(|c| !inner.contains(c))
            .copied()
            .collect();
        let mut seen: HashSet<Oid> = todo.iter().copied().collect();
        let mut haves = HashSet::new();
        while let Some(c) = todo.pop() {
            match self.map.enc(c) {
                Some(enc) => {
                    haves.insert(enc);
                }
                None => {
                    let ps = parents.get(&c).into_iter().flatten();
                    todo.extend(ps.filter(|p| seen.insert(**p)));
                }
            }
        }
        Ok(haves)
    }

    /// The plaintext id of an encrypted object.
    pub fn plain_id(&mut self, enc: Oid) -> Result<Oid> {
        if let Some(plain) = self.map.plain(enc) {
            return Ok(plain);
        }
        let (kind, data) = self.enc_objects.read(enc)?;
        let raw = self.open(kind, &data)?;
        let plain = Oid::of(kind, &raw);
        self.map.insert(plain, enc);
        Ok(plain)
    }

    fn open(&mut self, kind: Kind, data: &[u8]) -> Result<Vec<u8>> {
        match kind {
            Kind::Blob => self.cipher.open_blob(data),
            Kind::Commit => self.cipher.open_text(Domain::Commit, message(data)?),
            Kind::Tag => self.cipher.open_text(Domain::Tag, message(data)?),
            Kind::Tree => {
                let mut out = vec![];
                for e in parse_tree(data)? {
                    out.push(self.open_entry(e)?);
                }
                Ok(write_tree(out))
            }
        }
    }

    fn open_entry(&mut self, e: Entry) -> Result<Entry> {
        let mut label = self.cipher.open_name(&e.name)?;
        let oid = match label.iter().position(|&b| b == 0) {
            Some(nul) => {
                let oid = Oid::parse(&label[nul + 1..])?;
                label.truncate(nul);
                oid
            }
            None => self.plain_id(e.oid)?,
        };
        let space = label
            .iter()
            .position(|&b| b == b' ')
            .context("bad entry name")?;
        let name = label.split_off(space + 1);
        label.pop();
        Ok(Entry {
            mode: label,
            name,
            oid,
        })
    }

    /// Decrypts an object and checks that it links to what the server says it
    /// does. Since ids cover contents, checking each commit's tree and parents
    /// covers everything below them.
    fn decrypt_object(&mut self, enc: Oid) -> Result<(Kind, Vec<u8>)> {
        let (kind, data) = self.enc_objects.read(enc)?;
        let raw = self.open(kind, &data)?;
        let same = match kind {
            Kind::Commit => {
                let (tree, parents) = links(&raw)?;
                let (enc_tree, enc_parents) = links(&data)?;
                let mut shown = vec![];
                for p in enc_parents {
                    shown.push(self.plain_id(p)?);
                }
                tree == self.plain_id(enc_tree)? && parents == shown
            }
            Kind::Tag => {
                let shown = self.plain_id(Oid::parse(header(&data, "object")?)?)?;
                Oid::parse(header(&raw, "object")?)? == shown
            }
            Kind::Tree | Kind::Blob => true,
        };
        ensure!(same, "its links were altered on the server");
        Ok((kind, raw))
    }
}

#[derive(Clone)]
struct Entry {
    mode: Vec<u8>,
    name: Vec<u8>,
    oid: Oid,
}

impl Entry {
    /// Git sorts trees as if directory names ended in a slash.
    fn cmp(&self, other: &Self) -> Ordering {
        fn key(e: &Entry) -> impl Iterator<Item = u8> + '_ {
            let dir = matches!(e.mode.as_slice(), b"40000" | b"040000");
            e.name.iter().copied().chain(dir.then_some(b'/'))
        }
        key(self).cmp(key(other))
    }
}

fn parse_tree(mut raw: &[u8]) -> Result<Vec<Entry>> {
    let mut entries = vec![];
    while !raw.is_empty() {
        let space = raw.iter().position(|&b| b == b' ').context("bad tree")?;
        let nul = raw.iter().position(|&b| b == 0).context("bad tree")?;
        ensure!(space < nul && raw.len() >= nul + 21, "bad tree");
        entries.push(Entry {
            mode: raw[..space].to_vec(),
            name: raw[space + 1..nul].to_vec(),
            oid: Oid(raw[nul + 1..nul + 21].try_into().expect("20 bytes")),
        });
        raw = &raw[nul + 21..];
    }
    Ok(entries)
}

fn write_tree(mut entries: Vec<Entry>) -> Vec<u8> {
    entries.sort_by(Entry::cmp);
    let mut out = vec![];
    for e in entries {
        out.extend_from_slice(&e.mode);
        out.push(b' ');
        out.extend_from_slice(&e.name);
        out.push(0);
        out.extend_from_slice(&e.oid.0);
    }
    out
}

fn headers(raw: &[u8]) -> impl Iterator<Item = &[u8]> {
    raw.split(|&b| b == b'\n').take_while(|l| !l.is_empty())
}

fn header<'r>(raw: &'r [u8], name: &str) -> Result<&'r [u8]> {
    headers(raw)
        .find_map(|l| l.strip_prefix(name.as_bytes())?.strip_prefix(b" "))
        .with_context(|| format!("no {name} header"))
}

/// A commit's tree and parents.
fn links(raw: &[u8]) -> Result<(Oid, Vec<Oid>)> {
    let tree = Oid::parse(header(raw, "tree")?)?;
    let parents = headers(raw)
        .skip(1)
        .map_while(|l| l.strip_prefix(b"parent "))
        .map(Oid::parse)
        .collect::<Result<_>>()?;
    Ok((tree, parents))
}

fn message(raw: &[u8]) -> Result<&[u8]> {
    match raw.windows(2).position(|w| w == b"\n\n") {
        Some(i) => Ok(&raw[i + 2..]),
        None => bail!("not a fit object"),
    }
}

fn parse_oids(out: &[u8]) -> Result<Vec<Oid>> {
    out.split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(Oid::parse)
        .collect()
}
