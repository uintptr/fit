//! The encrypted side: a local bare mirror of the server's repository.
//!
//! Git itself does all networking, between the mirror and the server, so any
//! URL and any authentication that works with git works here.

mod keys;
mod trust;
mod url;

use crate::codec::Codec;
use crate::config::RefName;
use crate::git::{Kind, Oid, PackWriter, Repo};
use crate::identity::Identities;
use anyhow::{Context, Result, ensure};
use data_encoding::HEXLOWER;
use keys::Key;
pub use keys::{Access, Info, NotEmpty};
use sha2::{Digest, Sha256};
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::Write;
use std::ops::Bound;
use std::path::PathBuf;
use std::process::Stdio;
pub(crate) use url::file_name;
pub use url::without_password;

/// Holds the repository key, encrypted with age, and its config.
const KEY_REF: &str = "refs/fit/config";

/// The kinds of refs we carry. Their names are sealed after this prefix.
const NAMESPACES: &[&str] = &["refs/heads/", "refs/tags/", "refs/notes/"];

/// Where the mirror keeps refs that are about to be pushed, in place of `refs/`.
const STAGING: &str = "refs/fit-push/";

/// Combine the mirror's packs once there are this many.
const MAX_PACKS: usize = 50;

pub struct Remote {
    name: String,
    url: String,
    dir: PathBuf,
    plain: Repo,
    mirror: Repo,
    /// None if the server is empty.
    key: Option<Key>,
    refs: Refs,
    identities: OnceCell<Identities>,
    /// Take all of the user's identities into account, rather than making do with
    /// the first that work.
    pub thorough: bool,
    pub quiet: bool,
    pub progress: bool,
    pub follow_tags: bool,
    pub dry_run: bool,
    /// From --force-with-lease: what the user expects a ref to be right now.
    pub leases: HashMap<RefName, Vec<u8>>,
    /// Deletes the mirror when there's no repository to keep it in.
    temp: Option<tempfile::TempDir>,
}

/// The server's refs, under their real names.
#[derive(Default)]
struct Refs {
    by_name: BTreeMap<RefName, Ref>,
    /// Plaintext id to encrypted id, for everything listed.
    by_plain: HashMap<Oid, Oid>,
    /// Refs with one of our names that we can't use, and where they point.
    unusable: BTreeMap<RefName, Oid>,
}

struct Ref {
    plain: Oid,
    enc: Oid,
    /// What the server's ref points to, which leads to `enc`.
    tip: Oid,
}

/// A ref to encrypt.
struct Target {
    name: RefName,
    plain: Oid,
    /// The server's current tip, if this is a fast-forward from it.
    previous: Option<Oid>,
}

pub struct Push {
    /// Empty to delete `dst`.
    pub src: Vec<u8>,
    pub dst: RefName,
    pub force: bool,
}

/// What the server said about a push.
struct Report {
    ok: bool,
    lines: Vec<ReportLine>,
}

struct ReportLine {
    name: String,
    failed: bool,
    summary: String,
}

impl Remote {
    /// `git_dir` is None for `git ls-remote` outside any repository.
    pub fn open(name: &str, url: &str, git_dir: Option<PathBuf>) -> Result<Self> {
        let (plain, base, temp) = match git_dir {
            Some(dir) => {
                let plain = Repo::current(fs::canonicalize(dir)?);
                let format = plain.text(&["rev-parse", "--show-object-format"])?;
                ensure!(
                    format == "sha1",
                    "{format} repositories aren't supported yet"
                );
                // Shared by all worktrees.
                let common =
                    plain.text(&["rev-parse", "--path-format=absolute", "--git-common-dir"])?;
                (plain, PathBuf::from(common).join("fit"), None)
            }
            None => {
                // Stand in an empty repository.
                let temp = tempfile::tempdir()?;
                let dir = temp.path().to_owned();
                let plain = Repo::other(dir.join("empty.git"));
                plain.init()?;
                (plain, dir, Some(temp))
            }
        };
        let id = HEXLOWER.encode(&Sha256::digest(url)[..8]);
        let dir = base.join(id);
        fs::create_dir_all(&dir)?;
        let mut mirror = Repo::other(dir.join("mirror.git"));
        // The mirror talks to the server on this repository's behalf, so it
        // needs the settings for doing that.
        let mut settings = network_config(&plain)?;
        // The id map relies on objects never leaving the mirror, so keep git's
        // own cleanup away from it.
        for (key, value) in [
            ("gc.auto", "0"),
            ("maintenance.auto", "false"),
            ("fetch.unpackLimit", "1"),
        ] {
            settings.push((key.to_owned(), value.to_owned()));
        }
        mirror.add_config(&settings);
        Ok(Self {
            name: name.to_owned(),
            url: url.to_owned(),
            dir,
            plain,
            mirror,
            key: None,
            refs: Refs::default(),
            identities: OnceCell::new(),
            thorough: false,
            quiet: false,
            progress: false,
            follow_tags: false,
            dry_run: false,
            leases: HashMap::new(),
            temp,
        })
    }

    /// Serializes work on the mirror. Held for one command at a time, never
    /// between them: git may run a second helper before it's done with the first.
    fn lock(&self) -> Result<File> {
        let file = File::create(self.dir.join("lock"))?;
        file.lock()?;
        Ok(file)
    }

    /// After taking the lock again: whether what we listed still holds.
    fn check_key(&self) -> Result<()> {
        let now = self.mirror_refs()?.get(KEY_REF.as_bytes()).copied();
        ensure!(
            now == self.key.as_ref().map(Key::commit),
            "the repository's key was replaced just now; try again"
        );
        Ok(())
    }

    // ---- list ----

    /// Updates the mirror, and returns the refs under their real names.
    pub fn list(&mut self, for_push: bool) -> Result<Vec<Vec<u8>>> {
        let _lock = self.lock()?;
        self.refresh(false)?;
        let mut lines = vec![];
        if !for_push && let Some(head) = self.head()? {
            lines.push([b"@", &head[..], b" HEAD"].concat());
        }
        for (name, r) in &self.refs.by_name {
            lines.push([r.plain.to_string().as_bytes(), b" ", name].concat());
        }
        Ok(lines)
    }

    /// `start_over` accepts that a server we know has lost its key.
    fn refresh(&mut self, start_over: bool) -> Result<()> {
        self.update_mirror()?;
        self.unlock(start_over)?;
        self.read_refs()
    }

    fn update_mirror(&self) -> Result<()> {
        let path = self.dir.join("mirror.git");
        if !path.exists() {
            // Under another name until it's complete.
            let new = self.dir.join("mirror.new");
            if new.exists() {
                fs::remove_dir_all(&new)?;
            }
            Repo::other(new.clone()).init()?;
            fs::rename(new, path)?;
        }
        let mut args = vec!["fetch", "--prune", "--no-tags", "--no-write-fetch-head"];
        // Its ref listing would only show encrypted names.
        args.push("--quiet");
        if self.progress && !self.quiet {
            args.push("--progress");
        }
        args.extend(["--end-of-options", &self.url]);
        let specs: Vec<String> = NAMESPACES
            .iter()
            .chain(&["refs/fit/"])
            .map(|n| format!("+{n}*:{n}*"))
            .collect();
        args.extend(specs.iter().map(String::as_str));
        self.mirror
            .run(&args)
            .context("can't fetch from the server")?;
        self.combine_packs()
    }

    fn combine_packs(&self) -> Result<()> {
        let packs = fs::read_dir(self.dir.join("mirror.git/objects/pack"))?
            .filter_map(|f| f.ok())
            .filter(|f| f.path().extension().is_some_and(|e| e == "pack"))
            .count();
        if packs > MAX_PACKS {
            self.mirror
                .run(&["repack", "--quiet", "-d", "--geometric=2"])?;
        }
        Ok(())
    }

    /// The server's refs, as of the last contact.
    fn mirror_refs(&self) -> Result<BTreeMap<Vec<u8>, Oid>> {
        let mut args = vec![
            "for-each-ref",
            "--format=%(objectname) %(refname)",
            "refs/fit/",
        ];
        args.extend(NAMESPACES);
        let out = self.mirror.run(&args)?;
        out.split(|&b| b == b'\n')
            .filter(|l| l.len() > 41)
            .map(|l| Ok((l[41..].to_vec(), Oid::parse(&l[..40])?)))
            .collect()
    }

    fn read_refs(&mut self) -> Result<()> {
        self.refs = Refs::default();
        let on_server = self.mirror_refs()?;
        let Some(mut key) = self.key.take() else {
            return Ok(());
        };
        let mut found = vec![];
        let mut foreign = 0;
        for (enc_name, tip) in on_server {
            match key.open_ref(&enc_name) {
                Some(name) => found.push((name, tip)),
                None if enc_name.starts_with(b"refs/fit/") => {}
                None => foreign += 1,
            }
        }
        if foreign > 0 {
            self.say(&format!(
                "ignoring {foreign} ref(s) on the server that this key can't read"
            ));
        }
        let mut codec = Codec::new(&self.plain, &self.mirror, &mut key.cipher, &mut key.map)?;
        for (name, tip) in found {
            match codec.open_target(&name, tip) {
                Ok((plain, enc)) => {
                    self.refs.by_plain.insert(plain, enc);
                    self.refs.by_name.insert(name, Ref { plain, enc, tip });
                }
                // Something else made a commit there. That's no reason for the
                // rest to stop working.
                Err(e) => {
                    // Even with --quiet: a missing branch needs an explanation.
                    eprintln!("fit: ignoring {} on the server: {e:#}", show(&name));
                    self.refs.unusable.insert(name, tip);
                }
            }
        }
        drop(codec);
        self.key = Some(key);

        // Git can't have both `a` and `a/b`. The server can't tell that it does,
        // if two people pushed them at the same time.
        let names: BTreeSet<RefName> = self.refs.by_name.keys().cloned().collect();
        for name in &names {
            if let Some(parent) = parents(name).find(|p| names.contains(*p)) {
                let (name_shown, parent) = (show(name), show(parent));
                self.say(&format!(
                    "ignoring {name_shown} on the server: it clashes with {parent}; delete one"
                ));
                let r = self.refs.by_name.remove(name).expect("listed");
                self.refs.unusable.insert(name.clone(), r.tip);
            }
        }
        Ok(())
    }

    /// The branch to check out after cloning.
    fn head(&mut self) -> Result<Option<RefName>> {
        let Some(key) = &mut self.key else {
            return Ok(None);
        };
        let out = self.mirror.run(&[
            "ls-remote",
            "--symref",
            "--end-of-options",
            &self.url,
            "HEAD",
        ])?;
        let named = out
            .split(|&b| b == b'\n')
            .find_map(|l| l.strip_prefix(b"ref: ")?.strip_suffix(b"\tHEAD"))
            .and_then(|r| key.open_ref(r));
        // A plain bare repository's HEAD stays on a branch name we never create,
        // so fall back to guessing.
        let refs = &self.refs.by_name;
        let first = refs.keys().find(|n| n.starts_with(b"refs/heads/"));
        let guesses = [
            named,
            Some(b"refs/heads/main".to_vec()),
            Some(b"refs/heads/master".to_vec()),
            first.cloned(),
        ];
        Ok(guesses.into_iter().flatten().find(|g| refs.contains_key(g)))
    }

    // ---- fetch ----

    pub fn fetch(&mut self, wants: &[Oid]) -> Result<()> {
        let _lock = self.lock()?;
        self.check_key()?;
        let wants = wants
            .iter()
            .map(|w| {
                let enc = self.refs.by_plain.get(w).copied();
                enc.context("fetching an unlisted object")
            })
            .collect::<Result<Vec<_>>>()?;
        let mut tags = vec![];
        if self.follow_tags {
            let names = self.refs.by_name.iter();
            tags.extend(
                names
                    .filter(|(n, _)| n.starts_with(b"refs/tags/"))
                    .map(|(_, r)| r.enc),
            );
        }
        let mut key = self.key.take().context("nothing to fetch")?;
        key.map.refresh()?;
        let count = self.decrypt(&mut key, &wants, &tags)?;
        self.key = Some(key);
        self.say(&format!("decrypted {count} objects"));
        Ok(())
    }

    /// Puts objects from the mirror, decrypted, into the real repository.
    fn decrypt(&self, key: &mut Key, wants: &[Oid], tags: &[Oid]) -> Result<usize> {
        let mut pack = PackWriter::new(&self.dir)?;
        Codec::new(&self.plain, &self.mirror, &mut key.cipher, &mut key.map)?
            .decrypt(wants, tags, &mut pack)?;
        let count = self.plain.store_fetched(pack)?;
        key.map.save()?;
        Ok(count)
    }

    // ---- push ----

    /// Returns, for each ref, an error if it wasn't updated.
    pub fn push(&mut self, pushes: &[Push]) -> Result<Vec<(RefName, Option<String>)>> {
        let _lock = self.lock()?;
        self.check_key()?;
        let mut results = vec![];

        let sources: Vec<&[u8]> = pushes.iter().map(|p| &p.src[..]).collect();
        let sources = self.plain.resolve(&sources)?;
        let mut allowed = vec![];
        for (p, new) in pushes.iter().zip(sources) {
            match self.refusal(p, new)? {
                Some(why) => results.push((p.dst.clone(), Some(why))),
                None => allowed.push((p, new)),
            }
        }
        let mut names: BTreeSet<&[u8]> = self.refs.by_name.keys().map(Vec::as_slice).collect();
        names.extend(self.refs.unusable.keys().map(Vec::as_slice));
        for (p, _) in allowed.iter().filter(|(_, new)| new.is_none()) {
            names.remove(&p.dst[..]);
        }
        let mut accepted = vec![];
        for (p, new) in allowed {
            if new.is_some() {
                if let Some(other) = clash(&names, &p.dst) {
                    let why = format!("clashes with {}", show(other));
                    results.push((p.dst.clone(), Some(why)));
                    continue;
                }
                names.insert(&p.dst);
            }
            accepted.push((p, new));
        }
        if self.dry_run {
            results.extend(accepted.iter().map(|(p, _)| (p.dst.clone(), None)));
        }
        if self.dry_run || accepted.is_empty() {
            return Ok(results);
        }

        let mut targets = vec![];
        for (p, new) in &accepted {
            if let Some(plain) = *new {
                targets.push(Target {
                    name: p.dst.clone(),
                    plain,
                    previous: self.fast_forwarded(p, plain)?,
                });
            }
        }
        self.create_key_if_missing()?;
        let mut key = self.key.take().expect("just made sure");
        key.map.refresh()?;
        let (tips, count) = self.encrypt(&mut key, &targets, &self.known_commits()?)?;
        self.say(&format!("encrypted {count} objects"));

        let on_server = self.mirror_refs()?;
        let mut tips = tips.into_iter();
        let mut updates = vec![];
        let mut pushed = HashMap::new();
        for (p, new) in &accepted {
            let tip = new.and_then(|_| tips.next());
            let enc_name = key.seal_ref(&p.dst).expect("already checked");
            // `push_mirror` makes the server check that it's still where the
            // mirror says. That's no good if the mirror has moved on since we
            // looked, thanks to another process.
            let listed = self.refs.by_name.get(&p.dst).map(|r| r.tip);
            let listed = listed.or(self.refs.unusable.get(&p.dst).copied());
            if on_server.get(enc_name.as_bytes()).copied() != listed {
                results.push((p.dst.clone(), Some("fetch first".to_owned())));
                continue;
            }
            pushed.insert(enc_name.clone(), (&p.dst, listed.is_none()));
            updates.push((enc_name, tip));
        }
        let report = self.push_mirror(&updates, false)?;
        let mut created = vec![];
        for line in report.lines {
            let Some((dst, is_new)) = pushed.remove(&line.name) else {
                continue;
            };
            if line.failed {
                let why = match line.summary {
                    s if s.contains("stale info") => "fetch first".to_owned(),
                    s => s,
                };
                results.push((dst.clone(), Some(why)));
            } else if is_new {
                created.push((line.name, dst));
            } else {
                results.push((dst.clone(), None));
            }
        }
        for (dst, _) in pushed.into_values() {
            let why = "the server didn't confirm the update".to_owned();
            results.push((dst.clone(), Some(why)));
        }
        let kept = created.is_empty() || self.keep_created(&key, &created)?;
        for (_, dst) in created {
            let why = "the repository's key was replaced just now; fetch, then push again";
            results.push((dst.clone(), (!kept).then(|| why.to_owned())));
        }
        self.key = Some(key);
        Ok(results)
    }

    /// If someone replaced the key while we were pushing, new refs are encrypted
    /// with the old one, and nobody would ever see them. Then this takes them
    /// back. (Existing refs can't slip through: they have changed by then, and
    /// the server refuses to update them.)
    fn keep_created(&self, key: &Key, created: &[(String, &RefName)]) -> Result<bool> {
        match self.server_key() {
            Ok(now) if now == Some(key.commit()) => return Ok(true),
            Ok(_) => {}
            Err(e) => {
                self.say(&format!(
                    "can't check that the key is still the same: {e:#}"
                ));
                return Ok(true);
            }
        }
        let undo: Vec<_> = created
            .iter()
            .map(|(name, _)| (name.clone(), None))
            .collect();
        self.push_mirror(&undo, false)?;
        Ok(false)
    }

    /// Commits the server has and we do too.
    fn known_commits(&self) -> Result<Vec<Oid>> {
        let listed: Vec<Oid> = self.refs.by_plain.keys().copied().collect();
        let kinds = self.plain.kinds(&listed)?;
        Ok(listed
            .into_iter()
            .zip(kinds)
            .filter_map(|(oid, kind)| (kind? == Kind::Commit).then_some(oid))
            .collect())
    }

    /// Puts what refs need, encrypted, into the mirror. Returns what the
    /// server's refs should point to, and how many objects were new.
    fn encrypt(
        &self,
        key: &mut Key,
        targets: &[Target],
        known: &[Oid],
    ) -> Result<(Vec<Oid>, usize)> {
        let mut codec = Codec::new(&self.plain, &self.mirror, &mut key.cipher, &mut key.map)?;
        let mut pack = PackWriter::new(&self.dir)?;
        for t in targets {
            codec
                .encrypt(t.plain, known, &mut pack)
                .with_context(|| format!("can't encrypt {}", show(&t.name)))?;
        }
        let count = self.mirror.store(pack)?;
        let mut pack = PackWriter::new(&self.dir)?;
        let mut tips = vec![];
        for t in targets {
            tips.push(codec.seal_target(&t.name, t.plain, t.previous, &mut pack)?);
        }
        self.mirror.store(pack)?;
        drop(codec);
        key.map.save()?;
        Ok((tips, count))
    }

    /// Updates refs on the server to objects in the mirror, or deletes them,
    /// provided that they are still what the mirror says.
    fn push_mirror(&self, updates: &[(String, Option<Oid>)], atomic: bool) -> Result<Report> {
        // There can be many thousands of refs: too many for a command line, and
        // git gets very slow if it has to match them up one by one. So they go
        // to a place of their own, to be pushed with a wildcard.
        self.clear_staging()?;
        let mut staged = String::new();
        let mut specs = String::new();
        for (name, tip) in updates {
            let rest = name.strip_prefix("refs/").context("bad ref name")?;
            match tip {
                Some(tip) => staged += &format!("create {STAGING}{rest} {tip}\n"),
                None => specs += &format!("push = :{name}\n"),
            }
        }
        if !staged.is_empty() {
            self.mirror
                .run_with(&["update-ref", "--stdin"], staged.as_bytes())?;
            specs += &format!("push = {STAGING}*:refs/*\n");
        }
        // With this `fetch` setting, a lease compares the server's refs with the
        // mirror's.
        let mut config = tempfile::NamedTempFile::new_in(&self.dir)?;
        writeln!(config, "[remote \"fit-server\"]")?;
        writeln!(config, "url = {}", url::quoted(&self.url))?;
        writeln!(config, "fetch = +refs/*:refs/*")?;
        write!(config, "{specs}")?;
        config.flush()?;
        let path = config.path().to_str().context("path isn't UTF-8")?;
        let include = format!("include.path={path}");
        let mut args = vec![
            "-c",
            &include,
            "push",
            "--porcelain",
            "--force-with-lease",
            "--no-force-if-includes",
            "--no-verify",
            "--no-follow-tags",
            "--recurse-submodules=no",
            "--no-signed",
        ];
        if atomic {
            args.push("--atomic");
        }
        if self.quiet || !self.progress {
            args.push("--no-progress");
        }
        args.push("fit-server");
        let out = self.mirror.cmd(&args).stdout(Stdio::piped()).output()?;
        // Leftovers don't matter until next time.
        self.clear_staging().ok();
        let mut lines = vec![];
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            // <flag> TAB <from>:<to> TAB <summary>
            let fields: Vec<&str> = line.split('\t').collect();
            if let [flag, refs, summary] = fields[..]
                && let Some((_, name)) = refs.rsplit_once(':')
            {
                lines.push(ReportLine {
                    name: name.to_owned(),
                    failed: flag == "!",
                    summary: summary.to_owned(),
                });
            }
        }
        Ok(Report {
            ok: out.status.success(),
            lines,
        })
    }

    fn clear_staging(&self) -> Result<()> {
        let left = self
            .mirror
            .run(&["for-each-ref", "--format=delete %(refname)", STAGING])?;
        if !left.is_empty() {
            self.mirror.run_with(&["update-ref", "--stdin"], &left)?;
        }
        Ok(())
    }

    /// The server's tip, if pushing `new` is a fast-forward from it.
    fn fast_forwarded(&self, p: &Push, new: Oid) -> Result<Option<Oid>> {
        let Some(old) = self.refs.by_name.get(&p.dst) else {
            return Ok(None);
        };
        let checked = !p.force && !self.leases.contains_key(&p.dst);
        let ahead = checked
            || (self.plain.kinds(&[old.plain, new])? == [Some(Kind::Commit); 2]
                && self.plain.is_ancestor(old.plain, new)?);
        Ok(ahead.then_some(old.tip))
    }

    /// Why a push must not go ahead, where possible in the words git knows how
    /// to explain. `new` is None when deleting.
    ///
    /// Git checks some of this before asking us, but not all: notably, it leaves
    /// it to us to refuse overwriting commits it has never seen.
    fn refusal(&self, p: &Push, new: Option<Oid>) -> Result<Option<String>> {
        let refuse = |why: &str| Ok(Some(why.to_owned()));
        if split_ref(&p.dst).is_none() {
            return refuse("fit only carries branches, tags and notes");
        }
        if new.is_none() && !p.src.is_empty() {
            return refuse("nothing by that name here");
        }
        if p.force {
            return Ok(None);
        }
        if self.refs.unusable.contains_key(&p.dst) {
            return refuse("the server has something else there; to overwrite it, use --force");
        }
        let old = self.refs.by_name.get(&p.dst).map(|r| r.plain);
        if let Some(expected) = self.leases.get(&p.dst) {
            let old = old.unwrap_or(Oid([0; 20])).to_string();
            return match expected == old.as_bytes() {
                true => Ok(None),
                false => refuse("stale info"),
            };
        }
        let (Some(old), Some(new)) = (old, new) else {
            return Ok(None);
        };
        if new == old {
            return Ok(None);
        }
        if p.dst.starts_with(b"refs/tags/") {
            return refuse("already exists");
        }
        match self.plain.kinds(&[old, new])?[..] {
            [None, _] => refuse("fetch first"),
            [Some(Kind::Commit), Some(Kind::Commit)] => match self.plain.is_ancestor(old, new)? {
                true => Ok(None),
                false => refuse("non-fast forward"),
            },
            _ => refuse("needs force"),
        }
    }

    fn say(&self, message: &str) {
        if !self.quiet {
            eprintln!("fit: {message}");
        }
    }
}

fn split_ref(name: &[u8]) -> Option<(&'static str, &[u8])> {
    NAMESPACES
        .iter()
        .find_map(|n| Some((*n, name.strip_prefix(n.as_bytes())?)))
}

/// Everything a ref can't coexist with because it's inside of it: for `a/b/c`,
/// `a` and `a/b`.
fn parents(name: &[u8]) -> impl Iterator<Item = &[u8]> {
    let slashes = (0..name.len()).filter(|&i| name[i] == b'/');
    slashes.map(|i| &name[..i])
}

/// An existing ref that git doesn't allow next to a new one.
fn clash<'n>(names: &BTreeSet<&'n [u8]>, new: &[u8]) -> Option<&'n [u8]> {
    if let Some(outer) = parents(new).find_map(|p| names.get(p)) {
        return Some(outer);
    }
    let inside = [new, b"/"].concat();
    let from = (Bound::Included(&inside[..]), Bound::Unbounded);
    let next = names.range::<[u8], _>(from).next();
    next.copied().filter(|n| n.starts_with(&inside))
}

fn show(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

/// This repository's own settings for reaching servers. Global ones apply to
/// the mirror anyway.
fn network_config(plain: &Repo) -> Result<Vec<(String, String)>> {
    let pattern = r"^(core\.sshcommand|credential\..*|http\..*|url\..*)$";
    let out = plain.config(&["--show-scope", "--get-regexp", pattern])?;
    // Alternating scopes and settings. An included file has the scope of the
    // file that includes it.
    Ok(out
        .as_chunks()
        .0
        .iter()
        .filter(|[scope, _]| scope == "local" || scope == "worktree")
        .map(|[_, setting]| setting.split_once('\n').unwrap_or((setting, "true")))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refs_that_cannot_coexist() {
        let names = BTreeSet::from([&b"refs/heads/a/b"[..], b"refs/heads/a-", b"refs/heads/c"]);
        let clashing = |n: &str| clash(&names, n.as_bytes()).map(show);
        assert_eq!(clashing("refs/heads/a").unwrap(), "refs/heads/a/b");
        assert_eq!(clashing("refs/heads/c/d/e").unwrap(), "refs/heads/c");
        for fine in [
            "refs/heads/a/b",
            "refs/heads/a/c",
            "refs/heads/cc",
            "refs/tags/c/d",
        ] {
            assert_eq!(clashing(fine), None);
        }
    }
}
