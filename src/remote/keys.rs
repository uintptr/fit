//! Creating, opening, checking and replacing a repository's key.

use super::url::{file_name, without_password};
use super::{KEY_REF, Remote, Target, show};
use crate::codec::Codec;
use crate::config::{Config, RefName};
use crate::crypto::{Cipher, Domain, Master};
use crate::git::{Kind, Oid, PackWriter};
use crate::identity::{self, Identities};
use crate::map::Map;
use anyhow::{Context, Result, anyhow, bail, ensure};
use flate2::Compression;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// The files in the commit at `KEY_REF`.
const KEY_FILE: &str = "key.age";
const CONFIG_FILE: &str = "config";

/// Shortest prefix accepted in place of a whole public key. They all start with
/// the same 7 characters.
const MIN_PREFIX: usize = 16;

/// An opened repository key, with what depends on it.
pub(super) struct Key {
    pub cipher: Cipher,
    pub map: Map,
    config: Config,
    /// `config.names`, the other way around.
    server_names: HashMap<RefName, String>,
    /// What `KEY_REF` points to.
    commit: Oid,
    /// The files of identities on this machine that open it. The first is the
    /// most likely to be the user's own.
    identities: Vec<PathBuf>,
}

impl Key {
    pub fn commit(&self) -> Oid {
        self.commit
    }

    /// The name a ref has on the server. None if it's of a kind we don't carry.
    pub fn seal_ref(&mut self, name: &[u8]) -> Option<String> {
        let (space, rest) = super::split_ref(name)?;
        if let Some(enc) = self.server_names.get(name) {
            return Some(enc.clone());
        }
        Some(format!("{space}{}", self.cipher.seal_ref(space, rest)))
    }

    /// The real name of a ref on the server. None if it isn't one of ours.
    pub fn open_ref(&mut self, name: &[u8]) -> Option<RefName> {
        let listed = std::str::from_utf8(name).ok();
        if let Some(real) = listed.and_then(|n| self.config.names.get(n)) {
            return Some(real.clone());
        }
        let (space, rest) = super::split_ref(name)?;
        let real = self.cipher.open_ref(space, rest)?;
        let full = [space.as_bytes(), &real].concat();
        // A ref that kept an older name doesn't go by this one.
        (!self.server_names.contains_key(&full)).then_some(full)
    }

    fn new(
        cipher: Cipher,
        map: Map,
        config: Config,
        commit: Oid,
        identities: Vec<PathBuf>,
    ) -> Self {
        let names = config.names.iter();
        let mut key = Self {
            server_names: names
                .map(|(enc, real)| (real.clone(), enc.clone()))
                .collect(),
            cipher,
            map,
            config,
            commit,
            identities: vec![],
        };
        let mut ranked: Vec<_> = identities.into_iter().map(|f| (key.rank(&f), f)).collect();
        ranked.sort();
        key.identities = ranked.into_iter().map(|(_, f)| f).collect();
        key
    }

    /// How likely an identity is the user's own, rather than, say, one they made
    /// for someone else. Lower is likelier.
    fn rank(&self, file: &Path) -> u8 {
        let id = &self.cipher.id()[..8];
        let stem = file.file_stem().unwrap_or_default().to_string_lossy();
        match () {
            // Made along with this very key.
            _ if stem.ends_with(id) => 0,
            // Made for this repository, or an earlier key of it.
            _ if identity::is_ours(file) => 1,
            _ => 2,
        }
    }
}

/// The server repository is in use for something else.
#[derive(Debug)]
pub struct NotEmpty(String);

impl std::error::Error for NotEmpty {}

impl fmt::Display for NotEmpty {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{} already has content that isn't from fit; use an empty repository",
            self.0
        )
    }
}

pub struct Info {
    pub identity: PathBuf,
    /// The identity in use before, after rotating.
    pub old_identity: Option<PathBuf>,
    pub fingerprint: String,
    pub others: Vec<Access>,
    /// What went wrong without keeping the command from doing its job.
    pub warnings: Vec<String>,
}

/// Someone who can open the repository, other than with `Info::identity`.
pub struct Access {
    pub public_key: String,
    /// The identity's file, if it happens to be on this machine too.
    pub file: Option<PathBuf>,
}

impl Remote {
    // ---- opening ----

    /// Opens the key in the mirror, if there is one, and checks that it's the
    /// one we know.
    pub(super) fn unlock(&mut self, start_over: bool) -> Result<()> {
        self.key = None;
        let trusted = self.trusted()?;
        let Some(key) = self.open_key()? else {
            ensure!(
                start_over || trusted.is_none(),
                "the repository on the server is gone: it has been emptied or recreated.\n\
                 To set it up again, with a new key and only the people you add, run\n\
                 \x20 git fit init [--add <key>]... {}",
                self.init_arguments()
            );
            return Ok(());
        };
        let id = key.cipher.id();
        // Anyone can encrypt a key of their own choosing to our public key. If
        // the server swaps the key, using the new one would hand over whatever
        // we push next.
        match trusted.as_deref() {
            None => self.trust_only(&[id])?,
            Some([only]) if only == id => {}
            // We replaced the key but didn't hear back. Now that we know it
            // worked, the old one is no good any more.
            Some([newest, ..]) if newest == id => self.trust_only(&[id])?,
            Some(known) => ensure!(
                known.iter().any(|k| k == id),
                "the repository key on the server has CHANGED since last time.\n\
                 If it was rotated, and `git fit rotate` showed the fingerprint\n\
                 \x20 {id}\n\
                 then accept it with\n\
                 \x20 git fit trust {id}{}\n\
                 Otherwise, someone may be trying to read what you push.",
                self.argument()
            ),
        }
        self.key = Some(key);
        Ok(())
    }

    fn open_key(&self) -> Result<Option<Key>> {
        let refs = self.mirror_refs()?;
        let Some(&commit) = refs.get(KEY_REF.as_bytes()) else {
            if !refs.is_empty() {
                return Err(NotEmpty(without_password(&self.url)).into());
            }
            return Ok(None);
        };
        let read = |file| {
            let object = format!("{commit}:{file}");
            self.mirror.run(&["cat-file", "blob", &object])
        };
        let (master, identities) = Master::unwrap(&read(KEY_FILE)?, &self.identities()?)?;
        let mut cipher = Cipher::new(&master);
        let config = cipher.open_text(Domain::Config, &read(CONFIG_FILE)?)?;
        let map = Map::open(&self.map_path(&cipher))?;
        let config = Config::parse(&config)?;
        Ok(Some(Key::new(cipher, map, config, commit, identities)))
    }

    fn map_path(&self, cipher: &Cipher) -> PathBuf {
        self.dir.join(format!("map-{}", cipher.id()))
    }

    fn identities(&self) -> Result<Identities> {
        let setting = ["--type=path", "--get", "fit.identities"];
        if let Some(dir) = self.plain.config(&setting)?.pop() {
            return Ok(Identities::new(dir.into()));
        }
        let config = match std::env::var_os("XDG_CONFIG_HOME") {
            Some(dir) if !dir.is_empty() => PathBuf::from(dir),
            _ => Path::new(&std::env::var_os("HOME").context("HOME isn't set")?).join(".config"),
        };
        Ok(Identities::new(config.join("fit/identities")))
    }

    /// Fingerprints of the keys we accept. None before the first contact. More
    /// than one, newest first, if we don't know whether replacing it worked.
    fn trusted(&self) -> Result<Option<Vec<String>>> {
        match fs::read_to_string(self.dir.join("trusted")) {
            Ok(ids) => Ok(Some(ids.lines().map(str::to_owned).collect())),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).context("can't read the trusted fingerprint"),
        }
    }

    fn trust_only(&self, ids: &[&str]) -> Result<()> {
        let new = self.dir.join("trusted.new");
        fs::write(&new, ids.join("\n"))?;
        Ok(fs::rename(new, self.dir.join("trusted"))?)
    }

    /// How to name this remote to `git fit`, if it needs naming.
    fn argument(&self) -> String {
        match self.name.as_str() {
            "origin" => String::new(),
            // Used by URL, without a name.
            name if name.contains("::") || name.contains('/') => {
                format!(" fit::{}", self.url_to_type())
            }
            name => format!(" {name}"),
        }
    }

    fn init_arguments(&self) -> String {
        match self.argument() {
            name if name.contains("::") => self.url_to_type(),
            name => format!("{}{name}", self.url_to_type()),
        }
    }

    /// For showing in a command. Stays out of logs if there's a password in it.
    fn url_to_type(&self) -> String {
        match without_password(&self.url) == self.url {
            true => self.url.clone(),
            false => "<url>".to_owned(),
        }
    }

    // ---- replacing ----

    /// Makes a key, and an identity to go with it. The key is left in the mirror
    /// for `install` to push.
    fn new_key(&self, others: &[String], names: BTreeMap<String, RefName>) -> Result<Key> {
        for r in others {
            identity::parse_recipient(r)?;
        }
        let master = Master::generate()?;
        let mut cipher = Cipher::new(&master);
        // On disk before anything depends on it.
        let url = without_password(&self.url);
        let name = format!("{}-{}", file_name(&url), &cipher.id()[..8]);
        let (identity, public) = self.identities()?.create(&name, &url)?;

        let mut recipients = vec![public];
        for r in others {
            if !recipients.contains(r) {
                recipients.push(r.clone());
            }
        }
        let wrapped = master.wrap(&recipients)?;
        let config = Config { recipients, names };
        let sealed = cipher.seal_text(Domain::Config, &config.to_bytes());

        let store = Compression::none();
        let mut pack = PackWriter::new(&self.dir)?;
        let mut tree = vec![];
        for (file, data) in [(CONFIG_FILE, sealed.as_bytes()), (KEY_FILE, &wrapped)] {
            let oid = pack.add(Kind::Blob, data, store)?;
            tree.extend_from_slice(format!("100644 {file}\0").as_bytes());
            tree.extend_from_slice(&oid.0);
        }
        let tree = pack.add(Kind::Tree, &tree, store)?;
        let who = "fit <fit@localhost> 0 +0000";
        let commit = format!("tree {tree}\nauthor {who}\ncommitter {who}\n\nfit repository key\n");
        let commit = pack.add(Kind::Commit, commit.as_bytes(), store)?;
        self.mirror.store(pack)?;
        let map = Map::open(&self.map_path(&cipher))?;
        Ok(Key::new(cipher, map, config, commit, vec![identity]))
    }

    /// Pushes a new key, along with refs encrypted with it: all of it, or
    /// nothing. The mirror's refs must still be what the caller based them on.
    ///
    /// The new identity may be the only thing that opens the server's copy from
    /// here on. So it's only ever deleted if the server confirms that it's still
    /// using another key.
    fn install(&self, new: &Key, updates: &[(String, Option<Oid>)]) -> Result<()> {
        let id = new.cipher.id();
        let file = new.identities[0].display();
        let before = self.trusted()?;
        let before: Option<Vec<&str>> = before
            .as_ref()
            .map(|ids| ids.iter().map(String::as_str).collect());
        // Accept both until we know which one the server has.
        let either = [&[id][..], before.as_deref().unwrap_or_default()].concat();
        self.trust_only(&either)?;

        let mut all = vec![(KEY_REF.to_owned(), Some(new.commit))];
        all.extend_from_slice(updates);
        let report = self.push_mirror(&all, !updates.is_empty())?;
        let installed = report.ok
            || match self.server_key() {
                Ok(now) => now == Some(new.commit),
                Err(e) => {
                    if before.is_none() {
                        // Whichever key turns up, there's nothing to protect yet.
                        fs::remove_file(self.dir.join("trusted"))?;
                    }
                    return Err(e.context(format!(
                        "lost contact while replacing the repository key, so it's unclear whether \
                         that worked.\n\
                         KEEP the new identity, {file}, and back it up:\n\
                         it may be the only one that opens the repository now. Once the server is \
                         reachable, `git fit info` shows which one is in use"
                    )));
                }
            };
        if installed {
            // From here on the old key is no good, even if the server brings it
            // back. If this fails, `unlock` sees to it.
            self.trust_only(&[id]).ok();
            return Ok(());
        }

        let refusals = report.lines.iter().filter(|l| l.failed);
        let refusals: Vec<&str> = refusals.map(|l| l.summary.as_str()).collect();
        let mut why = "the server didn't accept the new key; nothing has changed there".to_owned();
        if let Some(first) = refusals.first() {
            why += &format!(": {first}");
        }
        if refusals.is_empty() || refusals.iter().any(|r| r.contains("remote failure")) {
            // It didn't say no. It could conceivably still be working on it.
            why += &format!("\n(kept the new identity, {file}, just in case)");
        } else {
            fs::remove_file(&new.identities[0])?;
            fs::remove_file(self.map_path(&new.cipher))?;
            match before {
                Some(ids) => self.trust_only(&ids)?,
                None => fs::remove_file(self.dir.join("trusted"))?,
            }
        }
        bail!(why)
    }

    /// The commit with the key that the server has right now.
    pub(super) fn server_key(&self) -> Result<Option<Oid>> {
        let args = ["ls-remote", "--end-of-options", &self.url, KEY_REF];
        let out = self.mirror.text(&args)?;
        out.split_once('\t')
            .map(|(oid, _)| Oid::parse(oid))
            .transpose()
    }

    /// Sets up an empty server repository, before anything is pushed to it.
    fn create_key(&mut self, add: &[String]) -> Result<()> {
        let mut others = self.plain.config(&["--get-all", "fit.recipient"])?;
        others.extend_from_slice(add);
        let key = self.new_key(&others, BTreeMap::new())?;
        self.install(&key, &[])?;
        self.key = Some(key);
        Ok(())
    }

    /// For a first push without `git fit init`.
    pub(super) fn create_key_if_missing(&mut self) -> Result<()> {
        if self.key.is_none() {
            self.create_key(&[])?;
            let key = self.key.as_ref().expect("just created");
            // Not something to miss, so not subject to --quiet.
            eprintln!(
                "fit: created this repository's identity: {}\n\
                 fit: BACK IT UP. Without it, what's on the server can't be read.",
                key.identities[0].display()
            );
        }
        Ok(())
    }

    // ---- commands ----

    /// Sets up the server repository. Also returns whether that was needed.
    pub fn init(&mut self, add: &[String]) -> Result<(Info, bool)> {
        let _lock = self.lock()?;
        self.refresh(true)?;
        let new = self.key.is_none();
        if new {
            self.create_key(add)?;
        } else {
            ensure!(
                add.is_empty(),
                "the server repository is already set up; to give access, use: git fit rotate --add"
            );
        }
        Ok((self.describe(self.key.as_ref().expect("set up"))?, new))
    }

    pub fn info(&mut self) -> Result<Info> {
        let _lock = self.lock()?;
        self.refresh(false)?;
        let key = self.key.as_ref();
        self.describe(key.context("nothing has been pushed there yet")?)
    }

    fn describe(&self, key: &Key) -> Result<Info> {
        let identity = key.identities[0].clone();
        let mut here = self.identities()?.public_keys()?;
        let mut others = vec![];
        for r in &key.config.recipients {
            let file = here.remove(r);
            if file.as_ref() != Some(&identity) {
                let public_key = r.clone();
                others.push(Access { public_key, file });
            }
        }
        Ok(Info {
            identity,
            old_identity: None,
            fingerprint: key.cipher.id().to_owned(),
            others,
            warnings: vec![],
        })
    }

    /// Replaces the repository key and the user's identity, and encrypts
    /// everything on the server again.
    pub fn rotate(&mut self, add: &[String], remove: &[String]) -> Result<Info> {
        let _lock = self.lock()?;
        self.refresh(false)?;
        let mut old = self
            .key
            .take()
            .context("nothing has been pushed there yet")?;
        if let Some(name) = self.refs.unusable.keys().next() {
            bail!(
                "{} can't be encrypted again as it is on the server (see above).\n\
                 Overwrite it first, with git push --force, or delete it",
                show(name)
            );
        }
        let others = self.next_recipients(&old, add, remove)?;

        // The server may have branches this clone never fetched. Get them too.
        self.say("decrypting...");
        let wants: Vec<Oid> = self.refs.by_name.values().map(|r| r.enc).collect();
        self.decrypt(&mut old, &wants, &[])?;

        let mut names = BTreeMap::new();
        let mut targets = vec![];
        for (name, r) in &self.refs.by_name {
            let enc_name = old.seal_ref(name).context("ref of unknown kind")?;
            names.insert(enc_name, name.clone());
            targets.push(Target {
                name: name.clone(),
                plain: r.plain,
                previous: None,
            });
        }
        let mut new = self.new_key(&others, names)?;
        self.say("encrypting with the new key...");
        let tips = match self.encrypt(&mut new, &targets, &[]) {
            Ok((tips, _)) => tips,
            Err(e) => {
                // Nobody has seen it yet.
                fs::remove_file(&new.identities[0])?;
                fs::remove_file(self.map_path(&new.cipher))?;
                return Err(e);
            }
        };
        let mut updates = vec![];
        for (t, tip) in targets.iter().zip(tips) {
            updates.push((new.seal_ref(&t.name).context("bad ref")?, Some(tip)));
        }
        self.say("replacing what's on the server...");
        self.install(&new, &updates)?;

        // It's done, and the user has to hear about the new identity no matter
        // what. So nothing after this may fail the command.
        let old_identity = old.identities[0].clone();
        let mut info = self.describe(&new).unwrap_or_else(|_| Info {
            identity: new.identities[0].clone(),
            old_identity: None,
            fingerprint: new.cipher.id().to_owned(),
            others: vec![],
            warnings: vec!["can't tell who else has access; see git fit info".to_owned()],
        });
        info.old_identity = Some(old_identity);
        match self.carry_over(&mut old, &mut new) {
            Ok(problems) => info.warnings.extend(problems),
            Err(e) => info.warnings.push(format!(
                "can't check whether anything was pushed meanwhile: {e:#}"
            )),
        }
        drop((old, new));
        if let Err(e) = self.forget_objects() {
            let dir = self.dir.display();
            info.warnings.push(format!(
                "can't clean up; it's safe to delete {dir}/mirror.git and {dir}/map-*: {e:#}"
            ));
        }
        Ok(info)
    }

    /// Who, besides the user, has access after rotating.
    fn next_recipients(&self, old: &Key, add: &[String], remove: &[String]) -> Result<Vec<String>> {
        // With several identities on this machine, only one is being replaced.
        // The others may be there for someone else.
        let mine = &old.identities[0];
        let equal: Vec<_> = old
            .identities
            .iter()
            .filter(|f| old.rank(f) == old.rank(mine))
            .map(|f| format!("\n  {}", f.display()))
            .collect();
        ensure!(
            equal.len() == 1,
            "several identities on this machine open the repository, and it's unclear which one\n\
             to replace. Move the ones that aren't yours to another directory:{}",
            equal.concat()
        );
        let mine = identity::public_keys_in(mine)?;
        let all = &old.config.recipients;
        let mut others: Vec<String> = all.iter().filter(|r| !mine.contains(r)).cloned().collect();
        for prefix in remove {
            let matches = all.iter().filter(|r| r.starts_with(prefix)).count();
            ensure!(
                prefix.len() >= MIN_PREFIX && matches == 1,
                "{prefix:?} doesn't single out anyone with access; see: git fit info{}",
                self.argument()
            );
            others.retain(|r| !r.starts_with(prefix));
        }
        others.extend_from_slice(add);
        Ok(others)
    }

    /// Encrypts again what others pushed, with the old key, just before we
    /// replaced it. Returns what couldn't be saved.
    fn carry_over(&self, old: &mut Key, new: &mut Key) -> Result<Vec<String>> {
        self.update_mirror()?;
        let mut strays = vec![];
        let mut problems = vec![];
        for (enc_name, tip) in self.mirror_refs()? {
            if new.open_ref(&enc_name).is_none()
                && let Some(name) = old.open_ref(&enc_name)
            {
                strays.push((String::from_utf8(enc_name)?, name, tip));
            }
        }
        for (enc_name, name, tip) in strays {
            if let Err(e) = self.carry_over_ref(old, new, &enc_name, &name, tip) {
                problems.push(format!(
                    "{} was pushed meanwhile, with the old key. Have it pushed again: {e:#}",
                    show(&name)
                ));
            }
        }
        Ok(problems)
    }

    fn carry_over_ref(
        &self,
        old: &mut Key,
        new: &mut Key,
        enc_name: &str,
        name: &[u8],
        tip: Oid,
    ) -> Result<()> {
        let (plain, enc) = Codec::new(&self.plain, &self.mirror, &mut old.cipher, &mut old.map)?
            .open_target(name, tip)?;
        self.decrypt(old, &[enc], &[])?;
        let target = Target {
            name: name.to_vec(),
            plain,
            previous: None,
        };
        let (tips, _) = self.encrypt(new, &[target], &[])?;
        let new_name = new.seal_ref(name).context("ref of unknown kind")?;
        let updates = [
            (new_name.clone(), Some(tips[0])),
            (enc_name.to_owned(), None),
        ];
        let report = self.push_mirror(&updates, false)?;
        // Failing to delete the old one doesn't matter: nobody will look at it.
        match report.lines.iter().find(|l| l.name == new_name) {
            Some(line) if !line.failed => Ok(()),
            Some(line) => Err(anyhow!("{}", line.summary)),
            None => Err(anyhow!("no answer from the server")),
        }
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
        if self.trusted()?.is_some_and(|ids| ids == [fingerprint]) {
            return Ok(None);
        }
        self.trust_only(&[fingerprint])?;
        drop(key);
        self.forget_objects()?;
        Ok(None)
    }

    /// Drops what only an old key could read from the mirror. The id maps have
    /// to go first, since they promise that everything in them is there. They
    /// are only caches.
    fn forget_objects(&self) -> Result<()> {
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with("map-") {
                fs::remove_file(entry.path())?;
            }
        }
        self.mirror.run(&["repack", "--quiet", "-a", "-d"])?;
        Ok(())
    }
}
