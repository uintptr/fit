//! Creating, opening, checking and replacing a repository's key.

use super::trust::config_dir;
use super::url::{file_name, without_password};
use super::{KEY_REF, Remote, Target, show};
use crate::codec::Codec;
use crate::config::{Config, RefName};
use crate::crypto::{Cipher, Domain, Master};
use crate::git::{Kind, Oid, PackWriter};
use crate::identity::{self, Identities, Stored};
use crate::map::Map;
use anyhow::{Context, Result, anyhow, bail, ensure};
use flate2::Compression;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::path::PathBuf;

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
    /// The identities that open it. The first is the most likely to be the user's
    /// own.
    identities: Vec<Stored>,
    /// What identities made for this repository call it.
    place: String,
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
        identities: Vec<Stored>,
        place: String,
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
            place,
        };
        key.identities = identities;
        let ranks: Vec<_> = key.identities.iter().map(|i| key.rank(i)).collect();
        let mut ranked: Vec<_> = ranks.into_iter().zip(key.identities).collect();
        ranked.sort_by_key(|(rank, _)| *rank);
        key.identities = ranked.into_iter().map(|(_, i)| i).collect();
        key
    }

    /// How likely an identity is the user's own, rather than, say, one they made
    /// for someone else. Lower is likelier.
    fn rank(&self, identity: &Stored) -> u8 {
        let notes = identity.notes();
        let id = self.cipher.id();
        match () {
            // Made along with this very key. The first ones only say so in their
            // file's name.
            _ if notes.iter().any(|n| n.key == id) || identity.name.ends_with(&id[..8]) => 0,
            // Made for an earlier key of this repository.
            _ if notes.iter().any(|n| n.url == self.place) => 1,
            // Made by fit, as opposed to age-keygen.
            _ if notes.iter().any(|n| !n.url.is_empty()) => 2,
            _ => 3,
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
    pub identity: Stored,
    /// When the identity was made, if known.
    pub created: Option<String>,
    /// The identity in use before, after rotating.
    pub old_identity: Option<Stored>,
    pub fingerprint: String,
    pub others: Vec<Access>,
    /// What went wrong without keeping the command from doing its job.
    pub warnings: Vec<String>,
}

/// Someone who can open the repository, other than with `Info::identity`.
pub struct Access {
    pub public_key: String,
    /// Where the identity is, if we happen to have that too.
    pub place: Option<String>,
}

impl Remote {
    // ---- opening ----

    pub(super) fn open_key(&self) -> Result<Option<Key>> {
        let refs = self.mirror_refs()?;
        let Some(&commit) = refs.get(KEY_REF.as_bytes()) else {
            if !refs.is_empty() {
                return Err(NotEmpty(without_password(&self.url)).into());
            }
            return Ok(None);
        };
        let files = self
            .mirror
            .text(&["ls-tree", "--name-only", &commit.to_string()])?;
        ensure!(
            [KEY_FILE, CONFIG_FILE]
                .iter()
                .all(|f| files.lines().any(|l| l == *f)),
            "this repository's key is stored in a way this version of fit doesn't know \
             (made by a newer fit?)"
        );
        let read = |file| {
            let object = format!("{commit}:{file}");
            self.mirror.run(&["cat-file", "blob", &object])
        };
        let (master, identities) = Master::unwrap(&read(KEY_FILE)?, self.identities()?)?;
        let mut cipher = Cipher::new(&master);
        let config = cipher.open_text(Domain::Config, &read(CONFIG_FILE)?)?;
        let map = Map::open(&self.map_path(&cipher))?;
        let config = Config::parse(&config)?;
        let place = self.place();
        let key = Key::new(cipher, map, config, commit, identities, place);
        Ok(Some(key))
    }

    fn map_path(&self, cipher: &Cipher) -> PathBuf {
        self.dir.join(format!("map-{}", cipher.id()))
    }

    pub(super) fn identities(&self) -> Result<&Identities> {
        if let Some(identities) = self.identities.get() {
            return Ok(identities);
        }
        let setting = |args: &[&str]| anyhow::Ok(self.plain.config(args)?.pop());
        let dir = match setting(&["--type=path", "--get", "fit.identities"])? {
            Some(dir) => dir.into(),
            None => config_dir()?.join("identities"),
        };
        let read = setting(&["--get", "fit.readCommand"])?;
        let save = setting(&["--get", "fit.saveCommand"])?;
        let identities = Identities::new(dir, read, save, self.thorough);
        Ok(self.identities.get_or_init(|| identities))
    }

    /// How to name this remote to `git fit`, if it needs naming.
    pub(super) fn argument(&self) -> String {
        match self.name.as_str() {
            "origin" => String::new(),
            // Used by URL, without a name.
            name if name.contains("::") || name.contains('/') => {
                format!(" fit::{}", self.url_to_type())
            }
            name => format!(" {name}"),
        }
    }

    pub(super) fn init_arguments(&self) -> String {
        match self.argument() {
            name if name.contains("::") => self.url_to_type(),
            name => format!("{}{name}", self.url_to_type()),
        }
    }

    /// For showing in a command. Stays out of logs if there's a password in it.
    pub(super) fn url_to_type(&self) -> String {
        match without_password(&self.url) == self.url {
            true => self.url.clone(),
            false => "<url>".to_owned(),
        }
    }

    // ---- replacing ----

    /// Makes a key, and an identity to go with it. The key is left in the mirror
    /// for `install` to push, after saving the identity. `replaces` is for the
    /// user's other machines: the keys that they may still know.
    fn new_key(
        &self,
        others: &[String],
        names: BTreeMap<String, RefName>,
        replaces: &[String],
    ) -> Result<Key> {
        for r in others {
            identity::parse_recipient(r)?;
        }
        let master = Master::generate()?;
        let mut cipher = Cipher::new(&master);
        let url = self.place();
        let name = format!("{}-{}", file_name(&url), &cipher.id()[..8]);
        let identities = self.identities()?;
        let (identity, public) = identities.generate(&name, &url, cipher.id(), replaces)?;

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
        let identities = vec![identity];
        Ok(Key::new(cipher, map, config, commit, identities, url))
    }

    /// Pushes a new key, along with refs encrypted with it: all of it, or
    /// nothing. The mirror's refs must still be what the caller based them on.
    ///
    /// The new identity may be the only thing that opens the server's copy from
    /// here on. So it's only ever deleted if the server confirms that it's still
    /// using another key.
    fn install(&self, new: &Key, updates: &[(String, Option<Oid>)]) -> Result<()> {
        let id = new.cipher.id();
        let identity = &new.identities[0];
        let before = self.memory()?;
        // Before anything depends on it.
        self.identities()?.save(identity)?;

        let mut all = vec![(KEY_REF.to_owned(), Some(new.commit))];
        all.extend_from_slice(updates);
        if let Err(e) = self.expect(id) {
            return Err(self.give_up(new, &format!("{e:#}")));
        }
        let sent = self.push_mirror(&all, !updates.is_empty());
        let installed = sent.as_ref().is_ok_and(|report| report.ok)
            || match self.server_key() {
                Ok(now) => now == Some(new.commit),
                Err(e) => {
                    if before.accepted().is_none() {
                        // Whichever key turns up, there's nothing to protect yet.
                        self.forget(id).ok();
                    }
                    return Err(e.context(format!(
                        "lost contact while replacing the repository key, so it's unclear whether \
                         that worked.\n\
                         KEEP the new identity, {identity}, and back it up:\n\
                         it may be the only one that opens the repository now. Once the server is \
                         reachable, `git fit info` shows which one is in use"
                    )));
                }
            };
        if installed {
            // If this fails, `unlock` sees to it.
            self.confirm(id).ok();
            return Ok(());
        }

        let report = match sent {
            Ok(report) => report,
            Err(e) => return Err(self.give_up(new, &format!("{e:#}"))),
        };
        let refusals = report.lines.iter().filter(|l| l.failed);
        let refusals: Vec<&str> = refusals.map(|l| l.summary.as_str()).collect();
        let mut why = "the server didn't accept the new key; nothing has changed there".to_owned();
        if let Some(first) = refusals.first() {
            why += &format!(": {first}");
        }
        if refusals.is_empty() || refusals.iter().any(|r| r.contains("remote failure")) {
            // It didn't say no. It could conceivably still be working on it.
            bail!(
                "{why}\n\
                 Kept the new identity, {identity}, in case it still does.\n\
                 If `git fit info` still doesn't show that one later, delete it: machines that\n\
                 are new to the repository would expect its key"
            );
        }
        Err(self.give_up(new, &why))
    }

    /// Undoes what was done for a key that isn't on the server. Returns the error
    /// to report, with whatever the user has to do about it.
    fn give_up(&self, new: &Key, why: &str) -> anyhow::Error {
        fs::remove_file(self.map_path(&new.cipher)).ok();
        // It doesn't hurt to keep expecting a key that only the user has.
        self.forget(new.cipher.id()).ok();
        let rest = match self.identities() {
            Ok(identities) => identities.discard(&new.identities[0]),
            Err(e) => format!("\nDelete {}: it isn't in use ({e:#})", new.identities[0]),
        };
        anyhow!("{why}{rest}")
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
        // If we know the server from before, it has been emptied since.
        let history = self.memory()?.history();
        let key = self.new_key(&others, BTreeMap::new(), &history)?;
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
            let identity = &key.identities[0];
            eprintln!("fit: created this repository's identity: {identity}");
            if identity.is_file() {
                eprintln!("fit: BACK IT UP. Without it, what's on the server can't be read.");
            }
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
        Ok((self.describe(self.key.as_ref().expect("set up")), new))
    }

    pub fn info(&mut self) -> Result<Info> {
        let _lock = self.lock()?;
        self.refresh(false)?;
        let key = self.key.as_ref();
        Ok(self.describe(key.context("nothing has been pushed there yet")?))
    }

    /// Never fails: after changing something, the user has to hear about it.
    fn describe(&self, key: &Key) -> Info {
        let id = key.cipher.id();
        let identity = key.identities[0].clone();
        let mut warnings = vec![];
        let found = self
            .identities()
            .and_then(|all| Ok((all.public_keys()?, all.notes()?)));
        let (mut here, notes) = found.unwrap_or_else(|e| {
            warnings.push(format!("can't tell what other identities are here: {e:#}"));
            Default::default()
        });
        for n in notes {
            if n.key != id && n.replaces.iter().any(|i| i == id) {
                warnings.push(format!(
                    "{} was made for a key to replace this one, but the server doesn't have that.\n\
                     Either rotating failed, or the server has gone back to an older key. If you're \
                     sure\nthat rotating failed, delete that identity: machines that are new to the \
                     repository\nwould expect its key",
                    n.place
                ));
            }
        }
        // Comparing where they are wouldn't do: two can look the same there.
        let mine = identity.public_keys().unwrap_or_default();
        let others = key.config.recipients.iter().filter(|r| !mine.contains(r));
        let others = others.map(|r| Access {
            public_key: r.clone(),
            place: here.remove(r),
        });
        Info {
            created: identity.created(id),
            old_identity: None,
            fingerprint: id.to_owned(),
            others: others.collect(),
            identity,
            warnings,
        }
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
        // Other machines may know an earlier key, if it was someone else who
        // rotated last, or if they haven't been used for a while.
        let mut history = vec![old.cipher.id().to_owned()];
        history.extend(self.memory()?.history());
        for n in old.identities[0].notes() {
            // The same file, or the same identity, can be for others too.
            if n.key == old.cipher.id() || n.url == old.place {
                history.push(n.key);
                history.extend(n.replaces);
            }
        }
        let mut new = self.new_key(&others, names, &history)?;
        self.say("encrypting with the new key...");
        let tips = match self.encrypt(&mut new, &targets, &[]) {
            Ok((tips, _)) => tips,
            Err(e) => {
                // Nobody has seen it yet.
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
        let mut info = self.describe(&new);
        info.old_identity = Some(old_identity);
        match self.carry_over(&mut old, &mut new) {
            Ok(problems) => info.warnings.extend(problems),
            Err(e) => info.warnings.push(format!(
                "can't check whether anything was pushed meanwhile: {e:#}"
            )),
        }
        drop((old, new));
        if let Err(e) = self.forget_objects() {
            info.warnings.push(format!("{}: {e:#}", self.leftovers()));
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
            .map(|f| format!("\n  {f}"))
            .collect();
        ensure!(
            equal.len() == 1,
            "several identities on this machine open the repository, and it's unclear which one\n\
             to replace. Move the ones that aren't yours somewhere else:{}",
            equal.concat()
        );
        let mine = mine.public_keys()?;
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

    /// Drops what only an old key could read from the mirror. The id maps have
    /// to go first, since they promise that everything in them is there. They
    /// are only caches.
    pub(super) fn forget_objects(&self) -> Result<()> {
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with("map-") {
                fs::remove_file(entry.path())?;
            }
        }
        self.mirror.run(&["repack", "--quiet", "-a", "-d"])?;
        Ok(())
    }

    /// What to say if that fails.
    pub(super) fn leftovers(&self) -> String {
        let dir = self.dir.display();
        format!("can't clean up; it's safe to delete {dir}/mirror.git and {dir}/map-*")
    }
}
