//! Talking to repositories through the `git` binary.

use anyhow::{Context, Result, bail, ensure};
use data_encoding::HEXLOWER;
use flate2::{Compression, write::ZlibEncoder};
use sha1::{Digest, Sha1};
use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Oid(pub [u8; 20]);

impl Oid {
    pub fn parse(hex: impl AsRef<[u8]>) -> Result<Self> {
        let hex = hex.as_ref();
        HEXLOWER
            .decode(hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .map(Oid)
            .with_context(|| format!("bad object id {:?}", String::from_utf8_lossy(hex)))
    }

    pub fn of(kind: Kind, data: &[u8]) -> Self {
        let mut h = Sha1::new();
        h.update(format!("{} {}\0", kind.name(), data.len()));
        h.update(data);
        Oid(h.finalize().into())
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&HEXLOWER.encode(&self.0))
    }
}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Commit = 1,
    Tree = 2,
    Blob = 3,
    Tag = 4,
}

impl Kind {
    pub fn parse(name: &str) -> Result<Self> {
        Ok(match name {
            "commit" => Kind::Commit,
            "tree" => Kind::Tree,
            "blob" => Kind::Blob,
            "tag" => Kind::Tag,
            _ => bail!("unknown object type {name:?}"),
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Commit => "commit",
            Kind::Tree => "tree",
            Kind::Blob => "blob",
            Kind::Tag => "tag",
        }
    }
}

/// Variables git exports to point at *a* repository. They must not follow us
/// when we run git on a different one.
pub const REPO_ENV: &[&str] = &[
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_CONFIG",
    "GIT_DIR",
    "GIT_GRAFT_FILE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_PREFIX",
    "GIT_QUARANTINE_PATH",
    "GIT_REPLACE_REF_BASE",
    "GIT_SHALLOW_FILE",
    "GIT_WORK_TREE",
];

pub struct Repo {
    dir: PathBuf,
    foreign: bool,
    env: Vec<(String, String)>,
}

impl Repo {
    /// The repository git started us for.
    pub fn current(dir: PathBuf) -> Self {
        Self {
            dir,
            foreign: false,
            env: vec![],
        }
    }

    /// Any other repository.
    pub fn other(dir: PathBuf) -> Self {
        Self {
            dir,
            foreign: true,
            env: vec![],
        }
    }

    /// Adds configuration for every command, without exposing it in `ps`.
    pub fn add_config(&mut self, settings: &[(String, String)]) {
        let first: usize = std::env::var("GIT_CONFIG_COUNT")
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
        for (i, (key, value)) in settings.iter().enumerate() {
            self.env
                .push((format!("GIT_CONFIG_KEY_{}", first + i), key.clone()));
            self.env
                .push((format!("GIT_CONFIG_VALUE_{}", first + i), value.clone()));
        }
        self.env.push((
            "GIT_CONFIG_COUNT".into(),
            (first + settings.len()).to_string(),
        ));
    }

    pub fn init(&self) -> Result<()> {
        let args = [
            "init",
            "--quiet",
            "--bare",
            "--template=",
            "--object-format=sha1",
        ];
        self.run(&args).map(drop)
    }

    pub fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new("git");
        if self.foreign {
            for var in REPO_ENV {
                c.env_remove(var);
            }
        }
        // Replacement objects would make us encrypt something other than what
        // the ids say.
        c.env("GIT_DIR", &self.dir)
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::inherit());
        c
    }

    pub fn run(&self, args: &[&str]) -> Result<Vec<u8>> {
        self.run_with(args, b"")
    }

    pub fn run_with(&self, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
        let mut child = self
            .cmd(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("can't run git")?;
        let mut stdin = child.stdin.take().expect("piped");
        let out = std::thread::scope(|s| {
            // Ignoring write errors: if git quit early, its status says why.
            s.spawn(move || stdin.write_all(input).ok());
            child.wait_with_output()
        })?;
        ensure!(out.status.success(), "git {} failed", args[0]);
        Ok(out.stdout)
    }

    pub fn text(&self, args: &[&str]) -> Result<String> {
        Ok(String::from_utf8(self.run(args)?)?.trim_end().to_owned())
    }

    /// Configuration values; empty if unset.
    pub fn config(&self, args: &[&str]) -> Result<Vec<String>> {
        let out = self
            .cmd(&["config", "--null"])
            .args(args)
            .stdout(Stdio::piped())
            .output()?;
        Ok(String::from_utf8(out.stdout)?
            .split_terminator('\0')
            .map(str::to_owned)
            .collect())
    }

    pub fn cat_file(&self) -> Result<CatFile> {
        let mut child = self
            .cmd(&["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("can't run git cat-file")?;
        Ok(CatFile {
            input: child.stdin.take(),
            output: BufReader::new(child.stdout.take().expect("piped")),
            child,
        })
    }

    /// Which of these objects exist, and what they are. Keeps the order.
    pub fn kinds(&self, oids: &[Oid]) -> Result<Vec<Option<Kind>>> {
        let input: String = oids.iter().map(|o| format!("{o}\n")).collect();
        let out = self.run_with(
            &["cat-file", "--buffer", "--batch-check=%(objecttype)"],
            input.as_bytes(),
        )?;
        String::from_utf8(out)?
            .lines()
            .map(|l| match l.ends_with(" missing") {
                true => Ok(None),
                false => Kind::parse(l).map(Some),
            })
            .collect()
    }

    /// Looks up revisions, all at once. None for those that don't exist.
    pub fn resolve(&self, revs: &[&[u8]]) -> Result<Vec<Option<Oid>>> {
        if revs.is_empty() {
            return Ok(vec![]);
        }
        let mut input = revs.join(&b'\n');
        input.push(b'\n');
        let args = ["cat-file", "--buffer", "--batch-check=%(objectname)"];
        let out = self.run_with(&args, &input)?;
        let found: Vec<_> = out
            .split(|&b| b == b'\n')
            .take(revs.len())
            .map(|l| Oid::parse(l).ok())
            .collect();
        ensure!(found.len() == revs.len(), "git cat-file stopped early");
        Ok(found)
    }

    pub fn is_ancestor(&self, old: Oid, new: Oid) -> Result<bool> {
        let args = [
            "merge-base",
            "--is-ancestor",
            &old.to_string(),
            &new.to_string(),
        ];
        match self.cmd(&args).status()?.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => bail!("git merge-base failed"),
        }
    }

    /// What `git fetch` would tell index-pack to check, given the settings.
    fn fsck_option(&self) -> Result<Option<String>> {
        let mut wanted = false;
        for name in ["transfer.fsckObjects", "fetch.fsckObjects"] {
            if let Some(value) = self.config(&["--type=bool", "--get", name])?.pop() {
                wanted = value == "true";
            }
        }
        if !wanted {
            return Ok(None);
        }
        let mut checks = vec![];
        for setting in self.config(&["--get-regexp", r"^fetch\.fsck\."])? {
            let (key, value) = setting
                .split_once('\n')
                .context("fetch.fsck setting without a value")?;
            match key.strip_prefix("fetch.fsck.").unwrap_or(key) {
                "skiplist" => {
                    let path = self
                        .config(&["--type=path", "--get", "fetch.fsck.skipList"])?
                        .pop();
                    checks.push(format!(
                        "skiplist={}",
                        path.context("bad fetch.fsck.skipList")?
                    ));
                }
                check => checks.push(format!("{check}={value}")),
            }
        }
        Ok(Some(match checks.is_empty() {
            true => "--strict".to_owned(),
            false => format!("--strict={}", checks.join(",")),
        }))
    }

    /// Stores objects from elsewhere, with the checks the user asked git for.
    pub fn store_fetched(&self, pack: PackWriter) -> Result<usize> {
        let option = self.fsck_option()?;
        self.store_with(pack, option.as_deref())
    }

    pub fn store(&self, pack: PackWriter) -> Result<usize> {
        self.store_with(pack, None)
    }

    fn store_with(&self, pack: PackWriter, option: Option<&str>) -> Result<usize> {
        let count = pack.seen.len();
        if count > 0 {
            let status = self
                .cmd(&["index-pack", "--stdin"])
                .args(option)
                .stdin(pack.finish()?)
                .stdout(Stdio::null())
                .status()?;
            ensure!(status.success(), "git index-pack failed");
        }
        Ok(count)
    }
}

/// A running `git cat-file --batch`.
pub struct CatFile {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl CatFile {
    pub fn read(&mut self, oid: Oid) -> Result<(Kind, Vec<u8>)> {
        writeln!(self.input.as_mut().expect("open"), "{oid}")?;
        let mut header = String::new();
        self.output.read_line(&mut header)?;
        let fields: Vec<&str> = header.split_whitespace().collect();
        let [_, kind, size] = fields[..] else {
            bail!("object {oid} is missing");
        };
        let mut data = vec![0; size.parse()?];
        self.output.read_exact(&mut data)?;
        self.output.read_exact(&mut [0])?;
        Ok((Kind::parse(kind)?, data))
    }
}

impl Drop for CatFile {
    fn drop(&mut self) {
        drop(self.input.take());
        let _ = self.child.wait();
    }
}

/// Builds a packfile in an unnamed temporary file.
pub struct PackWriter {
    file: BufWriter<File>,
    seen: HashSet<Oid>,
}

impl PackWriter {
    pub fn new(tmp: &Path) -> Result<Self> {
        let mut file = BufWriter::new(tempfile::tempfile_in(tmp)?);
        file.write_all(b"PACK\0\0\0\x02\0\0\0\0")?;
        Ok(Self {
            file,
            seen: HashSet::new(),
        })
    }

    pub fn add(&mut self, kind: Kind, data: &[u8], level: Compression) -> Result<Oid> {
        let oid = Oid::of(kind, data);
        if !self.seen.insert(oid) {
            return Ok(oid);
        }
        // Type and size: 4 bits of size in the first byte, then 7 per byte.
        let mut size = data.len();
        let mut byte = (kind as u8) << 4 | (size & 15) as u8;
        size >>= 4;
        while size > 0 {
            self.file.write_all(&[byte | 0x80])?;
            byte = (size & 0x7f) as u8;
            size >>= 7;
        }
        self.file.write_all(&[byte])?;
        let mut z = ZlibEncoder::new(&mut self.file, level);
        z.write_all(data)?;
        z.finish()?;
        Ok(oid)
    }

    /// Fills in the object count and appends the checksum.
    fn finish(self) -> Result<File> {
        let mut file = self.file.into_inner()?;
        file.seek(SeekFrom::Start(8))?;
        file.write_all(&u32::try_from(self.seen.len())?.to_be_bytes())?;
        file.rewind()?;
        let mut hash = Sha1::new();
        let mut buf = vec![0; 1 << 16];
        loop {
            match file.read(&mut buf)? {
                0 => break,
                n => hash.update(&buf[..n]),
            }
        }
        file.write_all(&hash.finalize())?;
        file.rewind()?;
        Ok(file)
    }
}

/// The repository git started us for, if any (`git ls-remote` needs none).
pub fn current_git_dir() -> Option<PathBuf> {
    std::env::var_os("GIT_DIR").map(PathBuf::from)
}
