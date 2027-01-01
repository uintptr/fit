//! Drives real `git` against a bare repository standing in for the server.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct World {
    root: tempfile::TempDir,
}

impl World {
    /// An empty server.
    fn new() -> Self {
        // On macOS, there's a symlink in its path, which git and fit resolve.
        let temp = fs::canonicalize(std::env::temp_dir()).unwrap();
        let w = World {
            root: tempfile::tempdir_in(temp).unwrap(),
        };
        // After fetching, git tidies up in the background. `git fsck` fails if that
        // replaces a pack at the wrong moment, so here, it has to finish first.
        fs::write(
            w.path("gitconfig"),
            "[user]\nname = Secret Author\nemail = secret@example.com\n\
             [init]\ndefaultBranch = main\n[advice]\ndetachedHead = false\n\
             [maintenance]\nautoDetach = false\n[gc]\nautoDetach = false\n",
        )
        .unwrap();
        w.git(".", &["init", "-q", "--bare", "server.git"]);
        w
    }

    fn path(&self, p: &str) -> PathBuf {
        self.root.path().join(p)
    }

    /// Where someone keeps their identities. Each person is a separate machine.
    fn identities(&self, who: &str) -> Vec<PathBuf> {
        let dir = self.path(who).join("fit/identities");
        let files = fs::read_dir(dir).into_iter().flatten();
        let mut files: Vec<_> = files.map(|f| f.unwrap().path()).collect();
        files.sort();
        files
    }

    fn keygen(&self, who: &str) -> String {
        let id = age::pq::Identity::generate();
        let secret = age::secrecy::ExposeSecret::expose_secret(&id.to_string()).to_owned();
        fs::create_dir_all(self.path(who).join("fit/identities")).unwrap();
        fs::write(self.path(who).join("fit/identities/mine.txt"), secret).unwrap();
        id.to_public().to_string()
    }

    fn copy_identity(&self, file: &Path, to: &str) {
        let dir = self.path(to).join("fit/identities");
        fs::create_dir_all(&dir).unwrap();
        fs::copy(file, dir.join(file.file_name().unwrap())).unwrap();
    }

    fn url(&self) -> String {
        format!("fit::{}", self.path("server.git").display())
    }

    fn try_as(&self, who: &str, dir: &str, args: &[&str]) -> Output {
        let mut git = self.command("git", who, dir);
        git.args(args).output().unwrap()
    }

    /// Any program, set up so that it can't see or touch the real user's things.
    fn command(&self, program: &str, who: &str, dir: &str) -> Command {
        let bin = Path::new(env!("CARGO_BIN_EXE_git-remote-fit"));
        let bin = bin.parent().unwrap().display();
        let mut command = Command::new(program);
        // Tests may be running from a git hook, where these point at the
        // developer's own repository.
        for (name, _) in std::env::vars_os() {
            if name.as_encoded_bytes().starts_with(b"GIT_") {
                command.env_remove(name);
            }
        }
        command
            .current_dir(self.path(dir))
            .env("PATH", format!("{bin}:{}", std::env::var("PATH").unwrap()))
            .env("HOME", self.root.path())
            .env("GIT_CONFIG_GLOBAL", self.path("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("XDG_CONFIG_HOME", self.path(who));
        command
    }

    /// Installs a hook. In it, `as <who> <dir>` prepares for using another
    /// clone.
    fn hook(&self, path: &str, script: &str) {
        let root = self.root.path().display();
        let script = format!(
            "#!/bin/sh\nas() {{\n  unset $(git rev-parse --local-env-vars) GIT_QUARANTINE_PATH\n  \
             export XDG_CONFIG_HOME={root}/$1; cd {root}/$2\n}}\n{script}\n"
        );
        fs::create_dir_all(self.path(path).parent().unwrap()).unwrap();
        fs::write(self.path(path), script).unwrap();
        fs::set_permissions(self.path(path), fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// The names of the server's refs, as fit shows them.
    fn listed(&self) -> Vec<String> {
        let out = self.git(".", &["ls-remote", &self.url()]);
        let names = out
            .lines()
            .map(|l| l.split_once('\t').unwrap().1.to_owned());
        names.filter(|n| n != "HEAD").collect()
    }

    fn git(&self, dir: &str, args: &[&str]) -> String {
        self.git_as("alice", dir, args)
    }

    fn git_as(&self, who: &str, dir: &str, args: &[&str]) -> String {
        let out = self.try_as(who, dir, args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "git {args:?} in {dir}:\n{err}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn fails(&self, who: &str, dir: &str, args: &[&str]) -> String {
        let out = self.try_as(who, dir, args);
        assert!(
            !out.status.success(),
            "git {args:?} in {dir} should have failed"
        );
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn commit(&self, dir: &str, file: &str, contents: &str) {
        let path = self.path(dir).join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
        self.git(dir, &["add", "-A"]);
        self.git(dir, &["commit", "-qm", &format!("secret-message {file}")]);
    }

    /// A repository with one commit, pushed.
    fn pushed(&self) {
        self.git(".", &["init", "-q", "a"]);
        self.git("a", &["remote", "add", "origin", &self.url()]);
        self.commit("a", "src/one.txt", "one\n");
        self.git("a", &["push", "-q", "-u", "origin", "main"]);
    }

    fn server_objects(&self) -> BTreeSet<String> {
        let args = [
            "cat-file",
            "--batch-all-objects",
            "--batch-check=%(objectname)",
        ];
        self.git("server.git", &args)
            .lines()
            .map(String::from)
            .collect()
    }

    fn server_ref(&self, prefix: &str) -> String {
        self.git(
            "server.git",
            &["for-each-ref", "--format=%(refname)", prefix],
        )
    }
}

/// Refs and their ids, without the remote-tracking ones.
fn refs(w: &World, dir: &str) -> String {
    w.git(dir, &["for-each-ref", "refs/heads", "refs/tags"])
}

#[test]
fn clone_restores_everything_and_the_server_sees_nothing() {
    let w = World::new();
    w.git(".", &["init", "-q", "a"]);
    w.commit("a", "secret-dir/secret name é.txt", "secret-contents\n");
    fs::write(w.path("a/nothing-inside"), "").unwrap();
    fs::write(
        w.path("a/binary"),
        (0..=255).cycle().take(9999).collect::<Vec<u8>>(),
    )
    .unwrap();
    fs::write(w.path("a/secret-script"), "#!/bin/sh\n").unwrap();
    fs::set_permissions(w.path("a/secret-script"), fs::Permissions::from_mode(0o755)).unwrap();
    symlink("secret-dir", w.path("a/secret-link")).unwrap();
    // Sorts differently as a file and as a directory.
    w.commit("a", "x/f", "1");
    w.commit("a", "x.y", "2");
    let submodule = format!("160000,{},secret-module", "12".repeat(20));
    w.git("a", &["update-index", "--add", "--cacheinfo", &submodule]);
    w.git("a", &["commit", "-qm", "secret-message with submodule"]);
    w.git("a", &["checkout", "-qb", "feature/secret-branch", "HEAD~2"]);
    w.commit("a", "sideways", "3");
    w.git("a", &["checkout", "-q", "main"]);
    w.git(
        "a",
        &[
            "merge",
            "-q",
            "--no-ff",
            "-m",
            "secret-message merge",
            "feature/secret-branch",
        ],
    );
    w.git("a", &["tag", "secret-light"]);
    w.git(
        "a",
        &["tag", "-am", "secret-message tag", "secret-annotated"],
    );
    w.git(
        "a",
        &["tag", "-am", "nested", "secret-nested", "secret-annotated"],
    );

    w.git("a", &["push", "-q", "--all", &w.url()]);
    w.git("a", &["push", "-q", "--tags", &w.url()]);
    w.git(".", &["clone", "-q", &w.url(), "b"]);

    assert_eq!(
        w.git("a", &["rev-parse", "HEAD"]),
        w.git("b", &["rev-parse", "HEAD"])
    );
    assert_eq!(w.git("b", &["branch", "--show-current"]), "main");
    w.git(
        "b",
        &[
            "branch",
            "feature/secret-branch",
            "origin/feature/secret-branch",
        ],
    );
    assert_eq!(refs(&w, "a"), refs(&w, "b"));
    w.git("b", &["fsck", "--strict"]);
    assert_eq!(
        w.git("b", &["ls-tree", "-r", "HEAD"]),
        w.git("a", &["ls-tree", "-r", "HEAD"])
    );
    assert_eq!(
        fs::read(w.path("a/binary")).unwrap(),
        fs::read(w.path("b/binary")).unwrap()
    );

    w.git("server.git", &["fsck", "--strict"]);
    let all = w.try_as(
        "alice",
        "server.git",
        &["cat-file", "--batch-all-objects", "--batch"],
    );
    let mut seen = String::from_utf8_lossy(&all.stdout).to_lowercase();
    seen += &w.server_ref("");
    assert!(seen.len() > 1000);
    // Scrambled text has every word of four letters or so in it sooner or later.
    for word in [
        "secret",
        "binary",
        "nothing",
        "sideways",
        "feature",
        "heads/main",
        "100755",
        "120000",
    ] {
        assert!(!seen.contains(word), "{word:?} is visible on the server");
    }
}

#[test]
fn two_people_work_as_usual() {
    let w = World::new();
    w.pushed();
    w.git(".", &["clone", "-q", &w.url(), "b"]);
    w.commit("b", "src/two.txt", "two\n");
    w.git("b", &["push", "-q"]);

    // Behind: refused, then fine after a merge.
    w.commit("a", "src/three.txt", "three\n");
    assert!(w.fails("alice", "a", &["push"]).contains("fetch first"));
    w.git("a", &["pull", "-q", "--no-rebase", "--no-edit"]);
    w.git("a", &["push", "-q"]);
    w.git("b", &["pull", "-q"]);
    assert_eq!(
        fs::read_to_string(w.path("b/src/three.txt")).unwrap(),
        "three\n"
    );
    assert_eq!(refs(&w, "a"), refs(&w, "b"));

    // Rewritten: refused, then fine with force.
    w.git("a", &["commit", "-q", "--amend", "-m", "reworded"]);
    assert!(
        w.fails("alice", "a", &["push"])
            .contains("non-fast-forward")
    );
    w.git("a", &["push", "-q", "--force-with-lease"]);
    w.git("b", &["fetch", "-q"]);
    assert_eq!(
        w.git("a", &["rev-parse", "main"]),
        w.git("b", &["rev-parse", "origin/main"])
    );

    // A lease on something out of date: refused, even though a has never seen
    // what it would overwrite.
    let stale = w.git("a", &["rev-parse", "origin/main"]);
    w.git("b", &["reset", "-q", "--hard", "origin/main"]);
    w.commit("b", "src/four.txt", "four\n");
    w.git("b", &["push", "-q"]);
    w.git("a", &["commit", "-q", "--amend", "-m", "reworded again"]);
    for lease in [
        "--force-with-lease".to_owned(),
        format!("--force-with-lease=main:{stale}"),
    ] {
        assert!(
            w.fails("alice", "a", &["push", &lease])
                .contains("stale info")
        );
    }
    w.git("a", &["fetch", "-q"]);
    assert_eq!(
        w.git("a", &["rev-parse", "origin/main"]),
        w.git("b", &["rev-parse", "main"])
    );
    w.git("a", &["reset", "-q", "--hard", "origin/main"]);

    // Tags don't move without force.
    w.git("a", &["push", "-q", "origin", "main~:refs/tags/t"]);
    assert!(
        w.fails("alice", "b", &["push", "origin", "main:refs/tags/t"])
            .contains("already exists")
    );
    w.git("b", &["push", "-q", "origin", "+main:refs/tags/t"]);

    // Branches come and go.
    w.git("a", &["push", "-q", "origin", "main:refs/heads/topic/x"]);
    w.git("b", &["fetch", "-q"]);
    w.git("b", &["rev-parse", "origin/topic/x"]);
    w.git("a", &["push", "-q", "origin", ":topic/x"]);
    w.git("b", &["fetch", "-q", "--prune"]);
    w.fails("alice", "b", &["rev-parse", "--verify", "origin/topic/x"]);
}

#[test]
fn small_changes_make_small_pushes() {
    let w = World::new();
    w.pushed();
    for i in 0..30 {
        fs::write(w.path(&format!("a/src/{i}")), format!("{i}")).unwrap();
    }
    w.commit("a", "top", "top");
    w.git("a", &["push", "-q"]);
    let before = w.server_objects();
    w.commit("a", "src/7", "changed");
    w.git("a", &["push", "-q"]);
    // One commit, two trees, one blob, and what the branch means.
    assert_eq!(w.server_objects().difference(&before).count(), 5);
}

#[test]
fn dry_run_changes_nothing() {
    let w = World::new();
    w.git(".", &["init", "-q", "a"]);
    w.commit("a", "f", "1");
    w.git("a", &["push", "-q", "--dry-run", &w.url(), "main"]);
    assert_eq!(w.server_ref(""), "");
    assert!(w.identities("alice").is_empty());
}

#[test]
fn each_repository_gets_its_own_identity() {
    let w = World::new();
    w.pushed();
    let first = w.identities("alice");
    assert_eq!(first.len(), 1);
    let name = first[0].file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("server-"), "{name}");
    assert_eq!(
        fs::metadata(&first[0]).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let dir = first[0].parent().unwrap();
    assert_eq!(
        fs::metadata(dir).unwrap().permissions().mode() & 0o777,
        0o700
    );

    w.git(".", &["init", "-q", "--bare", "second.git"]);
    let second = format!("fit::{}", w.path("second.git").display());
    w.git("a", &["push", "-q", &second, "main"]);
    let both = w.identities("alice");
    assert_eq!(both.len(), 2);
    let other = both.iter().find(|f| **f != first[0]).unwrap();

    // The right one is found among them, and neither opens the other's.
    w.git(".", &["clone", "-q", &second, "b"]);
    fs::write(dir.join("broken.txt"), "not a key").unwrap();
    w.git(".", &["clone", "-q", &w.url(), "c"]);
    w.copy_identity(other, "eve");
    w.fails("eve", ".", &["clone", "-q", &w.url(), "d"]);
    // Further pushes don't make more.
    w.commit("a", "f", "1");
    w.git("a", &["push", "-q"]);
    assert_eq!(w.identities("alice").len(), 3);
}

/// The fingerprint in the output of `git fit`.
fn fingerprint(out: &str) -> String {
    let line = out.lines().find_map(|l| l.strip_prefix("fingerprint:"));
    line.unwrap().trim().to_owned()
}

#[test]
fn rotating_locks_out_the_old_identity_and_keeps_everything() {
    let w = World::new();
    w.pushed();
    w.git("a", &["tag", "-am", "t", "v1"]);
    w.git("a", &["push", "-q", "origin", "v1"]);
    let old_identity = w.identities("alice")[0].clone();
    // The laptop pushes a branch that a never fetches.
    w.copy_identity(&old_identity, "laptop");
    w.copy_identity(&old_identity, "thief");
    w.git_as("laptop", ".", &["clone", "-q", &w.url(), "b"]);
    w.git_as("laptop", "b", &["checkout", "-qb", "from-laptop"]);
    w.commit("b", "only-here", "x");
    w.git_as("laptop", "b", &["push", "-q", "origin", "from-laptop"]);
    let before = w.git(".", &["ls-remote", &w.url()]);
    let names = w.server_ref("");
    let old_objects = w.server_objects();
    // As on GitHub, where the default branch can't be deleted.
    let main = w.git(
        "server.git",
        &["for-each-ref", "--format=%(refname)", "refs/heads"],
    );
    w.git(
        "server.git",
        &["symbolic-ref", "HEAD", main.lines().next().unwrap()],
    );
    w.git("server.git", &["config", "receive.denyDeletes", "true"]);

    let out = w.git("a", &["fit", "rotate"]);
    let new_identity = w
        .identities("alice")
        .into_iter()
        .find(|f| *f != old_identity)
        .unwrap();
    assert!(out.contains(new_identity.to_str().unwrap()), "{out}");
    assert!(out.contains("nobody else"), "{out}");

    // Same refs and ids for us, under the same names on the server.
    let after = w.git(".", &["ls-remote", &w.url()]);
    let refs_only = |s: &str| {
        s.lines()
            .filter(|l| !l.ends_with("HEAD"))
            .map(String::from)
            .collect::<Vec<_>>()
    };
    assert_eq!(refs_only(&before), refs_only(&after));
    assert_eq!(names, w.server_ref(""));
    // Nothing the server still uses is from before.
    let used = w.git(
        "server.git",
        &["rev-list", "--objects", "--no-object-names", "--all"],
    );
    assert!(used.lines().all(|o| !old_objects.contains(o)));

    // The old identity is out. The new one works alone.
    w.fails("thief", ".", &["clone", "-q", &w.url(), "stolen"]);
    w.copy_identity(&new_identity, "new-machine");
    w.git_as("new-machine", ".", &["clone", "-q", &w.url(), "c"]);
    assert_eq!(w.git("c", &["show", "origin/from-laptop:only-here"]), "x");
    w.git("c", &["fsck", "--strict"]);

    // The laptop needs the new identity, and to be told that it's right if that
    // was made by an older version.
    w.fails("laptop", "b", &["fetch"]);
    let text = fs::read_to_string(&new_identity).unwrap();
    fs::write(&new_identity, text.replace("# replaces: ", "# ")).unwrap();
    w.copy_identity(&new_identity, "laptop");
    let err = w.fails("laptop", "b", &["fetch"]);
    let id = fingerprint(&out);
    assert!(err.contains(&format!("git fit trust {id}\n")), "{err}");
    w.fails("laptop", "b", &["fit", "trust", &"0".repeat(32)]);
    w.fails("laptop", "b", &["fetch"]);
    w.git_as("laptop", "b", &["fit", "trust", &id]);
    w.commit("b", "after", "y");
    w.git_as("laptop", "b", &["push", "-q", "origin", "from-laptop"]);

    // And here, everything goes on as before.
    w.git("a", &["fetch", "-q"]);
    assert_eq!(w.git("a", &["show", "origin/from-laptop:after"]), "y");
    w.commit("a", "g", "2");
    let before = w.server_objects();
    w.git("a", &["push", "-q", "origin", "main", "main:brand-new"]);
    assert_eq!(w.server_objects().difference(&before).count(), 5);
    w.git("a", &["fsck", "--strict"]);
    w.git("server.git", &["fsck", "--strict"]);

    // Again, with refs named under two different keys.
    w.git("a", &["fit", "rotate"]);
    let last = w.git(".", &["ls-remote", &w.url()]);
    assert!(last.contains("refs/heads/brand-new") && last.contains("refs/heads/from-laptop"));
    assert_eq!(w.identities("alice").len(), 3);
}

#[test]
fn the_server_cannot_bring_back_a_rotated_key() {
    let w = World::new();
    w.pushed();
    w.git(
        ".",
        &["clone", "-q", "--mirror", "server.git", "old-server.git"],
    );
    w.git("a", &["fit", "rotate"]);
    let old = w.path("old-server.git");
    w.git(
        "server.git",
        &["fetch", "-q", old.to_str().unwrap(), "+refs/*:refs/*"],
    );
    w.commit("a", "f", "for the new key only");
    let before = w.server_objects();
    assert!(w.fails("alice", "a", &["push"]).contains("CHANGED"));
    assert_eq!(w.server_objects(), before);
}

#[test]
fn a_failed_rotation_changes_nothing() {
    let w = World::new();
    w.pushed();
    let refs = w.git("server.git", &["for-each-ref"]);
    let identities = w.identities("alice");
    // Refuses only one of the refs.
    w.hook(
        "server.git/hooks/update",
        "case $1 in refs/heads/*) exit 1;; esac",
    );
    let err = w.fails("alice", "a", &["fit", "rotate"]);
    assert!(err.contains("nothing has changed"), "{err}");
    assert_eq!(w.git("server.git", &["for-each-ref"]), refs);
    assert_eq!(w.identities("alice"), identities);

    fs::remove_file(w.path("server.git/hooks/update")).unwrap();
    w.commit("a", "f", "1");
    w.git("a", &["push", "-q"]);
    w.git(".", &["clone", "-q", &w.url(), "b"]);
    w.git("a", &["fit", "rotate"]);
    w.git("a", &["push", "-q"]);
}

#[test]
fn rotating_gives_and_takes_away_access() {
    let w = World::new();
    w.pushed();
    let bob = w.keygen("bob");
    let carol = w.keygen("carol");
    w.fails("bob", ".", &["clone", "-q", &w.url(), "b"]);

    let out = w.git("a", &["fit", "rotate", "--add", &bob, "--add", &carol]);
    assert_eq!(out.matches("also open to: age1pq1").count(), 2, "{out}");
    w.git_as("bob", ".", &["clone", "-q", &w.url(), "b"]);

    // Bob rotates. Alice and carol stay in without anyone asking for it.
    let id = fingerprint(&w.git_as("bob", "b", &["fit", "rotate"]));
    w.git("a", &["fit", "trust", &id]);
    w.git("a", &["fetch", "-q"]);
    w.git_as("carol", ".", &["clone", "-q", &w.url(), "c"]);

    // Too short, unknown, and right.
    w.fails("alice", "a", &["fit", "rotate", "--remove", "age1pq1"]);
    w.fails(
        "alice",
        "a",
        &["fit", "rotate", "--remove", &"x".repeat(40)],
    );
    let out = w.git("a", &["fit", "rotate", "--remove", &carol[..32]]);
    assert!(!out.contains(&carol[..32]), "{out}");
    w.fails("carol", ".", &["clone", "-q", &w.url(), "c2"]);
    assert_eq!(
        w.git("a", &["fit", "info"])
            .matches("also open to: age1pq1")
            .count(),
        1
    );

    let classic = "age1lvyvwawkr0mcnnnncaghunadrqkmuf9e6507x9y920xxpp866cnql7dp2z";
    let before = w.identities("alice");
    let err = w.fails("alice", "a", &["fit", "rotate", "--add", classic]);
    assert!(err.contains("post-quantum"), "{err}");
    assert_eq!(w.identities("alice"), before);
}

#[test]
fn init_makes_a_repository_ready_to_push() {
    let w = World::new();
    let server = w.path("server.git").display().to_string();
    let bob = w.keygen("bob");
    // From nothing at all, with a plain URL.
    fs::create_dir(w.path("a")).unwrap();
    let out = w.git("a", &["fit", "init", "--add", &bob, &server]);
    let identity = w.identities("alice")[0].clone();
    assert!(out.contains(identity.to_str().unwrap()), "{out}");
    assert!(out.contains("git push -u origin main"), "{out}");
    assert_eq!(w.git("a", &["remote", "get-url", "origin"]), w.url());
    w.commit("a", "f", "1");
    w.git("a", &["push", "-q", "-u", "origin", "main"]);
    w.git_as("bob", ".", &["clone", "-q", &w.url(), "b"]);

    // Again: harmless. And elsewhere: joins what's there.
    w.git("a", &["fit", "init", &w.url()]);
    assert_eq!(w.identities("alice"), [identity]);
    w.git(".", &["init", "-q", "c"]);
    let out = w.git("c", &["fit", "init", &server, "backup"]);
    assert!(out.contains("already set up"), "{out}");
    w.git("c", &["fetch", "-q", "backup"]);
    assert_eq!(w.git("c", &["show", "backup/main:f"]), "1");
    // Without access, there's nothing to join.
    w.git(".", &["init", "-q", "e"]);
    w.fails("eve", "e", &["fit", "init", &server]);
    assert_eq!(w.git("e", &["remote"]), "");
}

#[test]
fn init_stops_before_doing_anything_wrong() {
    let w = World::new();
    let server = w.path("server.git").display().to_string();
    w.git(".", &["init", "-q", "--bare", "plain.git"]);
    let plain = w.path("plain.git").display().to_string();
    w.git(".", &["init", "-q", "a"]);
    w.commit("a", "f", "1");
    w.git("a", &["remote", "add", "origin", &plain]);
    w.git("a", &["push", "-q", "origin", "main"]);

    let err = w.fails("alice", "a", &["fit", "init", &server]);
    assert!(err.contains("git remote rename origin old"), "{err}");
    assert_eq!(w.git("a", &["remote", "get-url", "origin"]), plain);
    w.git("a", &["remote", "rename", "origin", "old"]);
    let err = w.fails("alice", "a", &["fit", "init", &plain]);
    assert!(err.contains("use an empty repository"), "{err}");
    w.fails("alice", "a", &["fit", "init", "/does/not/exist"]);

    assert_eq!(w.git("a", &["remote"]), "old");
    assert_eq!(w.server_ref(""), "");
    assert!(w.identities("alice").is_empty());
    w.git("a", &["fit", "init", &server]);
    w.git("a", &["push", "-q", "origin", "main"]);
}

#[test]
fn fit_commands_explain_themselves() {
    let w = World::new();
    w.git(".", &["init", "-q", "a"]);
    w.git("a", &["remote", "add", "origin", &w.url()]);
    w.git("a", &["remote", "add", "plain", "server.git"]);
    assert!(w.git("a", &["fit", "-h"]).contains("usage"));
    let version = format!("fit {}", env!("CARGO_PKG_VERSION"));
    assert_eq!(w.git("a", &["fit", "--version"]), version);
    assert!(
        w.fails("alice", "a", &["fit", "info"])
            .contains("nothing has been pushed")
    );
    assert!(
        w.fails("alice", "a", &["fit", "rotate", "plain"])
            .contains("isn't an encrypted remote")
    );
    assert!(
        w.fails("alice", "a", &["fit", "rotate", "--oops"])
            .contains("unknown option")
    );
}

#[test]
fn fetch_brings_annotated_tags_along() {
    let w = World::new();
    w.pushed();
    w.git(".", &["clone", "-q", &w.url(), "b"]);
    w.git("a", &["tag", "-am", "old", "on-old-commit"]);
    w.commit("a", "f", "1");
    w.git("a", &["tag", "-am", "new", "on-new-commit"]);
    w.git("a", &["push", "-q", "--follow-tags"]);
    w.git("b", &["fetch", "-q"]);
    assert_eq!(w.git("b", &["tag"]), "on-new-commit\non-old-commit");
}

#[test]
fn losing_the_local_cache_is_harmless() {
    let w = World::new();
    w.pushed();
    w.commit("a", "f", "1");
    w.git("a", &["push", "-q"]);
    let before = w.server_objects();
    fs::remove_dir_all(w.path("a/.git/fit")).unwrap();
    // Branches off below the tip, at a commit there's no longer a record of.
    w.git("a", &["checkout", "-qb", "other", "HEAD~"]);
    w.commit("a", "g", "2");
    w.git("a", &["push", "-q", "origin", "other"]);
    // One commit, one tree, one blob, and what the branch means: the rest came
    // out the same as before.
    assert_eq!(w.server_objects().difference(&before).count(), 4);
    w.git("a", &["fetch", "-q"]);
    w.git("a", &["fsck", "--strict"]);
}

#[test]
fn survives_local_garbage_collection() {
    let w = World::new();
    w.pushed();
    w.git(".", &["clone", "-q", &w.url(), "b"]);
    w.git("a", &["checkout", "-qb", "topic"]);
    w.commit("a", "f", "1");
    w.git("a", &["push", "-q", "origin", "topic"]);
    w.git("b", &["fetch", "-q"]);
    // b forgets the branch entirely, though the cache still knows it.
    w.git("b", &["update-ref", "-d", "refs/remotes/origin/topic"]);
    fs::remove_file(w.path("b/.git/FETCH_HEAD")).ok();
    w.git("b", &["reflog", "expire", "--expire=now", "--all"]);
    w.git("b", &["gc", "-q", "--prune=now"]);
    w.git("b", &["fetch", "-q"]);
    w.git("b", &["fsck", "--strict"]);
    assert_eq!(w.git("b", &["show", "origin/topic:f"]), "1");
}

#[test]
fn combining_packs_keeps_unreferenced_objects() {
    let w = World::new();
    w.pushed();
    let mirror = fs::read_dir(w.path("a/.git/fit"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let mirror = mirror.path().join("mirror.git");
    let count = |w: &World| {
        let out = w.git(
            mirror.to_str().unwrap(),
            &["cat-file", "--batch-all-objects", "--batch-check"],
        );
        out.lines().count()
    };
    // Each force-push strands the commit before it.
    for i in 0..8 {
        w.commit("a", "f", &format!("{i}"));
        w.git("a", &["push", "-q", "--force"]);
        w.git("a", &["reset", "-q", "--hard", "HEAD~"]);
    }
    w.git("a", &["push", "-q", "--force"]);
    let before = count(&w);
    w.git(
        mirror.to_str().unwrap(),
        &["repack", "-q", "-d", "--geometric=2"],
    );
    assert_eq!(count(&w), before);
}

#[test]
fn works_without_a_repository() {
    let w = World::new();
    assert_eq!(w.git(".", &["ls-remote", &w.url()]), "");
    w.pushed();
    let head = w.git("a", &["rev-parse", "main"]);
    let listed = w.git(".", &["ls-remote", &w.url()]);
    assert_eq!(listed, format!("{head}\tHEAD\n{head}\trefs/heads/main"));
}

#[test]
fn only_recipients_can_read() {
    let w = World::new();
    let bob = w.keygen("bob");
    w.keygen("eve");
    w.git(".", &["init", "-q", "a"]);
    w.git("a", &["config", "fit.recipient", &bob]);
    w.commit("a", "f", "1");
    w.git("a", &["push", "-q", &w.url(), "main"]);

    assert!(
        w.try_as("bob", ".", &["clone", "-q", &w.url(), "b"])
            .status
            .success()
    );
    assert_eq!(fs::read_to_string(w.path("b/f")).unwrap(), "1");
    let err = w.fails("eve", ".", &["clone", "-q", &w.url(), "e"]);
    assert!(err.contains("no identity in"), "{err}");
    w.fails("nobody", ".", &["clone", "-q", &w.url(), "n"]);
}

#[test]
fn refuses_a_server_with_plain_content() {
    let w = World::new();
    w.git(".", &["init", "-q", "a"]);
    w.commit("a", "f", "1");
    w.git(
        "a",
        &["push", "-q", w.path("server.git").to_str().unwrap(), "main"],
    );
    let err = w.fails("alice", "a", &["push", &w.url(), "main:other"]);
    assert!(err.contains("use an empty repository"), "{err}");
}

#[test]
fn notices_a_swapped_key() {
    let w = World::new();
    w.pushed();
    // The server makes its own key, which it can encrypt to alice too.
    w.git(".", &["init", "-q", "--bare", "evil.git"]);
    w.git(
        "a",
        &[
            "push",
            "-q",
            &format!("fit::{}", w.path("evil.git").display()),
            "main",
        ],
    );
    let evil = w.path("evil.git");
    w.git(
        "server.git",
        &["fetch", "-q", evil.to_str().unwrap(), "+refs/*:refs/*"],
    );

    w.commit("a", "f", "for alice's eyes only");
    let before = w.server_objects();
    let err = w.fails("alice", "a", &["push"]);
    assert!(err.contains("CHANGED"), "{err}");
    assert_eq!(w.server_objects(), before);
}

#[test]
fn notices_rearranged_files() {
    let w = World::new();
    w.git(".", &["init", "-q", "a"]);
    fs::write(w.path("a/allow"), "bob").unwrap();
    w.commit("a", "deny", "eve");
    w.git("a", &["push", "-q", &w.url(), "main"]);

    // Swap the two files' contents, and rebuild everything above them. Each part
    // is still validly encrypted.
    let main = w.server_ref("refs/heads");
    let commit = format!("{main}^");
    let tree = w.git("server.git", &["ls-tree", &commit]);
    let rows: Vec<Vec<&str>> = tree
        .lines()
        .map(|l| l.split_whitespace().collect())
        .collect();
    let run = |args: &[&str]| {
        let mut git = w.command("git", "alice", "server.git");
        let out = git
            .args(args)
            .env("GIT_INDEX_FILE", w.path("index"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    for (name, oid) in [(rows[0][3], rows[1][2]), (rows[1][3], rows[0][2])] {
        run(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("100644,{oid},{name}"),
        ]);
    }
    let tree = run(&["write-tree"]);
    let message = |rev: &str| run(&["log", "-1", "--format=%B", rev]);
    let forged = run(&["commit-tree", &tree, "-m", &message(&commit)]);
    let forged = run(&["commit-tree", &tree, "-p", &forged, "-m", &message(&main)]);
    run(&["update-ref", &main, &forged]);

    let err = w.fails("alice", ".", &["clone", "-q", &w.url(), "b"]);
    assert!(err.contains("altered on the server"), "{err}");
}

#[test]
fn the_server_cannot_point_refs_elsewhere() {
    let w = World::new();
    w.pushed();
    let main = w.server_ref("refs/heads");
    w.git("a", &["checkout", "-qb", "unreviewed"]);
    w.commit("a", "f", "evil");
    w.git("a", &["push", "-q", "origin", "unreviewed"]);
    let both = w.server_ref("refs/heads");
    let other = both.lines().find(|r| *r != main).unwrap();

    // One branch as another, and a branch as a tag.
    w.git("server.git", &["update-ref", &main, other]);
    let tag = other.replace("refs/heads/", "refs/tags/");
    w.git("server.git", &["update-ref", &tag, other]);
    assert_eq!(w.listed(), ["refs/heads/unreviewed"]);
    let out = w.try_as("alice", ".", &["clone", "-q", &w.url(), "b"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("ignoring refs/heads/main on the server: altered"),
        "{err}"
    );
}

#[test]
fn a_commit_made_on_the_server_only_affects_its_branch() {
    let w = World::new();
    w.pushed();
    let main = w.server_ref("refs/heads");
    w.git("a", &["push", "-q", "origin", "main:other"]);
    let both = w.server_ref("refs/heads");
    let other = both.lines().find(|r| *r != main).unwrap();
    let tree = format!("{other}^{{tree}}");
    let edit = w.git(
        "server.git",
        &["commit-tree", &tree, "-p", other, "-m", "Update README"],
    );
    w.git("server.git", &["update-ref", other, &edit]);

    // Everything else goes on.
    w.commit("a", "f", "1");
    w.git("a", &["push", "-q", "origin", "main", "main:new"]);
    let out = w.try_as("alice", "a", &["fetch", "-q"]);
    assert!(out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("ignoring refs/heads/other"), "{err}");
    assert_eq!(w.listed(), ["refs/heads/main", "refs/heads/new"]);

    // Rotating would lose it, and says so. Overwriting takes force.
    assert!(
        w.fails("alice", "a", &["fit", "rotate"])
            .contains("refs/heads/other")
    );
    assert!(
        w.fails("alice", "a", &["push", "origin", "main:other"])
            .contains("use --force")
    );
    w.git("a", &["push", "-q", "--force", "origin", "main:other"]);
    assert_eq!(w.listed().len(), 3);
    w.git("a", &["fit", "rotate"]);
}

#[test]
fn protection_against_force_pushes_works() {
    let w = World::new();
    w.pushed();
    w.git(
        "server.git",
        &["config", "receive.denyNonFastForwards", "true"],
    );
    w.commit("a", "f", "1");
    w.git("a", &["push", "-q"]);
    w.commit("a", "f", "2");
    w.git("a", &["push", "-q", "--force"]);
    w.git("a", &["commit", "-q", "--amend", "-m", "rewritten"]);
    let err = w.fails("alice", "a", &["push", "--force"]);
    assert!(err.contains("non-fast-forward"), "{err}");
}

#[test]
fn refs_that_cannot_coexist_are_refused() {
    let w = World::new();
    w.pushed();
    w.git(".", &["clone", "-q", &w.url(), "b"]);
    w.git("a", &["push", "-q", "origin", "main:topic"]);
    // b hasn't fetched that, so its git can't know.
    let err = w.fails("alice", "b", &["push", "origin", "main:refs/heads/topic/x"]);
    assert!(err.contains("clashes with refs/heads/topic"), "{err}");
    w.fails(
        "alice",
        "b",
        &["push", "--force", "origin", "main:refs/heads/topic/x"],
    );
    // Making room in the same push is fine.
    w.git("b", &["fetch", "-q"]);
    w.git(
        "b",
        &["push", "-q", "origin", ":topic", "main:refs/heads/topic/x"],
    );
    w.git("a", &["fetch", "-q", "--prune"]);
    assert_eq!(w.listed(), ["refs/heads/main", "refs/heads/topic/x"]);
}

#[test]
fn unusual_ref_names_work() {
    let w = World::new();
    w.pushed();
    let long = format!("{}/{}", "x".repeat(180), "y".repeat(180));
    for name in ["café", &long] {
        w.git("a", &["checkout", "-qb", name, "main"]);
        w.commit("a", "f", name);
        w.git("a", &["push", "-q", "-u", "origin", name]);
        w.git("a", &["commit", "-q", "--amend", "-m", "amended"]);
        w.fails("alice", "a", &["push", "origin", name]);
        w.git("a", &["push", "-q", "--force-with-lease", "origin", name]);
    }
    w.git("a", &["fit", "rotate"]);
    w.git(".", &["clone", "-q", &w.url(), "b"]);
    assert_eq!(w.git("b", &["show", "origin/café:f"]), "café");
    assert_eq!(w.git("b", &["show", &format!("origin/{long}:f")]), long);
}

/// Other systems don't allow such file names, which is what git makes of refs.
#[cfg(target_os = "linux")]
#[test]
fn ref_names_need_not_be_text() {
    use std::os::unix::ffi::OsStrExt;
    let w = World::new();
    w.pushed();
    let name = std::ffi::OsStr::from_bytes(b"caf\xe9");
    let mut git = w.command("git", "alice", "a");
    assert!(git.arg("branch").arg(name).status().unwrap().success());
    w.git("a", &["push", "-q", "origin", "--all"]);
    w.git("a", &["fit", "rotate"]);
    w.git(".", &["clone", "-q", &w.url(), "b"]);
    let out = w.try_as("alice", "b", &["for-each-ref", "--format=%(refname)"]);
    let found = out.stdout.windows(4).any(|w| w == b"caf\xe9");
    assert!(found, "{}", String::from_utf8_lossy(&out.stdout));
}

#[test]
fn thousands_of_refs_fit() {
    let w = World::new();
    w.pushed();
    let head = w.git("a", &["rev-parse", "main"]);
    let mut packed = String::from("# pack-refs with: peeled fully-peeled sorted \n");
    let mut names: Vec<String> = (0..12_000).map(|i| format!("refs/tags/v{i}")).collect();
    names.sort();
    for name in &names {
        packed += &format!("{head} {name}\n");
    }
    fs::write(w.path("a/.git/packed-refs"), packed).unwrap();
    w.git("a", &["push", "-q", "origin", "--tags"]);
    assert_eq!(w.listed().len(), 12_001);
    w.git("a", &["fit", "rotate"]);
    assert_eq!(w.listed().len(), 12_001);
}

#[test]
fn a_push_overtaken_by_a_rotation_fails() {
    let w = World::new();
    w.pushed();
    w.git(".", &["clone", "-q", &w.url(), "b"]);
    // Git runs this between looking at the server and pushing.
    w.hook("b/.git/hooks/pre-push", "as alice a && git fit rotate");
    let err = w.fails("alice", "b", &["push", "origin", "main:late"]);
    assert!(err.contains("key was replaced just now"), "{err}");
    assert_eq!(w.listed(), ["refs/heads/main"]);
    // It's not there under the old key either.
    assert_eq!(w.server_ref("refs/heads").lines().count(), 1);
}

#[test]
fn a_rotation_carries_over_what_was_just_pushed() {
    let w = World::new();
    w.pushed();
    w.git(".", &["clone", "-q", &w.url(), "b"]);
    w.git("b", &["checkout", "-qb", "just-in-time"]);
    w.commit("b", "f", "phew");
    // As the new key arrives, but before it's in place.
    w.hook(
        "server.git/hooks/pre-receive",
        "grep -q refs/fit/config || exit 0\nas alice b && git push -q origin just-in-time",
    );
    w.git("a", &["fit", "rotate"]);
    assert_eq!(w.listed(), ["refs/heads/just-in-time", "refs/heads/main"]);
    assert_eq!(w.server_ref("refs/heads").lines().count(), 2);
    w.git("a", &["fetch", "-q"]);
    assert_eq!(w.git("a", &["show", "origin/just-in-time:f"]), "phew");
}

#[test]
fn a_rotation_that_loses_its_connection_still_counts() {
    let w = World::new();
    w.pushed();
    w.git(
        ".",
        &["clone", "-q", "--mirror", "server.git", "old-server.git"],
    );
    let old_identity = w.identities("alice");
    // Dies right after accepting, before it can say so.
    let hook = "server.git/hooks/reference-transaction";
    let when = "[ $1 = committed ] && grep -q refs/fit/config || exit 0";
    w.hook(hook, &format!("{when}\nkill -9 $PPID"));
    let out = w.git("a", &["fit", "rotate"]);
    assert_eq!(w.identities("alice").len(), 2);
    assert!(
        out.contains(&fingerprint(&w.git("a", &["fit", "info"]))),
        "{out}"
    );

    // And now it's gone altogether, for a while.
    let root = w.root.path().display();
    w.hook(
        hook,
        &format!("{when}\nmv {root}/server.git {root}/gone.git\nkill -9 $PPID"),
    );
    let err = w.fails("alice", "a", &["fit", "rotate"]);
    fs::rename(w.path("gone.git"), w.path("server.git")).unwrap();
    fs::remove_file(w.path(hook)).unwrap();
    assert_eq!(w.identities("alice").len(), 3);
    let newest = w
        .identities("alice")
        .into_iter()
        .find(|f| err.contains(f.to_str().unwrap()));
    assert!(err.contains("KEEP the new identity"), "{err}");
    assert!(!old_identity.contains(newest.as_ref().unwrap()));
    assert!(
        w.git("a", &["fit", "info"])
            .contains(newest.unwrap().to_str().unwrap())
    );

    // Having seen the new key, we no longer accept an older one.
    let old = w.path("old-server.git");
    w.git(
        "server.git",
        &["fetch", "-q", old.to_str().unwrap(), "+refs/*:refs/*"],
    );
    w.commit("a", "f", "for the new key only");
    assert!(w.fails("alice", "a", &["push"]).contains("CHANGED"));
}

impl World {
    /// Runs `git fit` with a git that can't do one thing. Git puts its own
    /// directory first in PATH, so this only works without going through git.
    fn fit_without(&self, what: &str, dir: &str, args: &[&str]) -> Output {
        let real = Command::new("sh")
            .args(["-c", "command -v git"])
            .output()
            .unwrap();
        let real = String::from_utf8(real.stdout).unwrap();
        let script = format!("[ \"$1\" = {what} ] && exit 1\nexec {} \"$@\"", real.trim());
        self.hook("shim/git", &script);
        let mut fit = self.command(env!("CARGO_BIN_EXE_git-fit"), "alice", dir);
        let path = std::env::var("PATH").unwrap();
        let path = format!("{}:{path}", self.path("shim").display());
        fit.args(args).env("PATH", path).output().unwrap()
    }

    /// Someone's identity file for the repository key with this fingerprint.
    fn identity_for(&self, who: &str, id: &str) -> PathBuf {
        let all = self.identities(who).into_iter();
        let mut all = all.filter(|f| {
            fs::read_to_string(f)
                .unwrap()
                .contains(&format!("key: {id}\n"))
        });
        all.next().expect("no identity for that key")
    }

    /// Like `git_as`, but returns what went to stderr.
    fn heard(&self, who: &str, dir: &str, args: &[&str]) -> String {
        let out = self.try_as(who, dir, args);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "git {args:?} in {dir}:\n{err}");
        err
    }

    /// The directory fit has in a clone with one remote.
    fn cache(&self, dir: &str) -> PathBuf {
        let mut all = fs::read_dir(self.path(dir).join(".git/fit")).unwrap();
        all.next().unwrap().unwrap().path()
    }
}

#[test]
fn trouble_after_rotating_does_not_hide_the_new_identity() {
    let w = World::new();
    w.pushed();
    let out = w.fit_without("repack", "a", &["rotate"]);
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(out.status.success(), "{stderr}");
    assert!(stderr.contains("can't clean up"), "{stderr}");
    assert!(stdout.contains("BACK UP the new identity"), "{stdout}");
    w.commit("a", "f", "1");
    w.git("a", &["push", "-q"]);
    w.git(".", &["clone", "-q", &w.url(), "b"]);
}

#[test]
fn identities_made_here_for_others_keep_their_access() {
    let w = World::new();
    w.pushed();
    let ci = w.keygen("ci");
    w.copy_identity(&w.identities("ci")[0], "alice");
    let out = w.git("a", &["fit", "rotate", "--add", &ci]);
    assert!(out.contains("mine.txt)"), "{out}");
    let out = w.git("a", &["fit", "rotate"]);
    assert!(out.contains("mine.txt)"), "{out}");
    w.git_as("ci", ".", &["clone", "-q", &w.url(), "b"]);

    // With two that could each be the user's own, it doesn't guess.
    let more = w.keygen("more");
    w.git("a", &["fit", "rotate", "--add", &more]);
    let file = w.path("ci/fit/identities/more.txt");
    fs::copy(w.path("more/fit/identities/mine.txt"), file).unwrap();
    w.git_as(
        "ci",
        "b",
        &["fit", "trust", &fingerprint(&w.git("a", &["fit", "info"]))],
    );
    let err = w.fails("ci", "b", &["fit", "rotate"]);
    assert!(err.contains("unclear which one"), "{err}");
}

#[test]
fn people_added_twice_can_be_removed() {
    let w = World::new();
    let bob = w.keygen("bob");
    w.git(".", &["config", "--global", "fit.recipient", &bob]);
    w.git(".", &["init", "-q", "a"]);
    w.git("a", &["config", "fit.recipient", &bob]);
    let server = w.path("server.git").display().to_string();
    let out = w.git("a", &["fit", "init", "--add", &bob, &server]);
    assert_eq!(out.matches("also open to: age1pq1").count(), 1, "{out}");
    let out = w.git("a", &["fit", "rotate", "--remove", &bob]);
    assert!(out.contains("nobody else"), "{out}");
}

#[test]
fn an_emptied_server_is_not_set_up_again_silently() {
    let w = World::new();
    w.pushed();
    fs::remove_dir_all(w.path("server.git")).unwrap();
    w.git(".", &["init", "-q", "--bare", "server.git"]);
    let err = w.fails("alice", "a", &["push"]);
    let server = w.path("server.git").display().to_string();
    assert!(
        err.contains(&format!("git fit init [--add <key>]... {server}")),
        "{err}"
    );
    w.fails("alice", "a", &["fetch"]);
    assert_eq!(w.server_ref(""), "");
    assert_eq!(w.identities("alice").len(), 1);
    w.git("a", &["fit", "init", &server]);
    w.git("a", &["push", "-q"]);
    w.git(".", &["clone", "-q", &w.url(), "b"]);
}

#[test]
fn separate_push_urls_are_covered() {
    let w = World::new();
    w.pushed();
    let server = w.path("server.git").display().to_string();
    w.git(
        "a",
        &[
            "remote",
            "set-url",
            "--push",
            "origin",
            &format!("fit::file://{server}"),
        ],
    );
    w.commit("a", "f", "1");
    w.git("a", &["push", "-q"]);
    w.git(".", &["clone", "-q", &w.url(), "b"]);
    // From here, and from elsewhere.
    w.git("a", &["fit", "rotate"]);
    w.commit("a", "f", "2");
    w.git("a", &["push", "-q"]);
    w.git("a", &["fetch", "-q"]);
    w.git("b", &["fit", "rotate"]);
    w.git("a", &["push", "-q", "origin", "main:new"]);
    w.git("a", &["fetch", "-q"]);
    // Someone else's has to be accepted, once for both.
    let bob = w.keygen("bob");
    w.git("a", &["fit", "rotate", "--add", &bob]);
    w.git_as("bob", ".", &["clone", "-q", &w.url(), "c"]);
    let id = fingerprint(&w.git_as("bob", "c", &["fit", "rotate"]));
    w.fails("alice", "a", &["push", "origin", "main:newer"]);
    w.git("a", &["fit", "trust", &id]);
    w.git("a", &["push", "-q", "origin", "main:newer"]);
    w.git("a", &["fetch", "-q"]);
}

#[test]
fn settings_from_included_files_apply() {
    let w = World::new();
    w.git(".", &["init", "-q", "a"]);
    w.commit("a", "f", "1");
    let base = w.root.path().display();
    fs::write(
        w.path("included"),
        format!("[url \"{base}/\"]\ninsteadOf = my:\n"),
    )
    .unwrap();
    let included = w.path("included").display().to_string();
    w.git("a", &["config", "include.path", &included]);
    w.git("a", &["push", "-q", "fit::my:server.git", "main"]);
    assert_eq!(w.listed(), ["refs/heads/main"]);
}

#[test]
fn checks_fetched_objects_if_git_is_told_to() {
    let w = World::new();
    w.pushed();
    // A tree with an entry that could overwrite the repository's own files.
    let blob = w.git("a", &["rev-parse", "main:src/one.txt"]);
    let raw: Vec<u8> = (0..20)
        .map(|i| u8::from_str_radix(&blob[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    fs::write(w.path("tree"), [&b"100644 .git\0"[..], &raw].concat()).unwrap();
    let file = w.path("tree").display().to_string();
    let args = ["hash-object", "-t", "tree", "--literally", "-w", &file];
    let tree = w.git("a", &args);
    let commit = w.git("a", &["commit-tree", &tree, "-m", "evil"]);
    w.git(
        "a",
        &["push", "-q", "origin", &format!("{commit}:refs/heads/evil")],
    );

    w.git(".", &["init", "-q", "b"]);
    w.git("b", &["config", "transfer.fsckObjects", "true"]);
    let err = w.fails("alice", "b", &["fetch", &w.url(), "evil"]);
    assert!(err.contains("hasDotgit"), "{err}");
    w.git("b", &["fetch", "-q", &w.url(), "main"]);
    w.git("b", &["config", "fetch.fsck.hasDotgit", "ignore"]);
    w.git("b", &["fetch", "-q", &w.url(), "evil"]);
}

#[test]
fn an_interrupted_start_is_made_up_for() {
    let w = World::new();
    w.pushed();
    let state = fs::read_dir(w.path("a/.git/fit")).unwrap().next().unwrap();
    let state = state.unwrap().path();
    fs::remove_dir_all(state.join("mirror.git")).unwrap();
    fs::create_dir_all(state.join("mirror.new")).unwrap();
    fs::write(state.join("mirror.new/HEAD"), "garbage").unwrap();
    for map in fs::read_dir(&state).unwrap().map(|f| f.unwrap().path()) {
        if map
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("map-")
        {
            fs::remove_file(map).unwrap();
        }
    }
    w.commit("a", "f", "1");
    w.git("a", &["push", "-q"]);
    assert!(!state.join("mirror.new").exists());
    w.git(".", &["clone", "-q", &w.url(), "b"]);
}

#[test]
fn init_encrypts_the_remote_that_is_already_there() {
    let w = World::new();
    let server = w.path("server.git").display().to_string();
    let url = |w: &World| w.git("a", &["remote", "get-url", "origin"]);
    // Nothing to go by: says what's missing, and leaves the directory alone.
    fs::create_dir(w.path("a")).unwrap();
    let err = w.fails("alice", "a", &["fit", "init"]);
    assert!(
        err.contains("git fit init <url>") && !err.contains("rotate"),
        "{err}"
    );
    assert!(!w.path("a/.git").exists());

    // A clone of the empty repository, as one gets from a hosting service.
    fs::remove_dir(w.path("a")).unwrap();
    w.git(".", &["clone", "-q", "server.git", "a"]);
    w.git(
        "a",
        &[
            "remote",
            "set-url",
            "--add",
            "--push",
            "origin",
            "/elsewhere",
        ],
    );
    let err = w.fails("alice", "a", &["fit", "init"]);
    assert!(
        err.contains("/elsewhere, which wouldn't be encrypted"),
        "{err}"
    );
    w.git("a", &["config", "--unset-all", "remote.origin.pushurl"]);
    assert_eq!(w.server_ref(""), "");
    w.git("a", &["fit", "init"]);
    assert_eq!(url(&w), w.url());
    w.commit("a", "f", "1");
    w.git("a", &["push", "-q", "-u", "origin", "main"]);
    assert_eq!(w.listed(), ["refs/heads/main"]);

    // Again, by its URL or name, or from a plain clone made by mistake.
    for args in [
        &["fit", "init"][..],
        &["fit", "init", &server],
        &["fit", "init", "origin"],
    ] {
        w.git("a", args);
        w.git("a", &["remote", "set-url", "origin", &server]);
    }
    w.git("a", &["fit", "init", &server]);
    assert_eq!(url(&w), w.url());
    assert_eq!(w.identities("alice").len(), 1);

    // One with content stays as it is.
    w.git(".", &["init", "-q", "--bare", "plain.git"]);
    let plain = w.path("plain.git").display().to_string();
    w.git("a", &["push", "-q", &plain, "main"]);
    w.git("a", &["remote", "set-url", "origin", &plain]);
    let err = w.fails("alice", "a", &["fit", "init"]);
    assert!(err.contains("git remote rename origin old"), "{err}");
    assert_eq!(url(&w), plain);
    assert_eq!(w.identities("alice").len(), 1);
}

#[test]
fn init_handles_odd_names_defaults_and_passwords() {
    let w = World::new();
    let server = w.path("server.git").display().to_string();
    w.git(".", &["init", "-q", "a"]);
    w.fails("alice", "a", &["fit", "init", &server, "my remote"]);
    assert_eq!(w.server_ref(""), "");
    assert!(w.identities("alice").is_empty());

    let secret = "fit::https://me:TOKEN@example.invalid/x.git";
    w.git("a", &["remote", "add", "origin", secret]);
    let err = w.fails("alice", "a", &["fit", "init", &server]);
    assert!(
        err.contains("example.invalid") && !err.contains("TOKEN"),
        "{err}"
    );

    w.git(
        ".",
        &["config", "--global", "init.defaultObjectFormat", "sha256"],
    );
    fs::create_dir(w.path("b")).unwrap();
    w.git("b", &["fit", "init", &server]);
    w.commit("b", "f", "1");
    w.git("b", &["push", "-q", "origin", "main"]);
}

/// The value of a line in an identity file, like `# created: `.
fn noted(file: &Path, label: &str) -> String {
    let text = fs::read_to_string(file).unwrap();
    let value = text.lines().find_map(|l| l.strip_prefix(label));
    value.unwrap_or_else(|| panic!("no {label}")).to_owned()
}

#[test]
fn identity_files_say_what_they_are_for() {
    let w = World::new();
    w.pushed();
    let file = &w.identities("alice")[0];
    let info = w.git("a", &["fit", "info"]);
    assert_eq!(noted(file, "# repository key: "), fingerprint(&info));
    let created = noted(file, "# created: ");
    assert!(
        created.starts_with("20") && created.ends_with('Z'),
        "{created}"
    );
    assert!(
        info.contains(&format!("created:      {created}\n")),
        "{info}"
    );

    let old = file.clone();
    let out = w.git("a", &["fit", "rotate"]);
    let new = w.identities("alice").into_iter().find(|f| *f != old);
    let new = noted(&new.unwrap(), "# repository key: ");
    assert_eq!(new, fingerprint(&out));
    assert_ne!(new, noted(&old, "# repository key: "));
}

impl World {
    /// Has a server present what another one has.
    fn serve(&self, from: &str, at: &str) {
        let from = self.path(from).display().to_string();
        let args = ["fetch", "-q", "--prune", &from, "+refs/*:refs/*"];
        self.git(at, &args);
    }

    /// Another server, with one commit from someone, and others who can read it.
    /// Returns its key's fingerprint.
    fn other_server(&self, who: &str, server: &str, add: &[&str]) -> String {
        self.git(".", &["init", "-q", "--bare", server]);
        let dir = format!("{server}-work");
        self.git(".", &["init", "-q", &dir]);
        self.commit(&dir, "whose", server);
        let url = self.path(server).display().to_string();
        let mut args = vec!["fit", "init"];
        for key in add {
            args.extend(["--add", key]);
        }
        args.push(&url);
        let out = self.git_as(who, &dir, &args);
        self.git_as(who, &dir, &["push", "-q", "origin", "main"]);
        fingerprint(&out)
    }

    fn known_keys(&self, who: &str) -> String {
        fs::read_to_string(self.path(who).join("fit/known_keys")).unwrap_or_default()
    }
}

/// As if the identity had been made on a machine whose clock is wrong.
fn backdate(file: &Path) {
    let text = fs::read_to_string(file).unwrap();
    let text = text.replace(&noted(file, "# created: "), "2020-01-01T00:00:00Z");
    fs::write(file, text).unwrap();
}

#[test]
fn a_new_clone_notices_a_swapped_key() {
    let w = World::new();
    w.pushed();
    let file = w.identities("alice")[0].clone();
    let good = fingerprint(&w.git("a", &["fit", "info"]));
    // On the laptop, one more identity can be used, that says nothing about what
    // it's for. The server knows both public keys.
    w.copy_identity(&file, "laptop");
    let shared = w.keygen("laptop");
    let alice = noted(&file, "# public key: ");
    let evil = w.other_server("eve", "evil.git", &[&alice, &shared]);
    let sly = w.other_server("eve", "sly.git", &[&shared]);

    w.git(".", &["init", "-q", "c"]);
    w.commit("c", "f", "for alice's eyes only");
    for (from, id) in [("evil.git", &evil), ("sly.git", &sly)] {
        w.serve(from, "server.git");
        let accept = format!("git fit trust {id} {}\n", w.url());
        let before = w.server_objects();
        for args in [
            &["clone", "-q", &w.url(), "b"][..],
            &["ls-remote", &w.url()],
            &["-C", "c", "push", &w.url(), "main:other"],
            // It isn't accepted by asking often enough.
            &["-C", "c", "push", &w.url(), "main:other"],
        ] {
            let err = w.fails("laptop", ".", args);
            assert!(err.contains("ISN'T THE ONE"), "{err}");
            assert!(err.contains(&good) && err.contains(&accept), "{err}");
        }
        assert!(!w.path("b").exists());
        assert_eq!(w.server_objects(), before);
    }
    // Where the repository has been used, it's known without the file.
    w.serve("evil.git", "server.git");
    let err = w.fails("alice", ".", &["clone", "-q", &w.url(), "b"]);
    assert!(err.contains("CHANGED"), "{err}");
    assert!(
        err.contains(&format!("git fit trust {evil} {}\n", w.url())),
        "{err}"
    );
}

#[test]
fn a_new_clone_notices_a_rotated_key_coming_back() {
    let w = World::new();
    w.pushed();
    let old = w.identities("alice")[0].clone();
    w.git(".", &["init", "-q", "--bare", "before.git"]);
    w.serve("server.git", "before.git");
    w.git(".", &["clone", "-q", &w.url(), "b"]);
    let id = fingerprint(&w.git("a", &["fit", "rotate"]));
    backdate(&w.identity_for("alice", &id));
    // Other clones on this machine know about it too.
    w.git("b", &["fetch", "-q"]);
    w.commit("b", "f", "for the new key only");
    for file in w.identities("alice") {
        w.copy_identity(&file, "laptop");
    }
    w.copy_identity(&old, "stale");

    w.serve("before.git", "server.git");
    let before = w.server_objects();
    for args in [&["push"][..], &["clone", "-q", &w.url(), "../c"]] {
        let err = w.fails("alice", "b", args);
        assert!(err.contains("CHANGED"), "{err}");
    }
    let err = w.fails("laptop", ".", &["clone", "-q", &w.url(), "c"]);
    assert!(err.contains("ISN'T THE ONE"), "{err}");
    // Not even at a new address, where no file is about it by name.
    w.git(".", &["init", "-q", "--bare", "moved.git"]);
    w.serve("before.git", "moved.git");
    let moved = format!("fit::{}", w.path("moved.git").display());
    let err = w.fails("laptop", ".", &["clone", "-q", &moved, "c"]);
    assert!(err.contains("ISN'T THE ONE"), "{err}");
    assert_eq!(w.server_objects(), before);
    // With nothing but the old file, there's no way to tell.
    w.git_as("stale", ".", &["clone", "-q", &w.url(), "c"]);
}

#[test]
fn a_new_clone_notices_another_repository_in_its_place() {
    let w = World::new();
    w.pushed();
    w.other_server("alice", "shared.git", &[]);
    for file in w.identities("alice") {
        w.copy_identity(&file, "laptop");
    }
    w.serve("shared.git", "server.git");
    let err = w.fails("laptop", ".", &["clone", "-q", &w.url(), "b"]);
    assert!(err.contains("ISN'T THE ONE"), "{err}");

    // One that has simply moved is fine, but gets mentioned.
    fs::rename(w.path("shared.git"), w.path("renamed.git")).unwrap();
    let url = format!("fit::{}", w.path("renamed.git").display());
    let out = w.try_as("laptop", ".", &["clone", "-q", &url, "b"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("has the same key as"), "{err}");
    assert_eq!(fs::read_to_string(w.path("b/whose")).unwrap(), "shared.git");
}

#[test]
fn an_accepted_key_is_remembered_for_the_whole_machine() {
    let w = World::new();
    w.pushed();
    let bob = w.keygen("bob");
    let out = w.git("a", &["fit", "rotate", "--add", &bob]);
    let id = fingerprint(&out);
    let zeros = "0".repeat(32);

    // Before there's a clone, with an identity that says nothing.
    w.fails("bob", ".", &["fit", "trust", &zeros, &w.url()]);
    assert_eq!(w.known_keys("bob"), "");
    w.git_as("bob", ".", &["fit", "trust", &id, &w.url()]);
    let evil = w.other_server("eve", "evil.git", &[&bob]);
    w.git(".", &["init", "-q", "--bare", "good.git"]);
    w.serve("server.git", "good.git");
    w.serve("evil.git", "server.git");
    let err = w.fails("bob", ".", &["clone", "-q", &w.url(), "b"]);
    assert!(err.contains("CHANGED") && err.contains(&evil), "{err}");
    w.serve("good.git", "server.git");
    w.git_as("bob", ".", &["clone", "-q", &w.url(), "b"]);

    // Bob rotates. Alice has to accept that once, wherever she does it.
    w.git(".", &["clone", "-q", &w.url(), "c"]);
    let files = w.identities("alice");
    let text = |f: &PathBuf| fs::read_to_string(f).unwrap();
    let before: Vec<String> = files.iter().map(text).collect();
    let id = fingerprint(&w.git_as("bob", "b", &["fit", "rotate"]));
    for (dir, args) in [
        ("a", &["fetch"][..]),
        ("c", &["fetch"]),
        (".", &["clone", "-q", &w.url(), "d"]),
    ] {
        let err = w.fails("alice", dir, args);
        assert!(err.contains("CHANGED"), "{err}");
    }
    w.git("a", &["fit", "trust", &id]);
    w.git("c", &["fetch", "-q"]);
    w.git(".", &["clone", "-q", &w.url(), "d"]);
    for dir in ["a", "c", "d"] {
        w.commit(dir, dir, "");
        w.git(dir, &["push", "-q", "origin", &format!("HEAD:{dir}")]);
        w.git(dir, &["fsck", "--strict"]);
    }
    // Identity files are never touched again.
    assert_eq!(files.iter().map(text).collect::<Vec<_>>(), before);
}

#[test]
fn repositories_of_the_same_name_are_not_mixed_up() {
    let w = World::new();
    w.pushed();
    let file = w.identities("alice")[0].clone();
    let good = fingerprint(&w.git("a", &["fit", "info"]));
    let public = noted(&file, "# public key: ");
    w.copy_identity(&file, "laptop");
    // Someone shares theirs with alice. Nothing on her laptop is about that one.
    let id = w.other_server("bob", "bob/Server.git", &[&public]);
    let bobs = format!("fit::{}", w.path("bob/Server.git").display());
    w.git(".", &["init", "-q", "c"]);
    w.commit("c", "f", "for alice's eyes only");
    for args in [
        &["clone", "-q", &bobs, "b"][..],
        &["-C", "c", "push", &bobs, "main:other"],
    ] {
        let err = w.fails("laptop", ".", args);
        assert!(err.contains("the same name as another"), "{err}");
        assert!(err.contains(&format!("for {}, says", w.path("server.git").display())));
        assert!(
            err.contains(&format!("git fit trust {id} {bobs}\n")),
            "{err}"
        );
        assert!(
            err.contains(&good) && !err.contains("ISN'T THE ONE"),
            "{err}"
        );
    }
    w.git_as("laptop", ".", &["fit", "trust", &id, &bobs]);
    w.git_as("laptop", ".", &["clone", "-q", &bobs, "b"]);
    // That says nothing about her own, under any URL.
    w.serve("bob/Server.git", "server.git");
    let other = format!("fit::file://{}", w.path("server.git").display());
    let err = w.fails("laptop", ".", &["clone", "-q", &w.url(), "d"]);
    assert!(err.contains("ISN'T THE ONE"), "{err}");
    let err = w.fails("laptop", ".", &["clone", "-q", &other, "d"]);
    assert!(err.contains("If it should be the same one, don't"), "{err}");
}

#[test]
fn an_identity_can_open_several_repositories() {
    let w = World::new();
    w.pushed();
    let file = w.identities("alice")[0].clone();
    let public = noted(&file, "# public key: ");
    let id = w.other_server("bob", "second.git", &[&public]);
    let second = format!("fit::{}", w.path("second.git").display());
    w.copy_identity(&file, "laptop");
    w.git_as("laptop", ".", &["clone", "-q", &second, "b1"]);
    w.git_as("laptop", ".", &["fit", "trust", &id, &second]);
    w.git_as("laptop", ".", &["clone", "-q", &w.url(), "b2"]);
    w.git_as("laptop", ".", &["clone", "-q", &second, "b3"]);

    // Several in one file.
    w.other_server("alice", "third.git", &[]);
    let files = w.identities("alice");
    assert_eq!(files.len(), 2);
    let texts = files.iter().map(|f| fs::read_to_string(f).unwrap());
    let dir = w.path("tablet/fit/identities");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("all.txt"), texts.collect::<String>()).unwrap();
    let third = format!("fit::{}", w.path("third.git").display());
    w.git_as("tablet", ".", &["clone", "-q", &third, "c1"]);
    w.git_as("tablet", ".", &["clone", "-q", &w.url(), "c2"]);
    let info = w.git_as("tablet", "c1", &["fit", "info"]);
    assert!(info.contains("created: "), "{info}");
    // Each is still only good for its own.
    w.copy_identity(&dir.join("all.txt"), "phone");
    w.serve("third.git", "server.git");
    let err = w.fails("phone", ".", &["clone", "-q", &w.url(), "d"]);
    assert!(err.contains("ISN'T THE ONE"), "{err}");

    // Rotating one of them has nothing to do with the others.
    w.copy_identity(&dir.join("all.txt"), "office");
    w.git_as("office", ".", &["clone", "-q", &third, "c3"]);
    let id = fingerprint(&w.git_as("office", "c3", &["fit", "rotate"]));
    let new = w.identity_for("office", &id);
    assert_eq!(noted(&new, "# replaces: "), fingerprint(&info));
}

#[test]
fn works_where_nothing_can_be_written() {
    let w = World::new();
    w.pushed();
    let bob = w.keygen("bob");
    let id = fingerprint(&w.git("a", &["fit", "rotate", "--add", &bob]));
    w.git_as("bob", ".", &["clone", "-q", &w.url(), "b"]);
    let file = w.identities("alice").into_iter();
    let file = file.max_by_key(|f| noted(f, "# repository key: ") == id);
    w.copy_identity(&file.unwrap(), "laptop");
    let file = w.identities("laptop")[0].clone();
    let dir = file.parent().unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).unwrap();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o500)).unwrap();
    // Keeps the shared file from being written, even by root.
    let lock = w.path("laptop/fit/known_keys.lock");
    fs::create_dir(&lock).unwrap();

    // The clone remembers it instead.
    let out = w.try_as("laptop", ".", &["clone", "-q", &w.url(), "c"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("can't remember the key"), "{err}");
    assert_eq!(w.git_as("laptop", "c", &["fetch", "-q"]), "");
    let id = fingerprint(&w.git_as("bob", "b", &["fit", "rotate"]));
    let err = w.fails("laptop", "c", &["fetch"]);
    assert!(err.contains("CHANGED"), "{err}");
    w.git_as("laptop", "c", &["fit", "trust", &id]);
    w.git_as("laptop", "c", &["fetch", "-q"]);
    // Without a clone, it admits that it can't.
    let err = w.fails("laptop", ".", &["fit", "trust", &id, &w.url()]);
    assert!(err.contains("remember"), "{err}");
    fs::remove_dir(&lock).unwrap();
    w.git_as("laptop", ".", &["fit", "trust", &id, &w.url()]);
    w.git_as("laptop", ".", &["clone", "-q", &w.url(), "d"]);
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn trust_goes_on_after_a_url_that_does_not_work() {
    let w = World::new();
    w.pushed();
    let bob = w.keygen("bob");
    w.git("a", &["fit", "rotate", "--add", &bob]);
    w.git_as("bob", ".", &["clone", "-q", &w.url(), "b"]);
    let id = fingerprint(&w.git("a", &["fit", "rotate"]));
    let gone = format!("fit::{}", w.path("gone.git").display());
    w.git("b", &["config", "remote.origin.pushurl", &gone]);
    let err = w.fails("bob", "b", &["fit", "trust", &id]);
    assert!(err.contains("gone.git"), "{err}");
    w.git_as("bob", "b", &["fetch", "-q"]);
}

#[test]
fn keys_are_remembered_by_what_a_url_means() {
    let w = World::new();
    // The same relative path, in two places.
    for dir in ["x", "y"] {
        fs::create_dir(w.path(dir)).unwrap();
        w.other_server("alice", &format!("{dir}/server.git"), &[]);
        w.git(dir, &["clone", "-q", "fit::server.git", "clone"]);
        w.git(dir, &["ls-remote", "fit::../server.git"]);
    }
    assert!(!w.known_keys("alice").contains(" server.git"));

    // Clones from before the shared file still notice, and add what they know.
    let known = w.path("alice/fit/known_keys");
    fs::remove_file(&known).unwrap();
    let url = w.path("x/server.git").display().to_string();
    w.git(
        "x/clone",
        &["remote", "set-url", "origin", &format!("fit::{url}")],
    );
    w.git("x/clone", &["fetch", "-q"]);
    fs::remove_file(&known).unwrap();
    w.git("x/clone", &["fetch", "-q"]);
    assert!(w.known_keys("alice").contains(&url));
    fs::remove_file(&known).unwrap();
    w.serve("y/server.git", "x/server.git");
    let err = w.fails("alice", "x/clone", &["fetch"]);
    assert!(err.contains("CHANGED"), "{err}");
}

#[test]
fn says_so_if_a_newer_version_is_needed() {
    let w = World::new();
    w.pushed();
    let server = w.path("server.git").display().to_string();
    let head = w.git("a", &["rev-parse", "main"]);
    w.git(".", &["init", "-q", "k"]);
    w.git("k", &["fetch", "-q", &server, "refs/fit/config"]);
    w.git("k", &["checkout", "-q", "FETCH_HEAD"]);
    let replace = ["push", "-q", "-f", &server, "HEAD:refs/fit/config"];

    // Additions that can be ignored are.
    w.commit("k", "more", "");
    w.git("k", &replace);
    w.git(".", &["clone", "-q", &w.url(), "b"]);
    assert_eq!(w.git("b", &["rev-parse", "HEAD"]), head);

    w.git("k", &["mv", "key.age", "key.new"]);
    w.git("k", &["commit", "-qm", "another way to store the key"]);
    w.git("k", &replace);
    for args in [&["clone", "-q", &w.url(), "../c"][..], &["fetch"]] {
        let err = w.fails("alice", "a", args);
        assert!(err.contains("made by a newer fit?"), "{err}");
    }
}

impl World {
    /// Has everyone use the same password manager. Like some real ones, it keeps
    /// what it's given in a git repository of its own.
    fn password_manager(&self) {
        self.git(".", &["init", "-q", "vault"]);
        let vault = self.path("vault").display().to_string();
        let script = format!(
            "#!/bin/sh\nset -e\ncd '{vault}'\ncase $1 in\n\
             show) echo show >> ../calls; cat \"$2\"* 2>/dev/null || :;;\n\
             add) [ ! -e ../full ] || {{ echo 'vault is full' >&2; exit 3; }}\n\
             mkdir -p \"$(dirname \"$2\")\"; cat > \"$2\"; git add -A; git commit -qm \"$2\"\n\
             echo Saved.;;\nesac\n"
        );
        fs::write(self.path("pm"), script).unwrap();
        fs::set_permissions(self.path("pm"), fs::Permissions::from_mode(0o755)).unwrap();
        let pm = self.path("pm").display().to_string();
        for (name, args) in [("fit.readCommand", "show fit/"), ("fit.saveCommand", "add")] {
            self.git(".", &["config", "--global", name, &format!("{pm} {args}")]);
        }
    }

    fn vault(&self) -> Vec<PathBuf> {
        let files = fs::read_dir(self.path("vault/fit")).into_iter().flatten();
        let mut files: Vec<_> = files.map(|f| f.unwrap().path()).collect();
        files.sort();
        files
    }

    /// How often the password manager was asked since the last time.
    fn calls(&self) -> usize {
        let calls = fs::read_to_string(self.path("calls")).unwrap_or_default();
        fs::remove_file(self.path("calls")).ok();
        calls.lines().count()
    }
}

#[test]
fn identities_can_live_in_a_password_manager() {
    let w = World::new();
    w.password_manager();
    w.git(".", &["init", "-q", "a"]);
    w.commit("a", "f", "1");
    let server = w.path("server.git").display().to_string();
    let out = w.git("a", &["fit", "init", &server]);
    let id = fingerprint(&out);
    let name = format!("server-{}", &id[..8]);
    assert!(
        out.contains(&format!("identity:     {name} (from fit.readCommand)\n")),
        "{out}"
    );
    assert!(!out.contains("BACK UP"), "{out}");
    assert_eq!(w.vault(), [w.path("vault/fit").join(&name)]);
    assert_eq!(noted(&w.vault()[0], "# repository key: "), id);
    // It's in the vault's repository, and nothing of it is in ours.
    assert_eq!(
        w.git("vault", &["log", "--format=%s"]),
        format!("fit/{name}")
    );
    w.calls();
    w.git("a", &["push", "-q", "-u", "origin", "main"]);
    assert_eq!(w.git("a", &["rev-list", "--all", "--count"]), "1");
    assert_eq!(w.calls(), 1);

    // A new machine needs nothing but the settings. Ones that have the file don't
    // bother the password manager.
    w.git_as("laptop", ".", &["clone", "-q", &w.url(), "b"]);
    fs::create_dir_all(w.path("desk/fit/identities")).unwrap();
    let copy = w.path("desk/fit/identities/mine.txt");
    fs::copy(&w.vault()[0], &copy).unwrap();
    w.git_as("desk", ".", &["clone", "-q", &w.url(), "c"]);
    w.calls();
    w.git_as("desk", "c", &["fetch", "-q"]);
    assert_eq!(w.calls(), 0);

    // Having it in both places is still having it once.
    let out = w.git_as("desk", "c", &["fit", "rotate"]);
    assert!(out.contains("nobody else"), "{out}");
    assert_eq!(w.vault().len(), 2);
    assert_eq!(w.identities("desk"), [copy]);
    // That's all there is to it: everywhere else, work goes on.
    for (who, dir) in [("desk", "c"), ("alice", "a"), ("laptop", "b")] {
        w.git_as(who, dir, &["pull", "-q"]);
        w.commit(dir, dir, "");
        w.git_as(who, dir, &["push", "-q"]);
    }
    let info = w.git("a", &["fit", "info"]);
    assert_eq!(fingerprint(&info), fingerprint(&out));
    assert!(w.identities("alice").is_empty() && w.identities("laptop").is_empty());
    w.git_as("tablet", ".", &["clone", "-q", &w.url(), "d"]);
    assert_eq!(w.git("d", &["rev-list", "--all", "--count"]), "4");
}

#[test]
fn the_users_other_machines_follow_a_rotation_but_never_back() {
    let w = World::new();
    w.pushed();
    let first = w.identities("alice")[0].clone();
    w.copy_identity(&first, "laptop");
    // By another route to the same server, as with ssh and https.
    let route = format!("fit::file://{}", w.path("server.git").display());
    w.git_as("laptop", ".", &["clone", "-q", &route, "b"]);
    w.git(".", &["init", "-q", "--bare", "before.git"]);
    w.serve("server.git", "before.git");
    let id = fingerprint(&w.git("a", &["fit", "rotate"]));
    let second = w.identity_for("alice", &id);
    backdate(&second);

    // The new file is all it takes.
    w.fails("laptop", "b", &["fetch"]);
    fs::remove_file(&w.identities("laptop")[0]).unwrap();
    w.copy_identity(&second, "laptop");
    let err = w.heard("laptop", "b", &["fetch"]);
    assert!(err.contains("was rotated"), "{err}");
    w.git_as("laptop", "b", &["fsck", "--strict"]);
    assert_eq!(w.git_as("laptop", "b", &["fetch", "-q"]), "");

    // Both files are there when the old key comes back.
    w.copy_identity(&first, "laptop");
    w.git(".", &["init", "-q", "--bare", "after.git"]);
    w.serve("server.git", "after.git");
    w.serve("before.git", "server.git");
    for (who, dir) in [("alice", "a"), ("laptop", "b")] {
        let err = w.fails(who, dir, &["fetch"]);
        assert!(err.contains("CHANGED"), "{err}");
    }
    // Nor does another repository's key do, however new its identity is.
    w.other_server("alice", "other.git", &[]);
    for file in w.identities("alice") {
        w.copy_identity(&file, "laptop");
    }
    w.serve("other.git", "server.git");
    for (who, dir) in [("alice", "a"), ("laptop", "b")] {
        let err = w.fails(who, dir, &["fetch"]);
        assert!(err.contains("CHANGED"), "{err}");
    }
    w.serve("after.git", "server.git");

    // The laptop then misses several, of which one is someone else's.
    let bob = w.keygen("bob");
    let third = fingerprint(&w.git("a", &["fit", "rotate", "--add", &bob]));
    w.git_as("bob", ".", &["clone", "-q", &w.url(), "c"]);
    let bobs = fingerprint(&w.git_as("bob", "c", &["fit", "rotate"]));
    w.git("a", &["fit", "trust", &bobs]);
    let last = fingerprint(&w.git("a", &["fit", "rotate"]));
    let newest = w.identity_for("alice", &last);
    let all = [&bobs, &third, &id, &noted(&first, "# repository key: ")];
    let all: Vec<_> = all.iter().map(|id| id.as_str()).collect();
    assert_eq!(noted(&newest, "# replaces: "), all.join(","));
    w.copy_identity(&newest, "laptop");
    let err = w.heard("laptop", "b", &["fetch"]);
    assert!(err.contains("was rotated"), "{err}");
    // It doesn't stop at one that has been replaced since.
    w.copy_identity(&first, "desk");
    w.serve("before.git", "server.git");
    w.git_as("desk", ".", &["clone", "-q", &w.url(), "d"]);
    w.serve("after.git", "server.git");
    for file in [&second, &newest] {
        w.copy_identity(file, "desk");
    }
    let err = w.fails("desk", "d", &["fetch"]);
    assert!(err.contains("CHANGED"), "{err}");
}

#[test]
fn a_rotation_makes_up_for_what_older_identities_do_not_say() {
    let w = World::new();
    w.pushed();
    // Bob has one from age-keygen, on two machines.
    let bob = w.keygen("bob");
    w.copy_identity(&w.identities("bob")[0], "laptop");
    w.git("a", &["fit", "rotate", "--add", &bob]);
    w.git_as("bob", ".", &["clone", "-q", &w.url(), "b"]);
    w.git_as("laptop", ".", &["clone", "-q", &w.url(), "c"]);
    // The laptop hears of neither this rotation nor of Bob's own.
    let id = fingerprint(&w.git("a", &["fit", "rotate"]));
    w.git_as("bob", "b", &["fit", "trust", &id]);
    let id = fingerprint(&w.git_as("bob", "b", &["fit", "rotate"]));
    w.copy_identity(&w.identity_for("bob", &id), "laptop");
    let err = w.heard("laptop", "c", &["fetch"]);
    assert!(err.contains("was rotated"), "{err}");
}

#[test]
fn a_clone_is_not_misled_by_what_another_one_accepted() {
    let w = World::new();
    w.pushed();
    // Bob's identity says nothing about which key to expect.
    let bob = w.keygen("bob");
    let good = fingerprint(&w.git("a", &["fit", "rotate", "--add", &bob]));
    w.git_as("bob", ".", &["clone", "-q", &w.url(), "b"]);
    // As if the clone was from before there was a shared file.
    let known = w.path("bob/fit/known_keys");
    fs::remove_file(&known).unwrap();
    let evil = w.other_server("eve", "evil.git", &[&bob]);
    w.git(".", &["init", "-q", "--bare", "good.git"]);
    w.serve("server.git", "good.git");
    w.serve("evil.git", "server.git");
    w.git_as("bob", ".", &["clone", "-q", &w.url(), "fooled"]);
    assert!(w.known_keys("bob").contains(&evil));
    for _ in 0..2 {
        let err = w.fails("bob", "b", &["fetch"]);
        assert!(err.contains("CHANGED"), "{err}");
    }
    // With the right one, work goes on where it's known.
    w.serve("good.git", "server.git");
    w.git_as("bob", "b", &["fetch", "-q"]);
    let err = w.fails("bob", "fooled", &["fetch"]);
    assert!(err.contains("CHANGED") && err.contains(&good), "{err}");
    // Having been told, all of them know.
    w.git_as("bob", "b", &["fit", "trust", &good]);
    w.git_as("bob", ".", &["clone", "-q", &w.url(), "c"]);
    w.serve("evil.git", "server.git");
    for dir in ["b", "c", "fooled"] {
        let err = w.fails("bob", dir, &["fetch"]);
        assert!(err.contains("CHANGED"), "{err}");
    }
}

#[test]
fn a_rotation_that_may_still_arrive_is_explained() {
    let w = World::new();
    w.pushed();
    let old = w.identities("alice");
    let id = fingerprint(&w.git("a", &["fit", "info"]));
    w.hook("server.git/hooks/pre-receive", "kill -9 $PPID");
    let err = w.fails("alice", "a", &["fit", "rotate"]);
    fs::remove_file(w.path("server.git/hooks/pre-receive")).unwrap();
    let left = w.identities("alice").into_iter().find(|f| !old.contains(f));
    let left = left.expect("deleted it");
    let shown = left.display().to_string();
    assert!(
        err.contains(&format!("Kept the new identity, {shown}")),
        "{err}"
    );
    assert!(err.contains("delete it"), "{err}");

    // It's in the way on new machines. Here, one can find out.
    for file in w.identities("alice") {
        w.copy_identity(&file, "laptop");
    }
    let err = w.fails("laptop", ".", &["clone", "-q", &w.url(), "b"]);
    assert!(
        err.contains("ISN'T THE ONE") && err.contains("either rotating failed"),
        "{err}"
    );
    let err = w.heard("alice", "a", &["fit", "info"]);
    assert!(
        err.contains(&format!("{shown} was made for a key to replace")),
        "{err}"
    );
    fs::remove_file(
        w.path("laptop/fit/identities")
            .join(left.file_name().unwrap()),
    )
    .unwrap();
    w.git_as("laptop", ".", &["clone", "-q", &w.url(), "b"]);
    assert_eq!(fingerprint(&w.git("a", &["fit", "info"])), id);

    // Trying again settles it, with or without the leftover.
    w.git("a", &["fit", "rotate"]);
    assert_eq!(w.heard("alice", "a", &["fit", "info"]), "");
    for file in w.identities("alice") {
        w.copy_identity(&file, "desk");
    }
    w.git_as("desk", ".", &["clone", "-q", &w.url(), "c"]);
}

#[test]
fn nothing_is_left_of_a_rotation_that_never_started() {
    let w = World::new();
    w.pushed();
    let (identities, known) = (w.identities("alice"), w.known_keys("alice"));
    let unchanged = || {
        assert_eq!(w.identities("alice"), identities);
        assert_eq!(w.known_keys("alice"), known);
        w.git("a", &["fetch", "-q"]);
    };
    // Not able to remember the new key.
    let blocked = w.cache("a").join("trusted.new");
    fs::create_dir(&blocked).unwrap();
    w.fails("alice", "a", &["fit", "rotate"]);
    fs::remove_dir(&blocked).unwrap();
    unchanged();
    // Not able to prepare the push.
    let out = w.fit_without("update-ref", "a", &["rotate"]);
    assert!(!out.status.success());
    unchanged();
    w.git("a", &["fit", "rotate"]);
}

#[test]
fn a_refused_rotation_does_not_undo_one_that_worked() {
    let w = World::new();
    w.pushed();
    w.git(".", &["clone", "-q", &w.url(), "b"]);
    // While one is on its way, another one overtakes it.
    let root = w.root.path().display();
    w.hook(
        "server.git/hooks/pre-receive",
        &format!(
            "[ ! -e {root}/once ] || exit 0\ntouch {root}/once\n\
             as alice b && git fit rotate > {root}/out"
        ),
    );
    w.fails("alice", "a", &["fit", "rotate"]);
    let id = fingerprint(&fs::read_to_string(w.path("out")).unwrap());
    let known = w.known_keys("alice");
    let line = known.lines().last().unwrap();
    assert!(line.contains(&id), "{known}");
    w.git("b", &["fetch", "-q"]);
    w.git("a", &["fetch", "-q"]);
    let line = w.known_keys("alice").lines().last().unwrap().to_owned();
    assert!(line.starts_with(&format!("{id} ")), "{line}");
    w.git("a", &["fit", "rotate"]);
    w.git("b", &["fetch", "-q"]);
}

#[test]
fn not_being_able_to_clean_up_does_not_stop_a_clone() {
    let w = World::new();
    w.pushed();
    let bob = w.keygen("bob");
    w.git("a", &["fit", "rotate", "--add", &bob]);
    w.git(".", &["clone", "-q", &w.url(), "b"]);
    w.git_as("bob", ".", &["clone", "-q", &w.url(), "c"]);
    for dir in ["b", "c"] {
        fs::create_dir(w.cache(dir).join("map-stuck")).unwrap();
    }
    w.commit("a", "f", "1");
    w.git("a", &["push", "-q"]);
    let id = fingerprint(&w.git("a", &["fit", "rotate"]));
    let pull = w.heard("alice", "b", &["pull", "-q"]);
    let trust = w.heard("bob", "c", &["fit", "trust", &id]);
    for err in [pull, trust] {
        assert!(err.contains("can't clean up"), "{err}");
    }
    w.git_as("bob", "c", &["pull", "-q"]);
    for (who, dir) in [("alice", "b"), ("bob", "c")] {
        assert_eq!(fs::read_to_string(w.path(dir).join("f")).unwrap(), "1");
        assert_eq!(w.heard(who, dir, &["fetch", "-q"]), "");
    }
}

#[test]
fn a_damaged_memory_is_no_reason_to_trust_the_server() {
    let w = World::new();
    w.pushed();
    let id = fingerprint(&w.git("a", &["fit", "info"]));
    let clone = w.cache("a").join("trusted");
    let shared = w.path("alice/fit/known_keys");
    // As after losing power at the wrong moment.
    fs::write(&clone, "").unwrap();
    w.git("a", &["fetch", "-q"]);
    assert_eq!(fs::read_to_string(&clone).unwrap(), id);
    fs::write(&clone, "").unwrap();
    fs::remove_file(&shared).unwrap();
    let err = w.fails("alice", "a", &["fetch"]);
    assert!(err.contains("CHANGED"), "{err}");
    w.git("a", &["fit", "trust", &id]);
    w.git("a", &["fetch", "-q"]);
    fs::write(&shared, "garbage\n").unwrap();
    let err = w.fails("alice", "a", &["fetch"]);
    assert!(err.contains("line 1 of"), "{err}");
}

#[test]
fn an_unreadable_identity_may_have_something_to_say() {
    let w = World::new();
    w.pushed();
    let bob = w.keygen("bob");
    w.git("a", &["fit", "rotate", "--add", &bob]);
    let dir = w.path("bob/fit/identities");
    fs::write(dir.join("photo.txt"), [0xff, 0xd8, 0xff]).unwrap();
    fs::create_dir(dir.join("old.txt")).unwrap();
    w.git_as("bob", ".", &["clone", "-q", &w.url(), "b"]);
    // On a disk that isn't there right now.
    symlink(w.path("usb/server.txt"), dir.join("server.txt")).unwrap();
    w.git_as("bob", "b", &["fetch", "-q"]);
    fs::remove_file(w.path("bob/fit/known_keys")).unwrap();
    let err = w.fails("bob", ".", &["clone", "-q", &w.url(), "c"]);
    assert!(err.contains("can't check which key to expect"), "{err}");
    assert!(err.contains("server.txt"), "{err}");
}

#[test]
fn identities_in_a_password_manager_can_look_alike() {
    let w = World::new();
    w.password_manager();
    w.pushed();
    let server = w.path("server.git").display().to_string();
    // One made for another repository has access too.
    w.other_server("alice", "second.git", &[]);
    let other = w
        .vault()
        .into_iter()
        .find(|f| f.display().to_string().contains("second"));
    let other = other.unwrap();
    let key = noted(&other, "# public key: ");
    let id = fingerprint(&w.git("a", &["fit", "rotate", "--add", &key]));
    let mine = w.path("vault/fit").join(format!("server-{}", &id[..8]));

    // One that was made by an older version, and filed by hand.
    let full = fs::read_to_string(&mine).unwrap();
    let old = full
        .replace("# repository key: ", "# ")
        .replace("# replaces: ", "# ");
    fs::write(&mine, format!("# from the old laptop\n{old}")).unwrap();
    let info = w.git("a", &["fit", "info"]);
    assert!(info.contains("identity:     server (from"), "{info}");
    assert!(info.contains("... (second-"), "{info}");
    // Now the other one looks just like it. It still has access.
    let text = fs::read_to_string(&other).unwrap();
    let alike = text.replace(&noted(&other, "# fit identity for "), &server);
    fs::write(&other, alike.replace("# repository key: ", "# ")).unwrap();
    let info = w.git("a", &["fit", "info"]);
    assert!(info.contains("... (server (from"), "{info}");
    fs::write(&other, text).unwrap();

    // Having it twice is no problem either.
    fs::write(w.path("vault/fit/copy"), &full).unwrap();
    fs::write(w.path("vault/fit/spare"), &full).unwrap();
    let out = w.git("a", &["fit", "rotate"]);
    assert_eq!(out.matches("also open to").count(), 1, "{out}");
    assert!(out.contains("... (second-"), "{out}");
    w.git("a", &["push", "-q", "origin", "main:more"]);
}

#[test]
fn says_what_to_do_if_other_identities_cannot_be_read() {
    let w = World::new();
    w.git(".", &["init", "-q", "a"]);
    w.commit("a", "f", "1");
    let command = "echo hunter2 > /dev/null; exit 1";
    w.git("a", &["config", "fit.readCommand", command]);
    let server = w.path("server.git").display().to_string();
    // By the time it matters, the server is set up.
    let out = w.try_as("alice", "a", &["fit", "init", &server]);
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(out.status.success(), "{stderr}");
    assert!(stdout.contains("BACK UP"), "{stdout}");
    assert!(
        stderr.contains("can't tell what other identities"),
        "{stderr}"
    );
    w.git("a", &["push", "-q", "origin", "main"]);
    // The command may have a token in it.
    fs::remove_file(&w.identities("alice")[0]).unwrap();
    let err = w.fails("alice", "a", &["fetch"]);
    assert!(err.contains("fit.readCommand failed"), "{err}");
    assert!(
        !err.contains("hunter2") && !stderr.contains("hunter2"),
        "{err}"
    );
}

#[test]
fn nothing_changes_if_the_password_manager_does_not_work() {
    let w = World::new();
    w.password_manager();
    w.git(".", &["init", "-q", "a"]);
    w.commit("a", "f", "1");
    let server = w.path("server.git").display().to_string();
    let read = w.git("a", &["config", "fit.readCommand"]);
    let init = ["fit", "init", &server];

    fs::write(w.path("full"), "").unwrap();
    let err = w.fails("alice", "a", &init);
    assert!(err.contains("vault is full"), "{err}");
    assert!(err.contains("nothing has been changed"), "{err}");
    fs::remove_file(w.path("full")).unwrap();
    // It has to be readable again, not only saved.
    for (command, problem) in [
        ("true", "doesn't print the new identity"),
        ("echo Welcome; false", "can't read identities"),
    ] {
        w.git("a", &["config", "fit.readCommand", command]);
        let before = w.vault();
        let err = w.fails("alice", "a", &init);
        assert!(err.contains(problem), "{err}");
        // That did save it, and nobody else would mention it.
        let left = w.vault().into_iter().find(|f| !before.contains(f)).unwrap();
        let name = left.file_name().unwrap().to_str().unwrap();
        assert!(err.contains(&format!("Delete fit/{name} from")), "{err}");
    }
    w.git(".", &["config", "--global", "--unset", "fit.readCommand"]);
    w.git("a", &["config", "--unset", "fit.readCommand"]);
    let err = w.fails("alice", "a", &init);
    assert!(err.contains("fit.readCommand isn't"), "{err}");
    assert_eq!(w.server_ref(""), "");
    assert!(w.identities("alice").is_empty());
    w.git(".", &["config", "--global", "fit.readCommand", &read]);
    let id = fingerprint(&w.git("a", &init));
    w.git("a", &["push", "-q", "origin", "main"]);

    // If the server refuses, one is left over, and has to be mentioned.
    w.hook("server.git/hooks/update", "exit 1");
    let (refs, before) = (w.git("server.git", &["for-each-ref"]), w.vault());
    let err = w.fails("alice", "a", &["fit", "rotate"]);
    let after = w.vault();
    let left: Vec<_> = after.iter().filter(|f| !before.contains(f)).collect();
    assert_eq!(left.len(), 1);
    let name = left[0].file_name().unwrap().to_str().unwrap();
    assert!(err.contains(&format!("Delete fit/{name} from")), "{err}");
    assert_eq!(w.git("server.git", &["for-each-ref"]), refs);
    w.git("a", &["fetch", "-q"]);

    // Locked, it's in the way only where it's needed.
    w.git(
        ".",
        &[
            "config",
            "--global",
            "fit.readCommand",
            "echo locked >&2; false",
        ],
    );
    let err = w.fails("alice", "a", &["fetch"]);
    assert!(
        err.contains("locked") && err.contains("can't read identities"),
        "{err}"
    );
    let dir = w.path("alice/fit/identities");
    fs::create_dir_all(&dir).unwrap();
    let kept = w.path("vault/fit").join(format!("server-{}", &id[..8]));
    fs::copy(kept, dir.join("any.txt")).unwrap();
    w.git("a", &["fetch", "-q"]);
}
