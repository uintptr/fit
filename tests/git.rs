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
        let w = World {
            root: tempfile::tempdir().unwrap(),
        };
        fs::write(
            w.path("gitconfig"),
            "[user]\nname = Secret Author\nemail = secret@example.com\n\
             [init]\ndefaultBranch = main\n[advice]\ndetachedHead = false\n",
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
    fs::write(w.path("a/empty"), "").unwrap();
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
    w.commit("a", "side", "3");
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
    for word in [
        "secret", "binary", "empty", "side", "feature", "main", "100755", "120000",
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

    // The laptop needs the new identity, and to be told that it's right.
    w.fails("laptop", "b", &["fetch"]);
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

#[test]
fn trouble_after_rotating_does_not_hide_the_new_identity() {
    let w = World::new();
    w.pushed();
    // A git that can't clean up. Git puts its own directory first in PATH, so
    // this only works without going through `git fit`.
    let real = Command::new("sh")
        .args(["-c", "command -v git"])
        .output()
        .unwrap();
    let real = String::from_utf8(real.stdout).unwrap();
    let script = format!("[ \"$1\" = repack ] && exit 1\nexec {} \"$@\"", real.trim());
    w.hook("shim/git", &script);
    let mut fit = w.command(env!("CARGO_BIN_EXE_git-fit"), "alice", "a");
    let path = std::env::var("PATH").unwrap();
    let path = format!("{}:{path}", w.path("shim").display());
    let out = fit.arg("rotate").env("PATH", path).output().unwrap();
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
    let id = fingerprint(&{
        w.git("a", &["fetch", "-q"]);
        let id = fingerprint(&w.git("a", &["fit", "info"]));
        w.git("b", &["fit", "trust", &id]);
        w.git("b", &["fit", "rotate"])
    });
    w.fails("alice", "a", &["push", "origin", "main:new"]);
    w.git("a", &["fit", "trust", &id]);
    w.git("a", &["push", "-q", "origin", "main:new"]);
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
