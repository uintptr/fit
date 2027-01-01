# fit

Encrypted git remotes. Your working tree, history and tools stay as they are;
the server only gets encrypted contents and scrambled names.

```console
$ git clone fit::git@github.com:you/private.git
$ cd private && git log && git push     # all as usual
```

It's a git [remote helper]: git runs `git-remote-fit` for URLs starting with
`fit::`. It needs `git` and is written for Linux and macOS.

[remote helper]: https://git-scm.com/docs/gitremote-helpers

## Install

Once per machine, on Linux (x64, arm64) or macOS (Apple silicon):

```sh
curl -fsSL https://raw.githubusercontent.com/uintptr/fit/main/scripts/install.sh | bash
```

This puts the latest release in `~/.local/bin`, which must be on your PATH. Run it
again to upgrade. To install somewhere else, such as for all users:

```sh
curl -fsSL https://raw.githubusercontent.com/uintptr/fit/main/scripts/install.sh |
  sudo env FIT_INSTALL_DIR=/usr/local/bin bash
```

Or build it yourself, with [Rust](https://rustup.rs) installed:

```sh
cargo install --git https://github.com/uintptr/fit      # ~/.cargo/bin must be on your PATH
```

## Set up a repository

Create an **empty** repository on the server: no README, license or `.gitignore`.
Then, in your repository, or in a directory that is to become one:

```sh
git fit init git@github.com:you/private.git
git push -u origin main
```

`init` makes an identity for the repository, the private key that opens it, and
tells you which file that is. **Back that file up.** Without it, what's on the
server can't be read. It then adds the server as `origin`, or under the name you
give after the URL. Any URL that works with git will do.

If the repository already has the empty one as its `origin`, for example because
you cloned it, `git fit init` without a URL encrypts that remote.

### Already on a server, unencrypted

Create a second, empty server repository. fit refuses to mix with content that
isn't encrypted.

```sh
git remote rename origin old
git fit init git@github.com:you/private.git
git push -u origin --all
git push origin --tags
```

This pushes local branches only. Check out any branch that exists only on `old`
first.

Once a fresh clone looks right, remove the old remote, so that nothing gets
pushed there unencrypted by accident:

```sh
git remote remove old
```

The old server repository stays readable until you delete it, and whatever was
public may already have been copied.

### Check that it worked

```sh
git clone fit::git@github.com:you/private.git check   # normal files
git ls-remote git@github.com:you/private.git          # no fit:: → scrambled names
```

## Identities

Each repository has its own identity, in its own file:

```console
$ ls ~/.config/fit/identities
notes-5d0c9a1e.txt  private-9c1d22ab.txt
```

To use a repository on another machine, copy its file into the same directory
there, then clone. fit finds the one that fits. `git fit info` shows which file a
repository uses, and who else has access.

These are ordinary [age](https://age-encryption.org) identity files, and they
aren't protected by a passphrase: anyone who has the file, and can reach the
server, can read the repository.

fit adds a few lines that are comments to age, and never changes the file again:

```
# fit identity for git@github.com:you/private.git
# created: 2026-12-31T18:04:05Z
# repository key: 9c1d22ab40f7e6135b8894d0c2fa7e31
# replaces: 5b0e77c9d1a3426f8e9046b7f21c83da
# public key: age1pq1...
```

The fingerprint of the repository key it was made for, and after
[rotating](#roll-the-keys), those of the keys before that one, tell your other
machines which key to expect.

### Keep them in a password manager

fit can also get identities from a command, and have another one keep the new ones,
instead of files. With [ubw](https://github.com/uintptr/ubw), for Bitwarden and
Vaultwarden:

```sh
git config --global fit.readCommand "ubw notes show fit/"
git config --global fit.saveCommand "ubw notes create"
```

From then on, `git fit init` and `git fit rotate` save new identities in your vault,
as secure notes named `fit/<repository>-<fingerprint>`. On another machine, these two
settings are all you need to clone.

To move an identity that's in a file, and check before deleting it that the vault
has the same:

```sh
cd ~/.config/fit/identities
ubw notes create fit/private-9c1d22ab < private-9c1d22ab.txt
ubw notes show fit/private-9c1d22ab | cmp - private-9c1d22ab.txt && rm private-9c1d22ab.txt
```

Any password manager with a command line will do:

- `fit.readCommand` prints identities, one after the other, each in the format above.
  fit runs it if no file opens the repository.
- `fit.saveCommand` gets the name as its last argument, and the identity on stdin. If
  it fails, or if the read command doesn't print the new identity after that, fit
  stops before changing anything on the server.

Fetching and pushing then need the password manager unlocked and reachable.

### Which key to expect

A server could swap the repository key for one of its own, to read what you push
next. So fit remembers the fingerprint of each repository's key, by URL, in
`~/.config/fit/known_keys`, and refuses any other, unless one of your identities
says that it replaces the one fit knows. All clones on a machine share that file,
like SSH's `known_hosts`.

The first time a machine contacts a repository, fit goes by the identities made for
that URL, or for a repository of the same name. It refuses a key that none of them
was made for, or that another one replaces. So if someone shares a repository with you
that's called the same as one of yours, fit asks you to accept its key first, with the
command below. If there are no such identities, as with
those from `age-keygen`, fit accepts the key that the server has. To be sure in that
case, get the fingerprint from someone who has access (`git fit info`), and before
cloning, run

```sh
git fit trust <fingerprint> fit::<url>
```

## Roll the keys

```sh
git fit rotate
```

This makes a new identity and a new repository key, encrypts everything on the
server again, and replaces it in a single step that either works completely or
changes nothing. Commit ids stay the same. Branches that someone pushes at that
very moment are carried over, or their push fails and can be repeated.

If a branch is protected against force pushes on the server, lift that for the
time being.

Your other machines switch to the new key by themselves, once they have the new
identity. With a [password manager](#keep-them-in-a-password-manager), they do
already. With files, back up the new file, and copy it to each of them. It doesn't
matter how many rotations a machine missed, or who did them.

Other people's clones refuse to work with the repository after that, because a key
that changes unannounced could also mean that someone has tampered with the server.
There, run the command that `rotate` printed, once per machine and URL:

```sh
git fit trust <fingerprint>
```

If rotating fails, it says whether there's an identity left over that you should
delete. Don't keep one that never came into use: machines that are new to the
repository would expect its key. `git fit info` mentions it too.

Rotating protects what you push **from then on**. The old identity still opens
copies made earlier, and servers can hold on to replaced data for a while. If a
key has leaked, consider everything pushed before as leaked too.

## Share a repository

The other person makes an identity, and sends you the public key it prints (not
the file). This needs a recent
[age](https://github.com/FiloSottile/age#installation):

```sh
mkdir -p ~/.config/fit/identities
age-keygen -o ~/.config/fit/identities/shared.txt
```

You add them, and they can clone, given access to the server repository:

```sh
git fit rotate --add age1pq1...
```

To add someone from the start instead, use `git fit init --add age1pq1... <url>`.

To take away access, use the beginning of their key, as shown by `git fit info`:

```sh
git fit rotate --remove age1pq1...
```

Everyone else keeps access, with the identity they have. They only need to run
`git fit trust`. That includes identities for someone or something else that you
made on this machine: only your own is replaced.

## Settings

These are git settings, so `git config` sets them, with `--global` for all
repositories.

| Setting           | Meaning                                                          |
|-------------------|------------------------------------------------------------------|
| `fit.identities`  | directory with identity files, if not `~/.config/fit/identities` |
| `fit.readCommand` | command that prints more identities                              |
| `fit.saveCommand` | command that keeps new identities, instead of a file             |
| `fit.recipient`   | public key to give access to every new repository; repeatable    |

## What the server can see

Hidden: file contents, file names, modes, symlinks, submodules, commit messages,
authors, dates, branch and tag names.

Visible: the number and approximate size of files, the shape of the directory
tree and of the history, which files change together, and when and how often you
push to each branch. Equal contents, and equal names, look equal everywhere in the
repository.

Pull requests, web diffs, code search and CI on the server have nothing to work
with.

## How it works

- A random repository key is encrypted with [age](https://age-encryption.org) to
  the identities that have access, and stored on the server in `refs/fit/config`.
- Everything else is encrypted with AES-256-SIV under a key derived from it. That
  is deterministic, so unchanged files stay unchanged and pushes stay small.
- Each commit's original bytes are sealed inside the encrypted one. Decrypting
  gives back the same commit ids, and signatures stay valid.
- Each branch and tag on the server points to a sealed statement of its name and
  commit, so the server can't pass one off as another.
- `.git/fit` holds a mirror of the encrypted repository. It's safe to delete if
  `~/.config/fit/known_keys` lists the repository. Otherwise, it's the only place
  that says which key to expect.
- After rotating, branches and tags keep the scrambled names they had, so that
  the server's settings for them still apply.

## Limits

- Rotating uploads the whole repository again, and needs a server that supports
  atomic pushes.
- A server can still withhold updates, or present an earlier state of a branch as
  current.
- Commits made on the server itself, such as in GitHub's web editor, can't be read.
  fit ignores that branch, and says so, until someone overwrites it with
  `git push --force`.
- Changing a large file uploads all of it again.
- No shallow clones, `--atomic`, `--force-if-includes` or SHA-256 repositories.
- The cryptographic design hasn't been reviewed by anyone else.
