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

Once per machine, with [Rust](https://rustup.rs) installed:

```sh
cargo install --path .      # ~/.cargo/bin must be on your PATH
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

Back up the new identity file. Then, for each other clone, copy the file to that
machine and run the command that `rotate` printed:

```sh
git fit trust <fingerprint>
```

Until then, those clones refuse to work with the repository, because a key that
changes unannounced could also mean that someone has tampered with the server.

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

| Setting          | Meaning                                                               |
|------------------|-----------------------------------------------------------------------|
| `fit.identities` | directory with identity files, if not `~/.config/fit/identities`      |
| `fit.recipient`  | public key to give access to every new repository; repeatable         |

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
- `.git/fit` holds a mirror of the encrypted repository. It's safe to delete,
  except that it also remembers the repository key's fingerprint, which is how a
  server that swaps the key gets caught.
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
