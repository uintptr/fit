//! `git fit`: managing the keys of `fit::` remotes.

use anyhow::{Context, Result, bail, ensure};
use fit::remote::{Info, NotEmpty, Remote, without_password};
use std::io::{IsTerminal, stderr};
use std::process::Command;

const USAGE: &str = "\
usage: git fit init [--add <key>]... [<url>] [<remote>]
           Set up an empty server repository, make its identity, and add it as a
           remote. Without a URL, encrypts the remote that's already there.
           With one, starts a git repository here if there isn't one.
       git fit info [<remote>]
           Show which identity opens a repository, and who else has access.
       git fit rotate [--add <key>]... [--remove <key>]... [<remote>]
           Make a new identity and a new repository key, and encrypt everything
           on the server again. Can also give or take away someone's access.
       git fit trust <fingerprint> [<remote>]
           Accept a key that was rotated on another machine. With a fit:: URL, also
           works outside of a repository, to clone it after that.
       git fit --version

<remote> is a remote's name or a fit:: URL, by default origin. <key> is an age
public key (age1pq1...); for --remove, its beginning will do.";

fn main() {
    if let Err(e) = run() {
        eprintln!("fit: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (command, args) = match args.split_first() {
        Some((c, _)) if ["-h", "--help", "help"].contains(&c.as_str()) => {
            println!("{USAGE}");
            return Ok(());
        }
        Some((c, _)) if ["-V", "--version"].contains(&c.as_str()) => {
            println!("fit {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Some((command, args)) => (command.as_str(), args),
        None => bail!("{USAGE}"),
    };
    let mut add = vec![];
    let mut remove = vec![];
    let mut plain = vec![];
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--add" if ["init", "rotate"].contains(&command) => add.push(value(arg, args.next())?),
            "--remove" if command == "rotate" => remove.push(value(arg, args.next())?),
            option if option.starts_with('-') => bail!("unknown option {option}\n{USAGE}"),
            _ => plain.push(arg.as_str()),
        }
    }
    match (command, &plain[..]) {
        ("init", []) => init(None, "origin", &add),
        ("init", [remote]) if is_remote(remote)? => init(None, remote, &add),
        ("init", [url]) => init(Some(url), "origin", &add),
        ("init", [url, remote]) => init(Some(url), remote, &add),
        ("info", []) => info("origin"),
        ("info", [remote]) => info(remote),
        ("rotate", []) => rotate("origin", &add, &remove),
        ("rotate", [remote]) => rotate(remote, &add, &remove),
        ("trust", [id]) => trust("origin", id),
        ("trust", [id, remote]) => trust(remote, id),
        _ => bail!("{USAGE}"),
    }
}

fn value(option: &str, next: Option<&String>) -> Result<String> {
    let key = next.with_context(|| format!("{option} needs a public key"))?;
    Ok(key.trim().to_owned())
}

fn init(url: Option<&str>, remote: &str, add: &[String]) -> Result<()> {
    fn plain(url: &str) -> &str {
        url.strip_prefix("fit::").unwrap_or(url)
    }
    let repository = in_repository()?;
    let setting = |name| match repository {
        true => config(&format!("remote.{remote}.{name}")),
        false => Ok(vec![]),
    };
    let current = setting("url")?;
    let inner = match (url, current.first()) {
        (Some(url), None) => plain(url).to_owned(),
        (None, Some(current)) => plain(current).to_owned(),
        (Some(url), Some(current)) => {
            ensure!(
                plain(url) == plain(current),
                "there's already a remote named {remote}: {}\n\
                 Move it out of the way:  git remote rename {remote} old\n\
                 or pick another name:    git fit init <url> <name>",
                without_password(current)
            );
            plain(url).to_owned()
        }
        (None, None) => bail!(
            "there's no remote named {remote} here yet, so fit needs a URL.\n\
             Create an empty repository on the server, then run\n  \
             git fit init <url>\n\
             for example: git fit init git@github.com:you/private.git"
        ),
    };
    // Encrypting only one of several ways out would be worse than none.
    let more = [current.get(1..).unwrap_or_default(), &setting("pushurl")?].concat();
    if let Some(other) = more.iter().find(|u| !u.starts_with("fit::")) {
        bail!(
            "{remote} also goes to {}, which wouldn't be encrypted.\n\
             Remove that URL first; see: git config --get-regexp '^remote\\.{remote}\\.'",
            without_password(other)
        );
    }

    if !repository {
        // The only kind fit supports, whatever the user's default.
        git(&["init", "--quiet", "--object-format=sha1"])?;
        let here = std::env::current_dir()?;
        println!("Started a git repository in {}", here.display());
    }
    let url = format!("fit::{inner}");
    if current.is_empty() {
        // Before touching the server, so that a bad name can't leave things
        // half done.
        git(&["remote", "add", "--", remote, &url])?;
    }
    let result = open(remote, &inner).and_then(|mut r| r.init(add));
    match &result {
        Err(e) if e.is::<NotEmpty>() && !current.is_empty() => bail!(
            "{e}\n\
             To move what's there, create another repository, an empty one, and run\n  \
             git remote rename {remote} old\n  \
             git fit init <its url>"
        ),
        Err(_) if current.is_empty() => {
            git(&["remote", "remove", remote]).ok();
        }
        // Only now that it's certain to work.
        Ok(_) if current.first().is_some_and(|c| *c != url) => {
            git(&["remote", "set-url", "--", remote, &url])?;
        }
        _ => {}
    }
    let (info, new) = result?;
    if new {
        println!("Ready: {remote} is an encrypted remote.\n");
    } else {
        println!("Ready: the server repository was already set up, and you have access.\n");
    }
    show(&info);
    match info.identity.is_file() {
        true => {
            println!("\nBACK UP the identity file. Without it, what's on the server can't be read.")
        }
        false => println!(
            "\nDon't delete that identity. Without it, what's on the server can't be read."
        ),
    }
    if new {
        let branch = git(&["symbolic-ref", "--quiet", "--short", "HEAD"]);
        let branch = branch.unwrap_or_else(|_| "<branch>".to_owned());
        println!("Then push as usual:\n  git push -u {remote} {branch}");
    } else {
        println!("To get what's there:\n  git fetch {remote}");
    }
    warn(&info);
    Ok(())
}

fn is_remote(name: &str) -> Result<bool> {
    Ok(in_repository()? && !config(&format!("remote.{name}.url"))?.is_empty())
}

/// All values of a setting, as written.
fn config(name: &str) -> Result<Vec<String>> {
    let out = Command::new("git")
        .args(["config", "--null", "--get-all", name])
        .output()
        .context("can't run git")?;
    let values = String::from_utf8(out.stdout)?;
    Ok(values.split_terminator('\0').map(str::to_owned).collect())
}

fn in_repository() -> Result<bool> {
    let out = Command::new("git")
        .args(["rev-parse", "--git-dir"])
        .env("LC_ALL", "C")
        .output()
        .context("can't run git")?;
    let error = String::from_utf8_lossy(&out.stderr);
    // Anything else, such as a repository owned by someone else, isn't ours to
    // paper over.
    ensure!(
        out.status.success() || error.contains("not a git repository"),
        "{}",
        error.trim_end()
    );
    Ok(out.status.success())
}

fn info(remote: &str) -> Result<()> {
    let info = open(remote, &urls(remote)?[0])?.info()?;
    show(&info);
    warn(&info);
    Ok(())
}

fn rotate(remote: &str, add: &[String], remove: &[String]) -> Result<()> {
    let urls = urls(remote)?;
    let info = open(remote, &urls[0])?.rotate(add, remove)?;
    println!("Everything on the server is now encrypted with a new key.\n");
    show(&info);
    match info.identity.is_file() {
        true => println!(
            "\nBACK UP the new identity file, and copy it to your other machines. Clones there\n\
             switch to the new key once they have it."
        ),
        false => println!(
            "\nClones on your other machines get it from there, and switch to the new key."
        ),
    }
    println!(
        "Where a clone says that the key has CHANGED, such as other people's, run this in it:\n  \
         git fit trust {}",
        info.fingerprint
    );
    if let Some(old) = &info.old_identity {
        println!(
            "\nThe old identity still opens copies made before now, but nothing pushed from\n\
             here on:\n  {old}"
        );
    }
    warn(&info);
    // Usually the same server by another route. We know the key is right.
    for url in &urls[1..] {
        let shown = without_password(url);
        match open(remote, url).and_then(|mut r| r.trust(&info.fingerprint)) {
            Ok(None) => {}
            Ok(Some(_)) => eprintln!(
                "fit: {remote} also goes to {shown}, a separate repository with a key of its own.\n\
                 fit: To roll that one too: git fit rotate fit::<its url>"
            ),
            Err(e) => eprintln!("fit: warning: {shown}: {e:#}"),
        }
    }
    Ok(())
}

fn trust(remote: &str, id: &str) -> Result<()> {
    let trust = |url: &str| {
        let mut opened = match remote.contains("::") && !in_repository()? {
            true => Remote::open(remote, url, None)?,
            false => open(remote, url)?,
        };
        opened.trust(id)
    };
    let mut accepted = false;
    let mut others = vec![];
    let mut failed = None;
    // One that doesn't work shouldn't keep the rest from working.
    for url in urls(remote)? {
        match trust(&url) {
            Ok(None) => accepted = true,
            Ok(Some(other)) => others.push(other),
            Err(e) => failed = Some(e.context(without_password(&url))),
        }
    }
    if let Some(e) = failed {
        return Err(e);
    }
    ensure!(
        accepted,
        "the key on the server has a different fingerprint: {}",
        others.join(", ")
    );
    println!("Accepted the new key.");
    Ok(())
}

fn warn(info: &Info) {
    for warning in &info.warnings {
        eprintln!("fit: warning: {warning}");
    }
}

fn show(info: &Info) {
    println!("identity:     {}", info.identity);
    if let Some(created) = &info.created {
        println!("created:      {created}");
    }
    println!("fingerprint:  {}", info.fingerprint);
    if info.others.is_empty() {
        println!("also open to: nobody else");
    }
    for access in &info.others {
        // Post-quantum keys are about 2000 characters long.
        let short: String = access.public_key.chars().take(32).collect();
        match &access.place {
            Some(place) => println!("also open to: {short}... ({place})"),
            None => println!("also open to: {short}..."),
        }
    }
}

/// Where a remote goes, without `fit::`. Fetching and pushing can use different
/// URLs, and what we remember about a server is kept by URL. The first is one to
/// push to.
fn urls(remote: &str) -> Result<Vec<String>> {
    let all = match remote.contains("::") {
        true => remote.to_owned(),
        false => {
            let push = git(&["remote", "get-url", "--push", "--all", "--", remote])?;
            push + "\n" + &git(&["remote", "get-url", "--all", "--", remote])?
        }
    };
    let mut urls: Vec<String> = vec![];
    for url in all.lines().filter_map(|u| u.strip_prefix("fit::")) {
        if !urls.iter().any(|u| u == url) {
            urls.push(url.to_owned());
        }
    }
    if urls.is_empty() {
        bail!("{remote} isn't an encrypted remote: its URL doesn't start with fit::");
    }
    Ok(urls)
}

fn open(remote: &str, url: &str) -> Result<Remote> {
    let git_dir = git(&["rev-parse", "--absolute-git-dir"])?;
    // Where git runs the helper from, so that relative URLs mean the same.
    let top = git(&["rev-parse", "--show-cdup"])?;
    if !top.is_empty() {
        std::env::set_current_dir(top)?;
    }
    let mut opened = Remote::open(remote, url, Some(git_dir.into()))?;
    opened.progress = stderr().is_terminal();
    opened.thorough = true;
    Ok(opened)
}

fn git(args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .args(args)
        .stderr(std::process::Stdio::inherit())
        .output()
        .context("can't run git")?;
    ensure!(out.status.success(), "git {} failed", args[0]);
    Ok(String::from_utf8(out.stdout)?.trim_end().to_owned())
}
