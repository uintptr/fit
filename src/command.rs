//! Commands from the settings, such as a password manager's.

use crate::git::REPO_ENV;
use anyhow::{Context, Result, ensure};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

/// Runs a command the way git runs those in its settings: in a shell, with any
/// argument added at the end. It gets the input on stdin, and can ask the user
/// things on the terminal. Returns what it printed.
///
/// Errors only name the setting. The command may have a token in it.
pub fn run(
    setting: &str,
    command: &str,
    argument: Option<&str>,
    input: Option<&str>,
) -> Result<Zeroizing<String>> {
    let mut shell = Command::new("sh");
    // It may use git itself, for something other than this repository.
    for var in REPO_ENV {
        shell.env_remove(var);
    }
    let mut child = shell
        // The setting's name is for the shell's own errors.
        .args(["-c", &format!("{command} \"$@\""), setting])
        .args(argument)
        .stdin(match input {
            Some(_) => Stdio::piped(),
            None => Stdio::null(),
        })
        // Ours is for talking to git.
        .stdout(Stdio::piped())
        .spawn()
        .context("can't run sh")?;
    if let (Some(mut stdin), Some(input)) = (child.stdin.take(), input) {
        // Ignoring errors: if it quit early, its status says why.
        stdin.write_all(input.as_bytes()).ok();
    }
    let mut out = Zeroizing::new(String::new());
    let read = child.stdout.take().expect("piped").read_to_string(&mut out);
    let status = child.wait()?;
    ensure!(status.success(), "{setting} failed ({status})");
    read.with_context(|| format!("can't use what {setting} printed"))?;
    Ok(out)
}
