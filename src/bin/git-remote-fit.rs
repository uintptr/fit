//! `git-remote-fit`: git runs this for remotes whose URL starts with `fit::`.
//! See gitremote-helpers(7) for the protocol on stdin and stdout.

use anyhow::{Context, Result, bail};
use fit::git::{Oid, current_git_dir};
use fit::remote::{Push, Remote};
use std::io::{self, BufRead, Write};

fn main() {
    if let Err(e) = run() {
        eprintln!("fit: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let [_, name, url] = &args[..] else {
        bail!("git runs this for you: use fit::<url> as a remote, as in\n  git clone fit::<url>");
    };
    let mut remote = Remote::open(name, url, current_git_dir())?;
    let mut out = io::stdout().lock();
    // Bytes, not text, because ref names can be anything.
    let mut lines = io::stdin().lock().split(b'\n');

    while let Some(line) = lines.next().transpose()? {
        let (command, rest) = split(&line, b' ').unwrap_or((&line, b""));
        match command {
            b"" => break,
            b"capabilities" => out.write_all(b"fetch\npush\noption\n\n")?,
            b"option" => {
                let known = set_option(&mut remote, rest);
                writeln!(out, "{}", if known { "ok" } else { "unsupported" })?;
            }
            b"list" => {
                for r in remote.list(rest == b"for-push")? {
                    out.write_all(&r)?;
                    writeln!(out)?;
                }
                writeln!(out)?;
            }
            b"fetch" => {
                let mut wants = vec![];
                for l in batch(&line, &mut lines)? {
                    let mut fields = l.split(|&b| b == b' ').skip(1);
                    wants.push(Oid::parse(fields.next().context("bad fetch command")?)?);
                }
                remote.fetch(&wants)?;
                writeln!(out)?;
            }
            b"push" => {
                let mut pushes = vec![];
                for l in batch(&line, &mut lines)? {
                    let spec = l.strip_prefix(b"push ").context("bad push command")?;
                    let (force, spec) = match spec.strip_prefix(b"+") {
                        Some(spec) => (true, spec),
                        None => (false, spec),
                    };
                    let (src, dst) = split(spec, b':').context("bad push command")?;
                    let (src, dst) = (src.to_vec(), dst.to_vec());
                    pushes.push(Push { src, dst, force });
                }
                for (dst, error) in remote.push(&pushes)? {
                    match error {
                        None => out.write_all(&[b"ok ", &dst[..]].concat())?,
                        Some(why) => {
                            out.write_all(&[b"error ", &dst[..], b" ", why.as_bytes()].concat())?;
                        }
                    }
                    writeln!(out)?;
                }
                writeln!(out)?;
            }
            other => bail!("unknown command {:?}", String::from_utf8_lossy(other)),
        }
        out.flush()?;
    }
    Ok(())
}

fn split(text: &[u8], at: u8) -> Option<(&[u8], &[u8])> {
    let i = text.iter().position(|&b| b == at)?;
    Some((&text[..i], &text[i + 1..]))
}

/// The rest of a batch: every line up to the next blank one.
fn batch(
    first: &[u8],
    lines: &mut impl Iterator<Item = io::Result<Vec<u8>>>,
) -> Result<Vec<Vec<u8>>> {
    let mut all = vec![first.to_vec()];
    for line in lines {
        let line = line?;
        if line.is_empty() {
            break;
        }
        all.push(line);
    }
    Ok(all)
}

fn set_option(remote: &mut Remote, option: &[u8]) -> bool {
    let (name, value) = split(option, b' ').unwrap_or((option, b""));
    match name {
        b"verbosity" => remote.quiet = matches!(value, b"0") || value.starts_with(b"-"),
        b"progress" => remote.progress = value == b"true",
        b"followtags" => remote.follow_tags = value == b"true",
        b"dry-run" => remote.dry_run = value == b"true",
        b"cas" => {
            let value = unquote(value);
            let Some(colon) = value.iter().rposition(|&b| b == b':') else {
                return false;
            };
            let expected = value[colon + 1..].to_vec();
            remote.leases.insert(value[..colon].to_vec(), expected);
        }
        _ => return false,
    }
    true
}

/// Undoes git's C-style quoting, which it uses for values with unusual
/// characters.
fn unquote(value: &[u8]) -> Vec<u8> {
    let inner = value
        .strip_prefix(b"\"")
        .and_then(|v| v.strip_suffix(b"\""));
    let Some(mut rest) = inner else {
        return value.to_vec();
    };
    let mut out = vec![];
    while let Some((&b, after)) = rest.split_first() {
        rest = after;
        if b != b'\\' {
            out.push(b);
            continue;
        }
        let octal = rest
            .get(..3)
            .filter(|d| d.iter().all(|b| (b'0'..=b'7').contains(b)));
        if let Some(digits) = octal {
            let value = digits.iter().fold(0u32, |n, d| n * 8 + u32::from(d - b'0'));
            out.push(value as u8);
            rest = &rest[3..];
        } else if let Some((&escaped, after)) = rest.split_first() {
            out.push(match escaped {
                b'a' => 7,
                b'b' => 8,
                b't' => b'\t',
                b'n' => b'\n',
                b'v' => 11,
                b'f' => 12,
                b'r' => b'\r',
                other => other,
            });
            rest = after;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unquoting() {
        assert_eq!(unquote(b"plain:1"), b"plain:1");
        assert_eq!(
            unquote(br#""caf\303\251\"\\\t:1""#),
            "café\"\\\t:1".as_bytes()
        );
    }
}
