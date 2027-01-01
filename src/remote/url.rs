//! Showing and storing URLs.

use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

/// What to call a repository's files: the last part of its URL.
pub fn file_name(url: &str) -> String {
    let url = url.trim_end_matches('/');
    let last = url.rsplit(['/', ':']).next().unwrap_or_default();
    let last = last.strip_suffix(".git").unwrap_or(last);
    let name: String = last
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c))
        .collect();
    match name.trim_start_matches('.') {
        "" => "repository".to_owned(),
        name => name.to_owned(),
    }
}

/// URLs can have a user name and a password or token in them. Leaves out all of
/// that, for showing to people.
pub fn without_password(url: &str) -> String {
    let url: String = url.chars().filter(|c| !c.is_control()).collect();
    let Some((scheme, rest)) = url.split_once("://") else {
        return url;
    };
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host = host.rsplit('@').next().unwrap_or(host);
    let path = path.split('?').next().unwrap_or(path);
    format!("{scheme}://{host}{path}")
}

/// Tells server repositories apart: URLs that could lead to different ones get
/// different names. Passwords make no difference, and nothing that may be secret
/// is in there.
pub fn unique_name(url: &str) -> String {
    let shown = without_password(url);
    let mut exact = url.to_owned();
    if let Some((scheme, rest)) = url.split_once("://") {
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        if let Some((login, host)) = host.rsplit_once('@') {
            let user = login.split(':').next().unwrap_or(login);
            exact = format!("{scheme}://{user}@{host}{path}");
            // For others, such as https, it can be a token.
            let is_ssh = ["ssh", "git+ssh", "ssh+git"].contains(&scheme);
            let rest = format!("{scheme}://{host}{path}");
            if is_ssh && rest == shown && !user.contains(char::is_control) {
                return exact;
            }
        }
    }
    if exact == shown {
        return shown;
    }
    let hash = HEXLOWER.encode(&Sha256::digest(exact)[..8]);
    format!("{shown}#{hash}")
}

/// Whether git takes this for a path, rather than `host:path` or a real URL.
pub fn is_local(url: &str) -> bool {
    match url.split_once(':') {
        Some((before, _)) => before.contains('/'),
        None => true,
    }
}

/// As a value in a git config file.
pub fn quoted(value: &str) -> String {
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
    format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_from_urls() {
        for (url, name, shown) in [
            ("git@h.com:me/a.b.git", "a.b", "git@h.com:me/a.b.git"),
            ("https://me:tok@h.com/x/y", "y", "https://h.com/x/y"),
            (
                "https://t@h.com/x/y.git/?t=s",
                "y",
                "https://h.com/x/y.git/",
            ),
            ("fit::https://me:tok@h.com/x", "x", "fit::https://h.com/x"),
            ("host:repo", "repo", "host:repo"),
            ("/srv/é/", "repository", "/srv/é/"),
            ("..", "repository", ".."),
        ] {
            assert_eq!(without_password(url), shown);
            assert_eq!(file_name(shown), name);
        }
    }

    #[test]
    fn unique_names() {
        for url in [
            "git@h.com:me/a.git",
            "https://h.com/x",
            "/srv/a b",
            "ssh://git@h.com/x",
        ] {
            assert_eq!(unique_name(url), url);
        }
        assert_eq!(unique_name("ssh://me:pw@h.com/x"), "ssh://me@h.com/x");
        let all = [
            "https://h.com/x",
            "https://tok@h.com/x",
            "https://me@h.com/x",
            "https://h.com/x?repo=1",
            "https://h.com/x?repo=2",
            "https://me@h.com/x?repo=2",
            "ssh://h.com/x",
            "ssh://me@h.com/x",
            "ssh://you@h.com/x",
            "ssh://you@h.com/x?repo=1",
            "ssh://you@h.com/x\n",
            "ssh://you\n@h.com/x",
            "h.com:x",
            "me@h.com:x",
            "/h.com/x",
            "/h.com/x\n",
        ];
        let names: std::collections::BTreeSet<_> = all.iter().map(|u| unique_name(u)).collect();
        assert_eq!(names.len(), all.len(), "{names:?}");
        for name in &names {
            assert!(!name.contains("tok") && !name.contains('\n'), "{name}");
            assert!(!name.contains("repo="), "{name}");
        }
        // A new password is no new repository.
        let [a, b] = ["old", "new"].map(|pw| unique_name(&format!("https://me:{pw}@h.com/x")));
        assert_eq!(a, b);
        assert_eq!(a, unique_name("https://me@h.com/x"));
    }

    #[test]
    fn local_paths() {
        for url in ["/a", "../a", "a", "./a:b", "/a/b:c"] {
            assert!(is_local(url), "{url}");
        }
        for url in [
            "h:a",
            "git@h.com:me/a",
            "https://h/a",
            "file:///a",
            "ext::a",
        ] {
            assert!(!is_local(url), "{url}");
        }
    }
}
