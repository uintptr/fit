//! Showing and storing URLs.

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
}
