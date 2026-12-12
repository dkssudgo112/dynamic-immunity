//! `posixpath.normpath` for `str`.

/// `posixpath.normpath(path)`: empty and `.` segments dropped, `..` taking the segment before it, and
/// nothing rising above the root of an absolute path. Exactly two leading slashes are kept, as POSIX
/// allows them a meaning of their own; any other number of them is one.
pub fn normpath(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let slashes = if !path.starts_with('/') {
        0
    } else if path.starts_with("//") && !path.starts_with("///") {
        2
    } else {
        1
    };
    let mut kept: Vec<&str> = Vec::new();
    for segment in path[slashes..].split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment != ".." || (slashes == 0 && kept.is_empty()) || kept.last() == Some(&"..") {
            kept.push(segment);
        } else {
            kept.pop();
        }
    }
    let mut out = String::with_capacity(path.len());
    out.push_str(&path[..slashes]);
    for (at, segment) in kept.iter().enumerate() {
        if at > 0 {
            out.push('/');
        }
        out.push_str(segment);
    }
    if out.is_empty() {
        out.push('.');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::normpath;

    #[test]
    fn normpath_is_pythons() {
        for (path, expected) in [
            ("", "."), (".", "."), ("/", "/"), ("//", "//"), ("///", "/"), ("////a", "/a"), ("//a//b", "//a/b"),
            ("/a/b/../c", "/a/c"), ("/a/./b/", "/a/b"), ("/..", "/"), ("/../..", "/"), ("/../a", "/a"), ("/a/../../b", "/b"),
            ("a/../..", ".."), ("../a/..", ".."), ("../../a", "../../a"), ("a/..", "."), ("./a", "a"), ("a//b/", "a/b"),
            ("/a/...", "/a/..."), ("/a/.../..", "/a"), ("/.a/..b/", "/.a/..b"), ("/a\0/../b", "/b"), ("/..\0/x", "/..\0/x"),
            ("//..", "//"), ("/a/b/../../..", "/"), ("/ /../.", "/"),
        ] {
            assert_eq!(normpath(path), expected, "{path:?}");
        }
    }
}
