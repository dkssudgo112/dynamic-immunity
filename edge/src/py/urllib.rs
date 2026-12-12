//! `urllib.parse`: `unquote`, `unquote_plus`, `parse_qsl(..., keep_blank_values=True)` and `urlsplit`,
//! for `str` arguments and default encodings, as Python 3.14 has them.

use std::borrow::Cow;

use super::text;
use super::unicodedata::nfkc;

fn hex(byte: Option<&u8>) -> Option<u8> {
    byte.and_then(|&byte| (byte as char).to_digit(16)).map(|digit| digit as u8)
}

/// `unquote(text)`: `%xx` to the byte it names, the bytes then read as UTF-8 with U+FFFD for what is
/// not. A `%` without two hexadecimal digits after it stays.
///
/// Python decodes each run of ASCII characters by itself and leaves what is between the runs alone,
/// so the bytes of `%C3` and of a following `é` are never read as one sequence.
pub fn unquote(text: &str) -> Cow<'_, str> {
    let bytes = text.as_bytes();
    if !bytes.contains(&b'%') {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut decoded: Vec<u8> = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let start = at;
        while at < bytes.len() && bytes[at] < 0x80 {
            at += 1;
        }
        let run = &bytes[start..at];
        if run.contains(&b'%') {
            decoded.clear();
            let mut i = 0;
            while i < run.len() {
                if run[i] == b'%' {
                    if let (Some(high), Some(low)) = (hex(run.get(i + 1)), hex(run.get(i + 2))) {
                        decoded.push(high << 4 | low);
                        i += 3;
                        continue;
                    }
                }
                decoded.push(run[i]);
                i += 1;
            }
            out.push_str(&text::decode_utf8(&decoded));
        } else {
            out.push_str(&text[start..at]);
        }
        let start = at;
        while at < bytes.len() && bytes[at] >= 0x80 {
            at += 1;
        }
        out.push_str(&text[start..at]);
    }
    Cow::Owned(out)
}

/// `unquote_plus(text)`: `+` to a space, then `unquote`.
pub fn unquote_plus(text: &str) -> Cow<'_, str> {
    if !text.as_bytes().contains(&b'+') {
        return unquote(text);
    }
    Cow::Owned(unquote(&text.replace('+', " ")).into_owned())
}

/// `parse_qsl(query, keep_blank_values=True)`: the pairs between `&`, split at the first `=`, each side
/// through `unquote_plus`. An empty piece is skipped; a piece without `=` has an empty value.
pub fn parse_qsl(query: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    if query.is_empty() {
        return pairs;
    }
    for piece in query.split('&') {
        if piece.is_empty() {
            continue;
        }
        let (name, value) = piece.split_once('=').unwrap_or((piece, ""));
        pairs.push((unquote_plus(name).into_owned(), unquote_plus(value).into_owned()));
    }
    pairs
}

/// The `path` and the `query` of `urlsplit(url)`, or `None` where `urlsplit` raises `ValueError`.
///
/// Leading C0 controls and spaces are dropped, then every tab, carriage return and line feed. A scheme
/// is cut off, the network location runs from `//` to the first of `/?#`, and it is refused when its
/// brackets do not hold an IPv6 or IPvFuture address or when NFKC would turn one of its characters
/// into one of `/?#@:`.
pub fn urlsplit(url: &str) -> Option<(String, String)> {
    let url = url.trim_start_matches(|c: char| c <= ' ');
    let url: Cow<'_, str> = if url.contains(['\t', '\r', '\n']) {
        Cow::Owned(url.chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).collect())
    } else {
        Cow::Borrowed(url)
    };
    let mut rest: &str = &url;
    if let Some(colon) = rest.find(':') {
        let scheme = &rest.as_bytes()[..colon];
        let starts_with_letter = scheme.first().is_some_and(u8::is_ascii_alphabetic);
        if starts_with_letter && scheme.iter().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')) {
            rest = &rest[colon + 1..];
        }
    }
    let mut netloc = "";
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        netloc = &after[..end];
        rest = &after[end..];
        let (open, close) = (netloc.contains('['), netloc.contains(']'));
        if open != close || (open && !bracketed_netloc(netloc)) {
            return None;
        }
    }
    if let Some(hash) = rest.find('#') {
        rest = &rest[..hash];
    }
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    if !checked_netloc(netloc) {
        return None;
    }
    Some((path.to_string(), query.to_string()))
}

/// `_checknetloc`: false where it raises.
fn checked_netloc(netloc: &str) -> bool {
    if netloc.is_ascii() {
        return true;
    }
    let bare: String = netloc.chars().filter(|c| !matches!(c, '@' | ':' | '#' | '?')).collect();
    let folded = nfkc(&bare);
    folded == bare || !folded.contains(['/', '?', '#', '@', ':'])
}

/// `_check_bracketed_netloc`: false where it raises.
fn bracketed_netloc(netloc: &str) -> bool {
    let host_and_port = netloc.rsplit_once('@').map_or(netloc, |(_, after)| after);
    let host = match host_and_port.split_once('[') {
        Some((before, bracketed)) => {
            if !before.is_empty() {
                return false;
            }
            let (host, port) = bracketed.split_once(']').unwrap_or((bracketed, ""));
            if !port.is_empty() && !port.starts_with(':') {
                return false;
            }
            host
        }
        None => host_and_port.split_once(':').map_or(host_and_port, |(host, _)| host),
    };
    bracketed_host(host)
}

/// `_check_bracketed_host`: an IPvFuture address (`v` hex digits `.` anything) or an IPv6 address.
fn bracketed_host(host: &str) -> bool {
    match host.strip_prefix('v') {
        Some(rest) => {
            let digits = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
            let tail = rest[digits..].strip_prefix('.');
            digits > 0 && tail.is_some_and(|tail| !tail.is_empty() && !tail.contains('\n'))
        }
        None => ipv6(host),
    }
}

/// Whether `ipaddress.IPv6Address(text)` accepts the text. (An IPv4 address, which `ip_address` would
/// also accept, is refused in brackets, and cannot be taken for an IPv6 one: it has no colon.)
fn ipv6(text: &str) -> bool {
    if text.contains('/') {
        return false;
    }
    let address = match text.split_once('%') {
        Some((address, scope)) => {
            if scope.is_empty() || scope.contains('%') {
                return false;
            }
            address
        }
        None => text,
    };
    if address.is_empty() || text::len(address) > 45 {
        return false;
    }
    let mut parts: Vec<&str> = address.splitn(10, ':').collect();
    if parts.len() < 3 {
        return false;
    }
    if parts.last().is_some_and(|last| last.contains('.')) {
        if !parts.pop().is_some_and(ipv4) {
            return false;
        }
        parts.extend(["0", "0"]); // the address as two groups; any two valid ones do here
    }
    if parts.len() > 9 {
        return false;
    }
    let mut skipped = None;
    for (at, part) in parts.iter().enumerate().take(parts.len() - 1).skip(1) {
        if part.is_empty() {
            if skipped.is_some() {
                return false; // "::" twice
            }
            skipped = Some(at);
        }
    }
    let (first_empty, last_empty) = (parts[0].is_empty(), parts[parts.len() - 1].is_empty());
    let (high, low) = match skipped {
        Some(at) => {
            let (mut high, mut low) = (at, parts.len() - at - 1);
            if first_empty {
                high -= 1;
                if high != 0 {
                    return false; // a leading ":" that is not part of "::"
                }
            }
            if last_empty {
                low -= 1;
                if low != 0 {
                    return false;
                }
            }
            if high + low > 7 {
                return false;
            }
            (high, low)
        }
        None => {
            if parts.len() != 8 || first_empty || last_empty {
                return false;
            }
            (8, 0)
        }
    };
    let group = |part: &&str| !part.is_empty() && part.len() <= 4 && part.bytes().all(|byte| byte.is_ascii_hexdigit());
    parts[..high].iter().all(group) && parts[parts.len() - low..].iter().all(group)
}

/// Whether `ipaddress.IPv4Address(text)` accepts the text: four numbers up to 255 without leading zeros.
fn ipv4(text: &str) -> bool {
    let octets: Vec<&str> = text.split('.').collect();
    octets.len() == 4
        && octets.iter().all(|octet| {
            !octet.is_empty()
                && octet.len() <= 3
                && octet.bytes().all(|byte| byte.is_ascii_digit())
                && (*octet == "0" || !octet.starts_with('0'))
                && octet.parse::<u16>().is_ok_and(|value| value <= 255)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unquote_reads_percent_sequences_as_utf8() {
        assert_eq!(unquote("a%20b%2Fc%2fd"), "a b/c/d");
        assert_eq!(unquote("%ED%95%9C%EA%B8%80"), "한글");
        assert_eq!(unquote("100%"), "100%");
        assert_eq!(unquote("%4"), "%4");
        assert_eq!(unquote("%zz%4g%%41%"), "%zz%4g%A%");
        assert_eq!(unquote("%c0%af"), "\u{fffd}\u{fffd}");
        assert_eq!(unquote("%f0%9f%98"), "\u{fffd}");
        assert_eq!(unquote("%00"), "\0");
        assert_eq!(unquote("%C3é%A9"), "\u{fffd}é\u{fffd}"); // runs of ASCII are decoded apart
        assert_eq!(unquote("%C3%A9é%C3%A9"), "ééé");
        assert_eq!(unquote("%4é1"), "%4é1");
        assert_eq!(unquote("%2541"), "%41"); // one layer
        assert!(matches!(unquote("nothing to do"), Cow::Borrowed(_)));
        assert_eq!(unquote_plus("a+b%2Bc+%+"), "a b+c % ");
    }

    #[test]
    fn parse_qsl_keeps_blank_values() {
        let pairs = |query: &str| parse_qsl(query).into_iter().map(|(name, value)| format!("{name}={value}")).collect::<Vec<_>>();
        assert_eq!(pairs("a=1&b=2"), ["a=1", "b=2"]);
        assert_eq!(pairs("a&b=&=c&&d=1=2&"), ["a=", "b=", "=c", "d=1=2"]);
        assert_eq!(pairs("a+b=c%26d&%3D=%3d;x"), ["a b=c&d", "===;x"]);
        assert_eq!(pairs("a%"), ["a%="]);
        assert_eq!(pairs("="), ["="]);
        assert!(pairs("").is_empty() && pairs("&&&").is_empty());
    }

    fn split(url: &str) -> Option<(String, String)> {
        urlsplit(url)
    }

    fn parts(path: &str, query: &str) -> Option<(String, String)> {
        Some((path.to_string(), query.to_string()))
    }

    #[test]
    fn urlsplit_gives_path_and_query() {
        assert_eq!(split("http://example.test/a/b?c=d&e"), parts("/a/b", "c=d&e"));
        assert_eq!(split("HTTPS://example.test"), parts("", ""));
        assert_eq!(split("http://example.test?x"), parts("", "x"));
        assert_eq!(split("http://u:p@example.test:80/a?b?c#d?e"), parts("/a", "b?c"));
        assert_eq!(split("http:///a"), parts("/a", ""));
        assert_eq!(split("http://a\tb/c\r\nd?e\nf"), parts("/cd", "ef"));
        assert_eq!(split(" \x00\x1fhttp://a/b"), parts("/b", ""));
        assert_eq!(split("/a//b?c"), parts("/a//b", "c"));
        assert_eq!(split("//host/a"), parts("/a", ""));
        assert_eq!(split("a:b/c?d"), parts("b/c", "d"));
        assert_eq!(split("1a:b/c?d"), parts("1a:b/c", "d")); // a scheme starts with a letter
        assert_eq!(split("a_b:c"), parts("a_b:c", ""));
        assert_eq!(split("é:b"), parts("é:b", ""));
        assert_eq!(split(""), parts("", ""));
    }

    #[test]
    fn urlsplit_refuses_what_python_refuses() {
        for url in ["http://[", "http://]", "http://[::1", "http://a]b/", "http://[::1]x/", "http://x[::1]/", "http://[1.2.3.4]/",
            "http://[example]/", "http://[]/", "http://[::1]@example.test/", "http://[v1]/", "http://[v.x]/", "http://[vg.x]/",
            "http://[V1.x]/", "http://[::1%]/", "http://[::1%a%b]/", "http://[:::1]/", "http://[1::2::3]/", "http://[12345::]/",
            "http://[1:2:3:4:5:6:7]/", "http://[1:2:3:4:5:6:7:8:9]/", "http://[::1.2.3]/", "http://[::1.2.3.256]/",
            "http://[::01.2.3.4]/", "http://[:1:2:3:4:5:6:7]/", "http://[1:2:3:4:5:6:7:]/", "http://[1:2:3:4:5:6:7::8]/",
            "http://[::g]/", "http://[x]@1.2.3.4/", "http://[x]@::1/", "http://ex\u{ff0f}ample.test/", "http://a\u{2100}b/",
            "http://\u{ff1a}/", "http://a\u{ff03}/", "http://\u{fe6b}/", "http://a\u{2100}b@c:d/x"] {
            assert_eq!(split(url), None, "{url}");
        }
        for url in ["http://[::1]/", "http://[::]/", "http://[::1]:80/", "http://u@[::1]:80/", "http://[1:2:3:4:5:6:7:8]/",
            "http://[1::8]/", "http://[::ffff:1.2.3.4]/", "http://[1:2:3:4:5:6:1.2.3.4]/", "http://[fe80::1%eth0]/",
            "http://[v1.x]/", "http://[vAf09.:]/", "http://[::1]:/", "http://[x]@v1.y/", "http://[a]@vabc.def/",
            "http://[::1]@[::2]/", "http://[::1][::2]@[::3]/", "http://exämple.test/", "http://\u{ff41}.test/",
            "http://[1::]/", "http://[::1:2:3:4:5:6:7]/", "http://[1:2:3:4:5:6:7::]/", "http://[0:0:0:0:0:0:0:0]/"] {
            assert_eq!(split(url), parts("/", ""), "{url}");
        }
    }
}
