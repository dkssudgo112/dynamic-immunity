//! Reading a request exactly as the engine reads it, or not at all.
//!
//! The engine decodes percent-encoding and HTML entities in several rounds, folds Unicode, removes
//! SQL comments and resolves dot segments before any rule sees a request. None of that is done
//! here. `read` recognises the requests for which every one of those steps changes nothing, and
//! for those the engine's reading is the text itself, in lower case, with runs of spaces collapsed.
//! Any other request is "not plain", and the engine is asked.
//!
//! The reference is `events.http_event` and `normalize.py`. Each refusal below names the step of
//! theirs that would have done something.

use std::collections::HashSet;

const MAX_TARGET: usize = 8192;
const MAX_HEADER_VALUE: usize = 2048;
const MAX_PARAMETERS: usize = 200;
const MAX_NAME: usize = 128;
const MAX_VALUE: usize = 200;
/// Python's `http.server` answers 431 from the hundredth header line on, and the front proxy adds
/// three of its own to the ones counted here.
const MAX_HEADERS: usize = 96;

/// Headers the engine drops before it builds its view (`PASS_THROUGH` in `adapters/authz.py`).
const PASS_THROUGH: [&str; 10] = [
    "x-original-uri",
    "x-original-method",
    "x-real-ip",
    "x-forwarded-uri",
    "x-forwarded-method",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "content-length",
    "x-immunity-rate",
];
/// The three that make a request a check request. They reach `read` as `method`, `target` and
/// `ip`, so one of them among the headers is a second one.
const CHECK_HEADERS: [&str; 3] = ["x-original-uri", "x-original-method", "x-real-ip"];

pub fn is_pass_through(name: &[u8]) -> bool {
    PASS_THROUGH.iter().any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
}

/// A check request: what the front proxy says about the client's request.
pub struct Request<'a> {
    /// `X-Original-Method`, `X-Original-URI` and `X-Real-IP`, as sent.
    pub method: &'a [u8],
    pub target: &'a [u8],
    pub ip: &'a [u8],
    /// Every other header line, in order, as Python's `email` parser would hand it to the engine.
    pub headers: Vec<(&'a [u8], &'a [u8])>,
    /// The head had a line that is not `name: value`. Python's parser stops reading headers there,
    /// or joins the line to the one before.
    pub irregular: bool,
}

/// What the parts of the policy file say about reading a request.
pub struct Reading {
    /// Names `html.unescape` replaces after `&` without a closing `;`.
    pub legacy_entities: HashSet<String>,
    pub longest_entity: usize,
    pub secret_headers: Vec<String>,
    pub secret_params: Vec<String>,
}

impl Reading {
    pub fn new(legacy_entities: Vec<String>, secret_headers: Vec<String>, secret_params: Vec<String>) -> Reading {
        let longest_entity = legacy_entities.iter().map(String::len).max().unwrap_or(0);
        Reading { legacy_entities: legacy_entities.into_iter().collect(), longest_entity, secret_headers, secret_params }
    }

    pub fn is_secret_header(&self, name: &str) -> bool {
        self.secret_headers.iter().any(|secret| name.eq_ignore_ascii_case(secret))
    }

    /// Would `html.unescape` change this text? Every `&` is looked at by itself, which refuses a
    /// little more than Python's left-to-right scan would replace.
    fn has_reference(&self, text: &str) -> bool {
        let bytes = text.as_bytes();
        for (at, _) in bytes.iter().enumerate().filter(|(_, b)| **b == b'&') {
            let rest = &bytes[at + 1..];
            if rest.first() == Some(&b'#') {
                return true;
            }
            let run = rest.iter().take(32).take_while(|b| !b"\t\n\x0c <&#;".contains(b)).count();
            if run == 0 {
                continue;
            }
            // Any name with a `;` after it is taken for a reference, real or not.
            if rest.get(run) == Some(&b';') {
                return true;
            }
            // Python tries the whole run, then every shorter start of it down to two characters.
            let longest = run.min(self.longest_entity);
            let known = |length: usize| {
                text.get(at + 1..at + 1 + length).is_some_and(|name| self.legacy_entities.contains(name))
            };
            if known(run) || (2..=longest).any(known) {
                return true;
            }
        }
        false
    }
}

/// The engine's view of a plain request: the fields of `http_event(...).view` the edge knows.
pub struct View<'a> {
    pub method: String,
    /// `path` and `path_clean`: for a plain request they are the same.
    pub path: String,
    pub path_template: String,
    pub route: String,
    pub query: String,
    pub target: String,
    pub param_names: Vec<String>,
    pub args: Vec<String>,
    /// `args` and what rules about it see besides (`events.more`).
    pub seen_args: Vec<String>,
    pub ua: String,
    pub host: &'a str,
    pub content_type: String,
    pub ip: &'a str,
    /// As sent, without the ones the engine drops.
    pub headers: Vec<(&'a str, &'a str)>,
    /// The part of the target after the first `?`, as sent. Not a field: decoy credentials are
    /// looked for in it.
    pub raw_query: &'a str,
}

impl View<'_> {
    /// The value of a header, by its name in lower case.
    pub fn header(&self, lower_name: &str) -> Option<&str> {
        self.headers.iter().find(|(name, _)| name.eq_ignore_ascii_case(lower_name)).map(|(_, value)| *value)
    }

    /// `decoys.normalize_path(path_clean)`: what a decoy path is compared with.
    pub fn decoy_key(&self) -> &str {
        match self.path.trim_end_matches('/') {
            "" => "/",
            trimmed => trimmed,
        }
    }
}

fn printable(text: &[u8], lowest: u8) -> bool {
    text.iter().all(|b| (lowest..=0x7e).contains(b))
}

/// A header value the engine reads as it was sent.
fn header_value(value: &[u8]) -> Result<&str, &'static str> {
    if value.len() > MAX_HEADER_VALUE {
        return Err("header value too long");
    }
    if !printable(value, 0x20) {
        return Err("header value byte");
    }
    if value.last() == Some(&b' ') {
        return Err("header value ends in a space");
    }
    std::str::from_utf8(value).map_err(|_| "header value byte")
}

/// `norm_text` on text that needs no decoding: runs of spaces become one, leading and trailing
/// spaces go, lower case.
fn collapse_lower(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for word in text.split(' ').filter(|word| !word.is_empty()) {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out.make_ascii_lowercase();
    out
}

/// `normalize.path_template` on a lower-case ASCII path.
fn path_template(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for (index, segment) in path.split('/').enumerate() {
        if index > 0 {
            out.push('/');
        }
        if !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit()) {
            out.push_str("{n}");
        } else if is_identifier(segment.as_bytes()) {
            out.push_str("{id}");
        } else {
            out.push_str(segment);
        }
    }
    out
}

/// Eight or more of `0-9a-f`, or a UUID written in lower case.
fn is_identifier(segment: &[u8]) -> bool {
    let hex = |b: &u8| b.is_ascii_digit() || (b'a'..=b'f').contains(b);
    if segment.len() >= 8 && segment.iter().all(hex) {
        return true;
    }
    segment.len() == 36
        && segment.iter().enumerate().all(|(at, b)| if [8, 13, 18, 23].contains(&at) { *b == b'-' } else { hex(b) })
}

fn contains_any(text: &str, needles: &[String]) -> bool {
    needles.iter().any(|needle| text.contains(needle.as_str()))
}

/// The engine's view of the request, or the reason the edge will not say what it is.
pub fn read<'a>(request: &Request<'a>, reading: &Reading) -> Result<View<'a>, &'static str> {
    // ── the target ────────────────────────────────────────
    let target = request.target;
    if target.len() > MAX_TARGET {
        return Err("target too long");
    }
    if target.first() != Some(&b'/') {
        return Err("target does not start with /");
    }
    if !printable(target, 0x21) {
        return Err("target byte");
    }
    for (byte, why) in [(b'%', "percent"), (b'\\', "backslash"), (b'#', "fragment")] {
        if target.contains(&byte) {
            return Err(why);
        }
    }
    let target = std::str::from_utf8(target).map_err(|_| "target byte")?;
    let (raw_path, raw_query) = target.split_once('?').unwrap_or((target, ""));
    if raw_path.contains("//") {
        return Err("double slash");
    }
    if raw_path.contains(';') {
        return Err("path parameter");
    }
    if raw_path.split('/').any(|segment| segment == "." || segment == "..") {
        return Err("dot segment");
    }
    if reading.has_reference(raw_path) {
        return Err("entity in path");
    }
    // The engine decodes the target as a whole to look for a null byte, and `&percnt;00` at the
    // start of the query is one: no `&` is left of it once the query is taken apart.
    if reading.has_reference(target) {
        return Err("entity in target");
    }

    // ── the headers ───────────────────────────────────────
    if request.irregular {
        return Err("header line");
    }
    if request.headers.len() > MAX_HEADERS {
        return Err("too many headers");
    }
    let method = header_value(request.method).map_err(|_| "method")?;
    let ip = header_value(request.ip).map_err(|_| "address")?;
    if method.is_empty() || ip.is_empty() {
        return Err("empty method or address");
    }
    let mut headers: Vec<(&str, &str)> = Vec::with_capacity(request.headers.len());
    let (mut ua, mut host, mut content_type) = ("", "", "");
    for (index, (name, value)) in request.headers.iter().enumerate() {
        // Python's parser takes a line for a header only if its name is made of these.
        if name.is_empty() || !printable(name, 0x21) || name.contains(&b':') {
            return Err("header name");
        }
        let name = std::str::from_utf8(name).map_err(|_| "header name")?;
        let value = header_value(value)?;
        // The engine is given one value for a name: the lines of a header that comes more than once,
        // in the same letters or in others, joined (`adapters.common.combined`). "User-Agent:
        // sqlmap/1.8" and then "User-Agent: Mozilla/5.0" is `sqlmap/1.8, mozilla/5.0` to it. Any one
        // line is another request than the one the engine judges, so such a request is not plain.
        let repeated = CHECK_HEADERS.iter().any(|check| name.eq_ignore_ascii_case(check))
            || request.headers[..index].iter().any(|(earlier, _)| earlier.eq_ignore_ascii_case(name.as_bytes()));
        if repeated {
            return Err("header twice");
        }
        if name.eq_ignore_ascii_case("x-forwarded-host") {
            return Err("x-forwarded-host");
        }
        if name.eq_ignore_ascii_case("x-immunity-rate") {
            return Err("x-immunity-rate");
        }
        if is_pass_through(name.as_bytes()) {
            continue;
        }
        if name.eq_ignore_ascii_case("user-agent") {
            ua = value;
        } else if name.eq_ignore_ascii_case("host") {
            host = value;
        } else if name.eq_ignore_ascii_case("content-type") {
            content_type = value;
        }
        headers.push((name, value));
    }
    // The User-Agent is the one header the engine decodes.
    if ua.contains('%') {
        return Err("percent in user-agent");
    }
    if reading.has_reference(ua) {
        return Err("entity in user-agent");
    }
    if ua.contains("/*") {
        return Err("comment in user-agent");
    }

    // ── the query ─────────────────────────────────────────
    // `urllib.parse.parse_qsl(query, keep_blank_values=True)` without anything to decode, and
    // from its pairs what `_redact_query`, `request_args` and `param_names` make.
    let mut rewritten = String::with_capacity(raw_query.len() + 16);
    let mut param_names: Vec<String> = Vec::new();
    let mut args: Vec<String> = Vec::new();
    for (index, piece) in raw_query.split('&').filter(|piece| !piece.is_empty()).enumerate() {
        if index >= MAX_PARAMETERS {
            return Err("too many parameters");
        }
        let (name, value) = piece.split_once('=').unwrap_or((piece, ""));
        if name.len() > MAX_NAME {
            return Err("parameter name too long");
        }
        if value.len() > MAX_VALUE {
            return Err("parameter value too long");
        }
        // The engine takes an index off the end of a name: `ids[]`, `ids[2]`.
        if name.contains('[') {
            return Err("bracket in parameter name");
        }
        let name = name.replace('+', " ");
        let value = value.replace('+', " ");
        let lower_name = name.to_ascii_lowercase();
        let key = collapse_lower(&name);
        // The engine judges the value of a parameter that is named like a credential and keeps
        // something else in its place (`_kept` in the view). A view here has one form only, so such
        // a request is the engine's. It looks at the name twice, once in each spelling.
        if contains_any(&lower_name, &reading.secret_params) || contains_any(&key, &reading.secret_params) {
            return Err("parameter named like a credential");
        }
        if index > 0 {
            rewritten.push('&');
        }
        rewritten.push_str(&name);
        rewritten.push('=');
        rewritten.push_str(&value);
        if !key.is_empty() {
            args.push(format!("{key}={}", collapse_lower(&value)));
        }
        param_names.push(lower_name);
    }
    // The text the engine decodes for `query`. The check on the whole target has found any
    // reference this one can find; it is made on the engine's own text all the same.
    if reading.has_reference(&rewritten) {
        return Err("entity in query");
    }
    if rewritten.contains("/*") {
        return Err("comment in query");
    }
    param_names.sort_unstable();
    param_names.dedup();
    args.sort_unstable();
    args.dedup();
    let mut seen_args = args.clone();
    seen_args.extend(crate::reader::more(&args, ""));

    // ── the fields ────────────────────────────────────────
    let path = raw_path.to_ascii_lowercase();
    let query = collapse_lower(&rewritten);
    let target = if query.is_empty() { path.clone() } else { format!("{path}?{query}") };
    let route = path_template(match path.trim_end_matches('/') {
        "" => "/",
        trimmed => trimmed,
    });
    Ok(View {
        method: method.to_ascii_uppercase(),
        path_template: path_template(&path),
        route,
        path,
        query,
        target,
        param_names,
        args,
        seen_args,
        ua: collapse_lower(ua),
        host,
        content_type: content_type.to_ascii_lowercase(),
        ip,
        headers,
        raw_query,
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn reading() -> Reading {
        let names = ["AMP", "COPY", "GT", "LT", "amp", "copy", "gt", "lt", "not", "para", "reg", "sect", "times", "frac12"];
        Reading::new(
            names.iter().map(|name| name.to_string()).collect(),
            vec!["authorization".to_string(), "cookie".to_string()],
            vec!["password".to_string(), "token".to_string(), "api_key".to_string()],
        )
    }

    fn request<'a>(method: &'a str, target: &'a str, headers: &[(&'a str, &'a str)]) -> Request<'a> {
        Request {
            method: method.as_bytes(),
            target: target.as_bytes(),
            ip: b"203.0.113.7",
            headers: headers.iter().map(|(name, value)| (name.as_bytes(), value.as_bytes())).collect(),
            irregular: false,
        }
    }

    /// Read a request that must be plain and hand its view to `then`.
    pub fn view_of<T>(method: &str, target: &str, headers: &[(&str, &str)], then: impl FnOnce(&View) -> T) -> T {
        let request = request(method, target, headers);
        match read(&request, &reading()) {
            Ok(view) => then(&view),
            Err(why) => panic!("{target} is not plain: {why}"),
        }
    }

    fn why_not(target: &str, headers: &[(&str, &str)]) -> Option<&'static str> {
        read(&request("GET", target, headers), &reading()).err()
    }

    #[test]
    fn ordinary_requests_are_plain() {
        for target in [
            "/",
            "/index.html",
            "/products/42?tab=reviews",
            "/search?q=red+shoes&page=2",
            "/a/b/c/",
            "/a?b",
            "/a?=",
            "/a?&&x=1&&",
            "/files/report.final.v2.pdf",
            "/a...b/...",
            "/a?x=1;y=2",
            "/a?b=c=d&e=f?g",
            "/a&b",
            "/a?b=1&&c=2",
            "/~user/a+b/(1)/*",
            "/a?q='\"<>*|^`{}",
        ] {
            assert_eq!(why_not(target, &[("Host", "shop.example")]), None, "{target}");
        }
    }

    #[test]
    fn targets_the_engine_would_rewrite_are_not_plain() {
        let long = format!("/{}", "a".repeat(MAX_TARGET));
        for (target, why) in [
            ("", "target does not start with /"),
            ("a/b", "target does not start with /"),
            ("http://shop.example/a", "target does not start with /"),
            (long.as_str(), "target too long"),
            ("/a b", "target byte"),
            ("/a\tb", "target byte"),
            ("/a\u{7f}", "target byte"),
            ("/caf\u{e9}", "target byte"),
            ("/a%2fb", "percent"),
            ("/a?b=%27", "percent"),
            ("/a\\b", "backslash"),
            ("/a#b", "fragment"),
            ("//a", "double slash"),
            ("/a//b", "double slash"),
            ("/a;v=1/b", "path parameter"),
            ("/a/./b", "dot segment"),
            ("/a/..", "dot segment"),
            ("/../a", "dot segment"),
            ("/.", "dot segment"),
            ("/a&ampb", "entity in path"),
            ("/a&copy", "entity in path"),
            ("/a&times/b", "entity in path"),
            // Checked earlier than entities: no `&#` and no `&name;` gets as far as that.
            ("/a&#x41", "fragment"),
            ("/a&amp;b", "path parameter"),
        ] {
            assert_eq!(why_not(target, &[]), Some(why), "{target:?}");
        }
        // Dots and slashes in the query are the query's own business.
        assert_eq!(why_not("/a?b=../..//c;d", &[]), None);
    }

    #[test]
    fn entities_as_html_unescape_finds_them() {
        let reading = reading();
        for text in ["&amp;", "&amp", "&ampx", "a&copy=1", "&#38;", "&#", "&nosuch;", "&x;", "&notit", "&frac12", "a&para"] {
            assert!(reading.has_reference(text), "{text}");
        }
        for text in ["", "a", "&", "a&b", "&&", "& amp;", "&a mp;", "&;", "&<amp;", "&xamp", "&Amp", "&no", "a&b=1&c=2", "&am"] {
            assert!(!reading.has_reference(text), "{text}");
        }
        // The run after `&` is at most 32 characters, and a `;` only counts right behind it.
        assert!(reading.has_reference(&format!("&{};", "x".repeat(32))));
        assert!(!reading.has_reference(&format!("&{};", "x".repeat(33))));
    }

    #[test]
    fn queries_the_engine_would_rewrite_are_not_plain() {
        let many = format!("/a?{}", "x=1&".repeat(MAX_PARAMETERS + 1));
        let most = format!("/a?{}", "x=1&".repeat(MAX_PARAMETERS));
        let long_name = format!("/a?{}=1", "n".repeat(MAX_NAME + 1));
        let long_value = format!("/a?n={}", "v".repeat(MAX_VALUE + 1));
        let longest = format!("/a?{}={}", "n".repeat(MAX_NAME), "v".repeat(MAX_VALUE));
        for (target, why) in [
            (many.as_str(), Some("too many parameters")),
            (most.as_str(), None),
            (long_name.as_str(), Some("parameter name too long")),
            (long_value.as_str(), Some("parameter value too long")),
            (longest.as_str(), None),
            ("/a?ids[]=1", Some("bracket in parameter name")),
            ("/a?ids[2]=1", Some("bracket in parameter name")),
            ("/a?x=[1]", None),
            ("/a?x=1&copy=2", Some("entity in target")),
            ("/a?x=1&lt", Some("entity in target")),
            ("/a?x=1&&gt=2", Some("entity in target")),
            ("/a?x=1&y=2;", Some("entity in target")),
            ("/a?x=1&param=2", Some("entity in target")),
            ("/a?x=1&+amp=2", None),
            // Entities the query loses its `&` for when it is taken apart, and the target as a whole keeps.
            ("/a?&percnt;00", Some("entity in target")),
            ("/a?&&percnt;00=1", Some("entity in target")),
            ("/a?&amp=1", Some("entity in target")),
            ("/a?&x=1", None),
            ("/a&?x=1", None),
            // Not one to Python, but anything with a `;` behind it is taken for one here.
            ("/a&?amp;", Some("entity in target")),
            ("/a?x=/*&y=*/", Some("comment in query")),
            ("/a?x=1/**/or", Some("comment in query")),
            ("/a?x=*/1/+*", None),
            // A parameter that is named like a credential is the engine's: it judges the value and
            // keeps something else in its place.
            ("/a?token=/*", Some("parameter named like a credential")),
            ("/a?token=abc", Some("parameter named like a credential")),
            ("/a?x=1&Reset_Token=abc", Some("parameter named like a credential")),
            ("/a?API_KEY", Some("parameter named like a credential")),
            ("/a?pass+word=1&tokens=2", Some("parameter named like a credential")),
            ("/a?q=token&pass+word=1", None),
        ] {
            assert_eq!(why_not(target, &[]), why, "{target}");
        }
    }

    #[test]
    fn headers_the_engine_would_read_differently_are_not_plain() {
        let long = "v".repeat(MAX_HEADER_VALUE + 1);
        let longest = "v".repeat(MAX_HEADER_VALUE);
        for (headers, why) in [
            (vec![("Host", "a"), ("Accept", "*/*")], None),
            (vec![("Accept", longest.as_str())], None),
            (vec![("Accept", long.as_str())], Some("header value too long")),
            (vec![("Accept", "a\tb")], Some("header value byte")),
            (vec![("Accept", "caf\u{e9}")], Some("header value byte")),
            (vec![("Accept", "a\rb")], Some("header value byte")),
            (vec![("Accept", "a ")], Some("header value ends in a space")),
            (vec![("Accept", "a"), ("accept", "b")], Some("header twice")),
            (vec![("User-Agent", "sqlmap/1.8"), ("User-Agent", "Mozilla/5.0")], Some("header twice")),
            (vec![("User-Agent", "sqlmap/1.8"), ("Host", "a"), ("USER-AGENT", "Mozilla/5.0")], Some("header twice")),
            (vec![("user-agent", "Mozilla/5.0"), ("User-agent", "Mozilla/5.0")], Some("header twice")),
            (vec![("Cookie", "a=1"), ("Cookie", "a=1")], Some("header twice")),
            (vec![("Host", "a"), ("host", "b")], Some("header twice")),
            // Also one the endpoint drops before the engine sees it: the edge does not settle more than it has to.
            (vec![("X-Forwarded-For", "198.51.100.1"), ("x-forwarded-for", "198.51.100.2")], Some("header twice")),
            (vec![("Content-Length", "0"), ("Content-Length", "0")], Some("header twice")),
            (vec![("X-A", "1"), ("X-B", "2"), ("x-a", "1")], Some("header twice")),
            (vec![("X-Real-IP", "198.51.100.1")], Some("header twice")),
            (vec![("x-original-uri", "/")], Some("header twice")),
            (vec![("X-Forwarded-Host", "evil.example")], Some("x-forwarded-host")),
            (vec![("X-Forwarded-Host", "")], Some("x-forwarded-host")),
            (vec![("X-Immunity-Rate", "1")], Some("x-immunity-rate")),
            (vec![("", "a")], Some("header name")),
            (vec![("A B", "a")], Some("header name")),
            (vec![("A:B", "a")], Some("header name")),
            (vec![("Caf\u{e9}", "a")], Some("header name")),
            (vec![("User-Agent", "sql%6dap")], Some("percent in user-agent")),
            (vec![("User-Agent", "a &lt;b")], Some("entity in user-agent")),
            (vec![("User-Agent", "a /* b */ c")], Some("comment in user-agent")),
            (vec![("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) R&D/1.0")], None),
            // Only the User-Agent is decoded.
            (vec![("Referer", "https://a.example/?q=%27&lt;/*")], None),
            (vec![("X-Forwarded-For", "198.51.100.1"), ("Content-Length", "0")], None),
        ] {
            assert_eq!(why_not("/a", &headers), why, "{headers:?}");
        }
        let many: Vec<(String, &str)> = (0..=MAX_HEADERS).map(|n| (format!("X-{n}"), "v")).collect();
        let many: Vec<(&str, &str)> = many.iter().map(|(name, value)| (name.as_str(), *value)).collect();
        assert_eq!(why_not("/a", &many), Some("too many headers"));
        assert_eq!(why_not("/a", &many[1..]), None);

        let mut odd = request("GET", "/a", &[]);
        odd.irregular = true;
        assert_eq!(read(&odd, &reading()).err(), Some("header line"));
        for (method, ip, why) in [("", "203.0.113.7", "empty method or address"), ("GET", "", "empty method or address"), ("G\u{e9}T", "203.0.113.7", "method"), ("GET", "203.0.113.7 ", "address")] {
            let mut odd = request(method, "/a", &[]);
            odd.ip = ip.as_bytes();
            assert_eq!(read(&odd, &reading()).err(), Some(why));
        }
    }

    #[test]
    fn the_field_table() {
        let headers = [
            ("Host", "Shop.Example"),
            ("User-Agent", "Mozilla/5.0   (X11; Linux)  Firefox/128.0"),
            ("Content-Type", "Text/Plain"),
            ("Cookie", "sid=1"),
            ("X-Forwarded-For", "198.51.100.1"),
        ];
        view_of("get", "/Shop/Items/42/?Tab=Reviews&q=Red++Shoes+&Q=x&tab=Reviews&Colour=Blue&empty&+=1&=2", &headers, |view| {
            assert_eq!(view.method, "GET");
            assert_eq!(view.path, "/shop/items/42/");
            assert_eq!(view.path_template, "/shop/items/{n}/");
            assert_eq!(view.route, "/shop/items/{n}");
            assert_eq!(view.query, "tab=reviews&q=red shoes &q=x&tab=reviews&colour=blue&empty=& =1&=2");
            assert_eq!(view.target, format!("{}?{}", view.path, view.query));
            assert_eq!(view.param_names, ["", " ", "colour", "empty", "q", "tab"]);
            assert_eq!(view.args, ["colour=blue", "empty=", "q=red shoes", "q=x", "tab=reviews"]);
            assert_eq!(view.ua, "mozilla/5.0 (x11; linux) firefox/128.0");
            assert_eq!(view.host, "Shop.Example");
            assert_eq!(view.content_type, "text/plain");
            assert_eq!(view.ip, "203.0.113.7");
            assert_eq!(view.header("host"), Some("Shop.Example"));
            assert_eq!(view.header("cookie"), Some("sid=1"));
            assert_eq!(view.header("x-forwarded-for"), None);
            assert_eq!(view.header("accept"), None);
            assert_eq!(view.raw_query, "Tab=Reviews&q=Red++Shoes+&Q=x&tab=Reviews&Colour=Blue&empty&+=1&=2");
        });
        view_of("POST", "/", &[], |view| {
            assert_eq!((view.path.as_str(), view.route.as_str(), view.path_template.as_str()), ("/", "/", "/"));
            assert_eq!((view.query.as_str(), view.target.as_str()), ("", "/"));
            assert!(view.param_names.is_empty() && view.args.is_empty());
            assert_eq!((view.ua.as_str(), view.host, view.content_type.as_str()), ("", "", ""));
            assert_eq!(view.decoy_key(), "/");
        });
        // A name that is only a space is a parameter to the query and to `param_names`, not to `args`.
        view_of("GET", "/a?+", &[], |view| {
            assert_eq!((view.query.as_str(), view.target.as_str()), ("=", "/a?="));
            assert_eq!(view.param_names, [" "]);
            assert!(view.args.is_empty());
        });
        view_of("GET", "/a?&", &[], |view| assert_eq!(view.target, "/a"));
        view_of("GET", "/.Env/", &[], |view| assert_eq!(view.decoy_key(), "/.env"));
    }

    #[test]
    fn path_templates() {
        for (path, template) in [
            ("/", "/"),
            ("/users/42", "/users/{n}"),
            ("/users/42/", "/users/{n}/"),
            ("/users/42x", "/users/42x"),
            ("/o/deadbeef", "/o/{id}"),
            ("/o/deadbee", "/o/deadbee"),
            ("/o/12345678", "/o/{n}"),
            ("/o/deadbeefg", "/o/deadbeefg"),
            ("/o/123e4567-e89b-12d3-a456-426614174000/x", "/o/{id}/x"),
            ("/o/123e4567-e89b-12d3-a456-42661417400", "/o/123e4567-e89b-12d3-a456-42661417400"),
            ("/o/123e4567e89b-12d3-a456-4266141740000", "/o/123e4567e89b-12d3-a456-4266141740000"),
        ] {
            assert_eq!(path_template(path), template, "{path}");
        }
    }
}
