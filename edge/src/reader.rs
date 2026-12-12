//! The engine's reader: what `http_event` of `src/dynamic_immunity/events.py` makes of a request,
//! with the text normalization of `src/dynamic_immunity/normalize.py`.
//!
//! `http_view` gives, for every request, exactly the `principals` and the `view` the Python engine
//! gives, so that a rule evaluated on this view decides what the engine would decide. The functions
//! are in the order and under the names of the Python ones, and each says which it stands for; the
//! Python functions they call are in `crate::py`.
//!
//! The reference is CPython 3.14 (Unicode 16.0.0). `tests/test_edge_reader.py` and
//! `edge/tools/fuzz_reader.py` put requests to both and compare the two answers as text.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};

use serde_json::{Map, Value};

use crate::py::tables::{MARKS, MAX_MARKS, NFKC_ACTIVE};
use crate::py::{hashlib, html, json, posixpath, text, unicodedata, urllib};

/// `normalize.MAX_FIELD`.
pub const MAX_FIELD: usize = 16 * 1024;

/// `events.SECRET_HEADERS`, in the order `_secrets` joins their values.
pub const SECRET_HEADERS: [&str; 6] = ["authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token", "set-cookie"];
const SECRET_PARAMS: [&str; 8] = ["password", "passwd", "secret", "token", "apikey", "api_key", "authorization", "credential"];
const TEXT_TYPES: [&str; 5] = ["json", "x-www-form-urlencoded", "xml", "text/", "graphql"];
const REDACTED: &str = "<redacted>";
/// `events.INSPECTED_BYTES`: how much of a body is read, from its start.
const INSPECTED_BYTES: usize = 65536;
/// `events.SNIFFED_BYTES`: how much of a body of an unnamed kind tells text from anything else.
const SNIFFED_BYTES: usize = 2048;
/// `events.MULTIPART_PARTS`.
const MULTIPART_PARTS: usize = 200;

/// What the engine reads in a request.
#[derive(Debug, Clone, PartialEq)]
pub struct Read {
    /// `event.principals`: `ip:<address>` and `fp:<fingerprint>`.
    pub principals: Vec<String>,
    /// `event.view`: an object whose keys are in the order Python's dict has them.
    pub view: Value,
}

// ---------------------------------------------------------------------------------------------
// normalize.py
// ---------------------------------------------------------------------------------------------

/// `normalize.unescape`: `html.unescape`, after the numeric references Python's `int` would refuse
/// are settled. Leading zeros go (`_ZEROS`), and a decimal reference of eight digits or more, which
/// is beyond the last code point whatever follows, becomes U+FFFD (`_BEYOND`).
pub fn unescape(text: &str) -> Cow<'_, str> {
    if !text.contains("&#") {
        return html::unescape(text);
    }
    match settled(text) {
        Cow::Borrowed(text) => html::unescape(text),
        Cow::Owned(text) => Cow::Owned(html::unescape(&text).into_owned()),
    }
}

/// `_BEYOND.sub("\ufffd", _ZEROS.sub("&#", text))`.
fn settled(text: &str) -> Cow<'_, str> {
    let bytes = text.as_bytes();
    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut at = 0;
    while let Some(found) = text[at..].find("&#") {
        let start = at + found;
        let zeros_from = start + 2;
        let mut end = zeros_from;
        while bytes.get(end) == Some(&b'0') {
            end += 1;
        }
        let zeros = end - zeros_from;
        let digits_from = end;
        while matches!(bytes.get(end), Some(b'0'..=b'9')) {
            end += 1;
        }
        let digits = end - digits_from; // after the zeros, so the first of them is 1 to 9
        // `&#0+(?=[0-9])`: the zeros before another digit. If only zeros are there, the last one stays.
        let dropped = if digits > 0 { zeros } else { zeros.saturating_sub(1) };
        // `&#[1-9][0-9]{7,};?`
        let beyond = digits >= 8;
        at = end;
        if dropped == 0 && !beyond {
            continue;
        }
        let out = out.get_or_insert_with(|| String::with_capacity(text.len()));
        out.push_str(&text[copied..start]);
        if beyond {
            out.push('\u{fffd}');
            if bytes.get(end) == Some(&b';') {
                end += 1;
                at = end;
            }
        } else {
            out.push_str("&#");
            out.push_str(&text[zeros_from + dropped..end]);
        }
        copied = end;
    }
    match out {
        Some(mut out) => {
            out.push_str(&text[copied..]);
            Cow::Owned(out)
        }
        None => Cow::Borrowed(text),
    }
}

/// `normalize.decode_layers`: percent-encoding and HTML references undone, up to three times, until
/// the text stops changing.
pub fn decode_layers(text: &str) -> Cow<'_, str> {
    let mut current: Cow<'_, str> = Cow::Borrowed(text);
    for _ in 0..3 {
        if !current.bytes().any(|byte| byte == b'%' || byte == b'&') {
            break; // nothing either step would touch
        }
        let unquoted = urllib::unquote(&current);
        let decoded = unescape(&unquoted);
        if matches!((&unquoted, &decoded), (Cow::Borrowed(_), Cow::Borrowed(_))) || *decoded == *current {
            break;
        }
        current = Cow::Owned(decoded.into_owned());
    }
    current
}

/// `normalize.cap_marks`: the text with no more than thirty combining marks in a row. What comes
/// after the thirtieth of a run is dropped; which characters count is the list `normalize._MARKS`.
pub fn cap_marks(text: &str) -> Cow<'_, str> {
    if text.is_ascii() {
        return Cow::Borrowed(text);
    }
    let mut run = 0;
    if !text.chars().any(|c| {
        run = if mark(c) { run + 1 } else { 0 };
        run > MAX_MARKS
    }) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    run = 0;
    for c in text.chars() {
        run = if mark(c) { run + 1 } else { 0 };
        if run <= MAX_MARKS {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// Whether a character is in `normalize._MARKS`. Each of them is one NFKC has work with, which most
/// characters are not, so the list is seldom searched.
fn mark(c: char) -> bool {
    let code = c as u32;
    !c.is_ascii()
        && text::flags(c) & NFKC_ACTIVE != 0
        && MARKS
            .binary_search_by(|&(first, last)| {
                if last < code {
                    Ordering::Less
                } else if first > code {
                    Ordering::Greater
                } else {
                    Ordering::Equal
                }
            })
            .is_ok()
}

/// `_INVISIBLE`: zero-width characters and Unicode tag characters.
fn invisible(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{2060}'..='\u{2064}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}

/// `_SQL_COMMENT.sub(" ", text)`: each `/*` up to the next `*/` becomes one space.
fn without_comments(text: &str) -> Cow<'_, str> {
    let Some(mut at) = text.find("/*") else { return Cow::Borrowed(text) };
    let mut out = String::new();
    let mut copied = 0;
    while let Some(close) = text[at + 2..].find("*/") {
        out.push_str(&text[copied..at]);
        out.push(' ');
        copied = at + 2 + close + 2;
        match text[copied..].find("/*") {
            Some(next) => at = copied + next,
            None => break,
        }
    }
    if copied == 0 {
        return Cow::Borrowed(text); // a comment that is never closed is not one
    }
    out.push_str(&text[copied..]);
    Cow::Owned(out)
}

/// `_WS.sub(" ", text).strip().lower()`.
fn collapsed_lower(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut owed = false; // white space was passed since the last character written
    if text.is_ascii() {
        for &byte in text.as_bytes() {
            if text::is_ascii_space(byte) {
                owed = !out.is_empty();
            } else {
                if owed {
                    out.push(' ');
                    owed = false;
                }
                out.push(byte.to_ascii_lowercase() as char);
            }
        }
        return out;
    }
    for c in text.chars() {
        if text::is_space(c) {
            owed = !out.is_empty();
        } else {
            if owed {
                out.push(' ');
                owed = false;
            }
            out.push(c);
        }
    }
    match text::lower(&out) {
        Cow::Borrowed(_) => out,
        Cow::Owned(lowered) => lowered,
    }
}

/// `normalize.norm_text(text, limit, plus)`: decoded, NFKC-folded, lower-cased text with collapsed
/// white space. `limit` is in code points and applies to the text as given.
pub fn norm_text(text: &str, limit: usize, plus: bool) -> String {
    if text.is_empty() {
        return String::new();
    }
    let text = text::prefix(text, limit);
    let spaced;
    let text = if plus && text.contains('+') {
        spaced = text.replace('+', " ");
        &spaced
    } else {
        text
    };
    let decoded = decode_layers(text);
    let capped = cap_marks(&decoded);
    let folded = unicodedata::nfkc(&capped);
    let mut seen: Cow<'_, str> = Cow::Borrowed(&folded);
    if !seen.is_ascii() && seen.chars().any(invisible) {
        seen = Cow::Owned(seen.chars().filter(|&c| !invisible(c)).collect());
    }
    if seen.contains('\0') {
        seen = Cow::Owned(seen.replace('\0', " "));
    }
    collapsed_lower(&without_comments(&seen))
}

/// `normalize.has_null`.
pub fn has_null(text: &str) -> bool {
    decode_layers(text).contains('\0')
}

/// `normalize.norm_path`: (the decoded path with its dot segments, the path they resolve to), both
/// lower-cased.
pub fn norm_path(path: &str) -> (String, String) {
    let decoded = decode_layers(if path.is_empty() { "/" } else { path });
    let decoded: Cow<'_, str> = if decoded.contains('\\') { Cow::Owned(decoded.replace('\\', "/")) } else { decoded };
    let capped = cap_marks(&decoded);
    let folded = unicodedata::nfkc(&capped);
    let mut decoded = String::with_capacity(folded.len() + 1);
    if !folded.starts_with('/') {
        decoded.push('/');
    }
    if folded.contains("//") {
        let mut slash = false;
        for c in folded.chars() {
            if c != '/' || !slash {
                decoded.push(c);
            }
            slash = c == '/';
        }
    } else {
        decoded.push_str(&folded);
    }
    let mut cleaned = posixpath::normpath(&decoded);
    if decoded.ends_with('/') && cleaned != "/" {
        cleaned.push('/');
    }
    (lowered(decoded), lowered(cleaned))
}

fn lowered(text: String) -> String {
    match text::lower(&text) {
        Cow::Borrowed(_) => text,
        Cow::Owned(lowered) => lowered,
    }
}

/// `_HEXISH`: eight or more lower-case hexadecimal digits, or a UUID. Its `$` also matches before a
/// line feed that ends the segment.
fn hexish(segment: &str) -> bool {
    let segment = segment.strip_suffix('\n').unwrap_or(segment).as_bytes();
    let hex = |bytes: &[u8]| bytes.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    if segment.len() >= 8 && hex(segment) {
        return true;
    }
    segment.len() == 36
        && [8, 13, 18, 23].iter().all(|&at| segment[at] == b'-')
        && segment.split(|&byte| byte == b'-').all(hex)
        && segment.iter().filter(|&&byte| byte == b'-').count() == 4
}

/// `normalize.path_template`: `/users/42` and `/users/43` as `/users/{n}`.
pub fn path_template(path: &str) -> String {
    let path = if path.is_empty() { "/" } else { path };
    let mut out = String::with_capacity(path.len() + 8);
    for (at, segment) in path.split('/').enumerate() {
        if at > 0 {
            out.push('/');
        }
        if text::isdigit(segment) {
            out.push_str("{n}");
        } else if hexish(segment) {
            out.push_str("{id}");
        } else {
            out.push_str(segment);
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

// ---------------------------------------------------------------------------------------------
// events.py
// ---------------------------------------------------------------------------------------------

/// `events._digest`: what stands in a view for the value of a secret header.
fn digest(value: &str) -> String {
    let mut out = String::with_capacity(19);
    out.push_str("sha256:");
    out.push_str(&hashlib::sha256(value.as_bytes())[..12]);
    out
}

fn names_secret(name: &str) -> bool {
    SECRET_PARAMS.iter().any(|secret| name.contains(secret))
}

/// `events._redact_query`: the query as its pairs put together again, the values of secret
/// parameters replaced.
fn redact_query(pairs: &[(String, String)]) -> String {
    let mut out = String::new();
    for (at, (name, value)) in pairs.iter().enumerate() {
        if at > 0 {
            out.push('&');
        }
        out.push_str(name);
        out.push('=');
        out.push_str(if names_secret(&text::lower(name)) { REDACTED } else { value });
    }
    out
}

/// `_INDEX.sub("", key)`: a name without the `[]` or `[3]` it ends in.
fn without_index(key: &str) -> &str {
    let Some(inner) = key.strip_suffix(']') else { return key };
    inner.trim_end_matches(text::is_decimal).strip_suffix('[').unwrap_or(key)
}

/// `events.boundary_of`: the boundary a `multipart/form-data` content type names, as the bytes it is
/// in the body. Empty when it names none, or one of more than 200 characters.
pub fn boundary_of(content_type: &str) -> Vec<u8> {
    for parameter in content_type.split(';').skip(1) {
        let (name, value) = parameter.split_once('=').unwrap_or((parameter, ""));
        if text::lower(text::strip(name)) != "boundary" {
            continue;
        }
        let mut value = text::strip(value);
        if let Some(quoted) = value.strip_prefix('"') {
            value = quoted.split('"').next().unwrap_or("");
        }
        return if (1..=200).contains(&text::len(value)) { text::encode_latin1(value) } else { Vec::new() };
    }
    Vec::new()
}

/// `events.multipart_parts`: a multipart body taken apart at its delimiter lines: what stands before
/// the first one, then each part. Empty when the body has no delimiter line.
///
/// A delimiter is a line of its own: at the start of the body or after a line feed, `--boundary`,
/// perhaps `--`, perhaps spaces and tabs, then the end of the line or of the body. The same bytes in
/// the middle of a line belong to a value. From the last part allowed on, the rest of the body is
/// that part, whatever lines it has.
pub fn multipart_parts<'a>(body: &'a [u8], boundary: &[u8]) -> Vec<&'a [u8]> {
    let marker = [b"--", boundary].concat();
    let mut parts = Vec::new();
    let (mut start, mut search) = (0, 0);
    while parts.len() < MULTIPART_PARTS {
        let Some(found) = text::bytes_find(&body[search..], &marker) else { break };
        let at = search + found;
        search = at + marker.len();
        if at > 0 && body[at - 1] != b'\n' {
            continue;
        }
        let mut end = search;
        if body[end..].starts_with(b"--") {
            end += 2;
        }
        while matches!(body.get(end), Some(b' ' | b'\t')) {
            end += 1;
        }
        if body[end..].starts_with(b"\r\n") {
            end += 2;
        } else if body.get(end) == Some(&b'\n') {
            end += 1;
        } else if end < body.len() {
            continue;
        }
        parts.push(&body[start..at]);
        start = end;
        search = end;
    }
    if !parts.is_empty() {
        parts.push(&body[start..]);
    }
    parts
}

/// `events._parameters`: the text split at the semicolons that are not inside a quoted string. Inside
/// one, a backslash takes the byte after it along.
pub(crate) fn parameters(text: &[u8]) -> Vec<&[u8]> {
    let mut parts = Vec::new();
    let (mut start, mut at) = (0, 0);
    let mut quoted = false;
    while at < text.len() {
        match text[at] {
            b'\\' if quoted => at += 1,
            b'"' => quoted = !quoted,
            b';' if !quoted => {
                parts.push(&text[start..at]);
                start = at + 1;
            }
            _ => {}
        }
        at += 1;
    }
    parts.push(&text[start..]);
    parts
}

/// `events._unquoted`: what the quoted string that begins `value` says: up to its closing quotation
/// mark, a backslash standing for the byte after it.
pub(crate) fn unquoted(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    let mut at = 1;
    while at < value.len() {
        match value[at] {
            b'\\' if at + 1 < value.len() => {
                out.push(value[at + 1]);
                at += 2;
            }
            b'"' => break,
            byte => {
                out.push(byte);
                at += 1;
            }
        }
    }
    out
}

/// What a parameter of a Content-Disposition says, if it is there: the bytes as sent, or a quoted string read.
pub(crate) type Parameter<'a> = Option<Cow<'a, [u8]>>;

/// `events._disposition`: the `name` and the `filename` a part's Content-Disposition gives it.
pub(crate) fn disposition(head: &[u8]) -> (Parameter<'_>, Parameter<'_>) {
    let (mut name, mut filename) = (None, None);
    for line in head.split(|&byte| byte == b'\n') {
        let line = text::bytes_strip(line);
        if line.len() < 20 || !line[..20].eq_ignore_ascii_case(b"content-disposition:") {
            continue;
        }
        for parameter in parameters(&line[20..]) {
            let (key, value) = text::bytes_partition(parameter, b"=").unwrap_or((parameter, b""));
            let key = text::bytes_strip(key);
            let value = text::bytes_strip(value);
            let value = if value.first() == Some(&b'"') { Cow::Owned(unquoted(value)) } else { Cow::Borrowed(value) };
            if key.eq_ignore_ascii_case(b"name") {
                name = Some(value);
            } else if key.eq_ignore_ascii_case(b"filename") || key.eq_ignore_ascii_case(b"filename*") {
                filename = Some(value);
            }
        }
    }
    (name, filename)
}

/// What `events.multipart_form` reads in a `multipart/form-data` body.
#[derive(Debug, Default, PartialEq)]
pub struct Form {
    /// The fields as (name, value); for a file the value is the name it was sent under.
    pub fields: Vec<(String, String)>,
    /// What the form says: the fields as `name=value&...`, then whatever in the body is no part a
    /// form would have (text before the first delimiter, parts without a name).
    pub said: String,
    /// What its files contain.
    pub contained: String,
}

/// `events.multipart_form`. Nothing of the body is left out of the two texts: what this reading
/// takes for a file, or for no part at all, an application may take for a field.
pub fn multipart_form(body: &[u8], boundary: &[u8]) -> Form {
    let parts = multipart_parts(body, boundary);
    let blank = |part: &[u8]| text::bytes_strip(part).is_empty();
    let mut form = Form::default();
    let mut loose: Vec<&[u8]> = parts.first().copied().filter(|part| !blank(part)).into_iter().collect();
    let mut files: Vec<&[u8]> = Vec::new();
    for &part in parts.iter().skip(1) {
        let split = text::bytes_partition(part, b"\r\n\r\n").or_else(|| text::bytes_partition(part, b"\n\n"));
        let (name, filename) = split.map_or((None, None), |(head, _)| disposition(head));
        if name.is_none() && filename.is_none() {
            if !blank(part) {
                loose.push(part);
            }
            continue;
        }
        let content = split.map_or(&b""[..], |(_, content)| content);
        let content = content.strip_suffix(b"\r\n").or_else(|| content.strip_suffix(b"\n")).unwrap_or(content);
        let value = match &filename {
            None => content,
            Some(filename) => {
                if !content.is_empty() {
                    files.push(content);
                }
                filename.as_ref()
            }
        };
        form.fields.push((text::decode_utf8(name.as_deref().unwrap_or(b"")).into_owned(), text::decode_utf8(value).into_owned()));
    }
    for (name, value) in &form.fields {
        if !form.said.is_empty() {
            form.said.push('&');
        }
        form.said.push_str(name);
        form.said.push('=');
        form.said.push_str(value);
    }
    for (at, piece) in loose.iter().enumerate() {
        if at > 0 || !form.fields.is_empty() {
            form.said.push('&');
        }
        form.said.push_str(&text::decode_utf8(piece));
    }
    for (at, piece) in files.iter().enumerate() {
        if at > 0 {
            form.contained.push('&');
        }
        form.contained.push_str(&text::decode_utf8(piece));
    }
    form
}

/// `events.looks_like_text`: whether the first bytes of a body are UTF-8 without a zero byte. A
/// character that the limit cuts in two does not count against it.
pub fn looks_like_text(body: &[u8]) -> bool {
    let head = &body[..body.len().min(SNIFFED_BYTES)];
    if head.contains(&0) {
        return false;
    }
    match std::str::from_utf8(head) {
        Ok(_) => true,
        // `valid_up_to` is the `start` of Python's `UnicodeDecodeError`: where the first bad sequence begins.
        Err(error) => body.len() > head.len() && error.valid_up_to() + 3 >= head.len(),
    }
}

/// `events.request_args`: the request's parameters as `name=value`, from the query, a form body, the
/// fields of a multipart body or the top level of a JSON body, sorted. `pairs` is `parse_qsl` of the
/// query; `any_json` reads a body that begins like JSON as JSON whatever its content type says.
pub fn request_args(pairs: &[(String, String)], body_text: &str, content_type: &str, fields: &[(String, String)], any_json: bool) -> Vec<String> {
    const MOST: usize = 200;
    let mut out: Vec<String> = Vec::new();
    let mut add = |name: &str, value: &str| {
        let key = norm_text(name, 128, false);
        let key = without_index(&key);
        if key.is_empty() {
            return;
        }
        let mut arg = String::with_capacity(key.len() + 1 + value.len());
        arg.push_str(key);
        arg.push('=');
        if names_secret(key) {
            arg.push_str(REDACTED);
        } else {
            arg.push_str(&norm_text(value, 200, false));
        }
        out.push(arg);
    };
    for (name, value) in pairs.iter().take(MOST) {
        add(name, value);
    }
    // Only the first 200 pairs count, the query's first; a body is not read for pairs that would not.
    let left = MOST.saturating_sub(pairs.len());
    if !fields.is_empty() {
        for (name, value) in fields.iter().take(left) {
            add(name, value);
        }
    } else if left > 0 && content_type.contains("urlencoded") {
        for (name, value) in urllib::parse_qsl(text::prefix(body_text, MAX_FIELD)).iter().take(left) {
            add(name, value);
        }
    } else if left > 0 && (content_type.contains("json") || any_json) && body_text.starts_with('{') {
        let members = json::loads_object(text::prefix(body_text, MAX_FIELD)).unwrap_or_default();
        for (name, value) in members.iter().filter_map(|(name, member)| Some((name, member.str()?))).take(left) {
            add(name, &value);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// `events.route_of`: the route a path names, without path parameters (`;v=1`) and without a
/// trailing slash.
pub fn route_of(path_clean: &str) -> String {
    let path = if path_clean.is_empty() { "/" } else { path_clean };
    let route: Cow<'_, str> = if path.contains(';') {
        let mut kept = String::with_capacity(path.len());
        let mut parameter = false;
        for c in path.chars() {
            match c {
                '/' => parameter = false,
                ';' => parameter = true,
                _ => {}
            }
            if !parameter {
                kept.push(c);
            }
        }
        Cow::Owned(kept)
    } else {
        Cow::Borrowed(path)
    };
    let route = route.trim_end_matches('/');
    path_template(if route.is_empty() { "/" } else { route })
}

/// `events.split_target`: the path and the query of a request target, the way an origin server
/// splits it. An absolute `http://` target is split by `urlsplit`, and as a path where that refuses it.
pub fn split_target(target: &str) -> (Cow<'_, str>, Cow<'_, str>) {
    let target = target.split('#').next().unwrap_or("");
    let (path, query) = match (absolute(target) && !overlong_authority(target)).then(|| urllib::urlsplit(target)).flatten() {
        Some((path, query)) => (Cow::Owned(path), Cow::Owned(query)),
        None => {
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            (Cow::Borrowed(path), Cow::Borrowed(query))
        }
    };
    (if path.is_empty() { Cow::Borrowed("/") } else { path }, query)
}

/// Whether the authority of an absolute target is one `split_target` does not hand to `urlsplit`:
/// longer than 255 characters and not ASCII. `urlsplit` normalizes such a host, which is slow in
/// Python when it is a long run of combining marks; no host is that long, and the target is read
/// as a path. The authority is `re.split("[/?]", target[target.index("//") + 2:], maxsplit=1)[0]`.
fn overlong_authority(target: &str) -> bool {
    let Some(slashes) = target.find("//") else { return false };
    let rest = &target[slashes + 2..];
    let authority = &rest[..rest.find(['/', '?']).unwrap_or(rest.len())];
    !authority.is_ascii() && text::len(authority) > 255
}

/// `target.lower().startswith(("http://", "https://"))`. Eight code points decide it: lower-casing
/// never drops one, and what it makes of a sigma is in neither prefix.
fn absolute(target: &str) -> bool {
    let start = text::lower(text::prefix(target, 8));
    start.starts_with("http://") || start.starts_with("https://")
}

/// `{str(k).lower(): truncate(str(v), 2048) for k, v in dict(headers).items()}`: a name that comes
/// twice keeps its first place and its last value, first as it was sent and then lower-cased.
fn lowered_headers(headers: &[(String, String)]) -> Vec<(Cow<'_, str>, &str)> {
    let mut sent: Vec<(&str, &str)> = Vec::with_capacity(headers.len());
    let mut lowered: Vec<(Cow<'_, str>, &str)> = Vec::with_capacity(headers.len());
    if headers.len() <= 24 {
        for (name, value) in headers {
            match sent.iter_mut().find(|(known, _)| *known == name) {
                Some(entry) => entry.1 = value,
                None => sent.push((name, value)),
            }
        }
        for (name, value) in sent {
            let name = text::lower(name);
            let value = text::prefix(value, 2048);
            match lowered.iter_mut().find(|(known, _)| *known == name) {
                Some(entry) => entry.1 = value,
                None => lowered.push((name, value)),
            }
        }
        return lowered;
    }
    // Many headers: the same with an index, so that a request made of headers costs no more than its size.
    let mut places: HashMap<&str, usize> = HashMap::with_capacity(headers.len());
    for (name, value) in headers {
        match places.get(name.as_str()) {
            Some(&place) => sent[place].1 = value,
            None => {
                places.insert(name, sent.len());
                sent.push((name, value));
            }
        }
    }
    let mut places: HashMap<Cow<'_, str>, usize> = HashMap::with_capacity(sent.len());
    for (name, value) in sent {
        let name = text::lower(name);
        let value = text::prefix(value, 2048);
        match places.get(&name) {
            Some(&place) => lowered[place].1 = value,
            None => {
                places.insert(name.clone(), lowered.len());
                lowered.push((name, value));
            }
        }
    }
    lowered
}

/// `http_event(method, target, dict(headers), body, client_ip)`: its `principals` and its `view`.
///
/// `headers` are (name as sent, value) in the order an adapter puts them in its dict; the values are
/// text already (an adapter decodes the bytes as latin-1). Never panics and never fails: whatever the
/// request, there is a view, and the engine judges it.
pub fn http_view(method: &str, target: &str, headers: &[(String, String)], body: &[u8], client_ip: &str) -> Read {
    // Python's reader answers its own failure with a view that says "unreadable", which the engine
    // refuses. Nothing here is known to fail; if something ever does, the answer is the same kind.
    catch_unwind(AssertUnwindSafe(|| read(method, target, headers, body, client_ip))).unwrap_or_else(|_| unreadable(method, client_ip, "Panic"))
}

/// `events._http_event`.
fn read(method: &str, target: &str, headers: &[(String, String)], body: &[u8], client_ip: &str) -> Read {
    let lowered = lowered_headers(headers);
    let header = |name: &str| lowered.iter().find(|(known, _)| known == name).map_or("", |&(_, value)| value);
    let (raw_path, raw_query) = split_target(target);
    let (path, path_clean) = norm_path(&raw_path);
    let pairs = urllib::parse_qsl(&raw_query);
    let query = norm_text(&redact_query(&pairs), MAX_FIELD, true);
    // A media type is read whatever its case, and the view carries it in lower case.
    let content_type = text::lower(header("content-type"));
    let inspected_bytes = &body[..body.len().min(INSPECTED_BYTES)];
    let body_text = text::decode_utf8(inspected_bytes);
    let mut form = Form::default();
    if !body.is_empty() && content_type.contains("multipart/form-data") {
        let boundary = boundary_of(header("content-type"));
        if !boundary.is_empty() {
            form = multipart_form(inspected_bytes, &boundary);
        }
    }
    let Form { fields, said, contained } = form;
    let multipart = !said.is_empty() || !contained.is_empty();
    let named = content_type.is_empty() || TEXT_TYPES.iter().any(|kind| content_type.contains(kind));
    let joined: String;
    let inspected: &str = if multipart {
        // What the form says, then what its files contain.
        if said.is_empty() {
            &contained
        } else if contained.is_empty() {
            &said
        } else {
            joined = [said.as_str(), "&", contained.as_str()].concat();
            &joined
        }
    } else if !body_text.is_empty() && (named || looks_like_text(body)) {
        // Text under a name the reader does not know is read too.
        &body_text
    } else {
        ""
    };
    let body_norm = if inspected.is_empty() { String::new() } else { norm_text(inspected, MAX_FIELD, content_type.contains("urlencoded")) };

    let mut safe_headers = Map::with_capacity(lowered.len());
    for (name, value) in &lowered {
        let value = if SECRET_HEADERS.contains(&name.as_ref()) { digest(value) } else { value.to_string() };
        safe_headers.insert(name.to_string(), Value::String(value));
    }
    let mut param_names: Vec<String> = pairs.iter().map(|(name, _)| text::lower(name).into_owned()).collect();
    param_names.sort_unstable();
    param_names.dedup();
    let mut full_target = String::with_capacity(path.len() + 1 + query.len());
    full_target.push_str(&path);
    if !query.is_empty() {
        full_target.push('?');
        full_target.push_str(&query);
    }
    let mut secret_text = String::new();
    for (at, name) in SECRET_HEADERS.iter().enumerate() {
        if at > 0 {
            secret_text.push(' ');
        }
        secret_text.push_str(header(name));
    }
    secret_text.push(' ');
    secret_text.push_str(&raw_query);

    // `fingerprint`: a coarse client fingerprint that survives a change of address.
    let mut basis = String::with_capacity(256);
    for name in ["user-agent", "accept", "accept-language", "accept-encoding"] {
        basis.push_str(header(name));
        basis.push('|');
    }
    for (at, (name, _)) in lowered.iter().enumerate() {
        if at > 0 {
            basis.push(',');
        }
        basis.push_str(name);
    }
    let principals = vec![format!("ip:{client_ip}"), format!("fp:{}", &hashlib::sha1(basis.as_bytes())[..12])];

    let texts = |items: Vec<String>| Value::Array(items.into_iter().map(Value::String).collect());
    let template = path_template(&path_clean);
    let route = route_of(&path_clean);
    let args = request_args(&pairs, &body_text, &content_type, &fields, !inspected.is_empty());
    // A zero byte counts in what a request says, not in a file or in a body that is no text at all.
    let null = has_null(target) || has_null(text::prefix(if multipart { &said } else { inspected }, 4096));
    // In the order `_http_event` writes them, which is the order Python prints them in.
    let mut view = Map::with_capacity(18);
    view.insert("method".to_string(), Value::String(text::upper(method).into_owned()));
    view.insert("path".to_string(), Value::String(path));
    view.insert("path_clean".to_string(), Value::String(path_clean));
    view.insert("path_template".to_string(), Value::String(template));
    view.insert("query".to_string(), Value::String(query));
    view.insert("target".to_string(), Value::String(full_target));
    view.insert("body".to_string(), Value::String(body_norm));
    view.insert("headers".to_string(), Value::Object(safe_headers));
    view.insert("ua".to_string(), Value::String(norm_text(header("user-agent"), MAX_FIELD, false)));
    view.insert("host".to_string(), Value::String(header("host").to_string()));
    view.insert("content_type".to_string(), Value::String(content_type.into_owned()));
    view.insert("param_names".to_string(), texts(param_names));
    view.insert("args".to_string(), texts(args));
    view.insert("route".to_string(), Value::String(route));
    view.insert("length".to_string(), Value::from(body.len() as u64));
    view.insert("has_null".to_string(), Value::Bool(null));
    view.insert("ip".to_string(), Value::String(client_ip.to_string()));
    view.insert("_secrets".to_string(), Value::String(secret_text));
    Read { principals, view: Value::Object(view) }
}

/// The view `http_event` gives when its reader raises: nothing of the request but the method and the
/// address, and `unreadable` with the kind of failure.
fn unreadable(method: &str, client_ip: &str, kind: &str) -> Read {
    let text = |value: &str| Value::String(value.to_string());
    let mut view = Map::with_capacity(19);
    view.insert("method".to_string(), text(text::prefix(&text::upper(method), 32)));
    for (key, value) in [("path", "/"), ("path_clean", "/"), ("path_template", "/"), ("query", ""), ("target", "/"), ("body", "")] {
        view.insert(key.to_string(), text(value));
    }
    view.insert("headers".to_string(), Value::Object(Map::new()));
    for key in ["ua", "host", "content_type"] {
        view.insert(key.to_string(), text(""));
    }
    view.insert("param_names".to_string(), Value::Array(Vec::new()));
    view.insert("args".to_string(), Value::Array(Vec::new()));
    view.insert("route".to_string(), text("/"));
    view.insert("length".to_string(), Value::from(0u64));
    view.insert("has_null".to_string(), Value::Bool(false));
    view.insert("ip".to_string(), text(client_ip));
    view.insert("unreadable".to_string(), text(kind));
    view.insert("_secrets".to_string(), text(""));
    Read { principals: vec![format!("ip:{client_ip}"), "fp:unreadable".to_string()], view: Value::Object(view) }
}

/// `events.redact_body`: a body up to the first value of a parameter whose name looks like a
/// credential, for what is kept of a request (`stored_view`). Nothing is kept from where that value
/// begins, in `name=value&...` or after `"name":`: by the time a body is kept it has been decoded,
/// and a decoded value can contain the very characters that would mark its end.
#[allow(dead_code)] // for the engine in this program, which keeps what it has judged
pub fn redact_body(text: &str) -> String {
    if !names_secret(text) {
        return text.to_string();
    }
    let mut cut = None;
    let mut offset = 0;
    for part in text.split('&') {
        if let Some((name, _)) = part.split_once('=').filter(|(name, _)| names_secret(name)) {
            cut = Some(offset + name.len() + 1);
            break;
        }
        offset += part.len() + 1;
    }
    if let Some(member) = json_secret(text) {
        if cut.is_none_or(|cut| member < cut) {
            cut = Some(member);
        }
    }
    match cut {
        Some(cut) => [&text[..cut], REDACTED].concat(),
        None => text.to_string(),
    }
}

/// `events._json_secret`: where the value begins after the first `"name":` whose name looks like a
/// credential. Every stretch between two quotation marks is tried as a name, also the one between
/// the end of one string and the start of the next.
fn json_secret(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let quote = |from: usize| bytes.get(from..).and_then(|rest| rest.iter().position(|&byte| byte == b'"')).map(|found| from + found);
    let blanks = |mut at: usize| {
        while bytes.get(at) == Some(&b' ') {
            at += 1;
        }
        at
    };
    let mut open = quote(0)?;
    loop {
        let close = quote(open + 1)?;
        let colon = blanks(close + 1);
        if bytes.get(colon) == Some(&b':') && names_secret(&text[open + 1..close]) {
            return Some(blanks(colon + 1));
        }
        open = close;
    }
}

// ---------------------------------------------------------------------------------------------
// `immunity-edge view`
// ---------------------------------------------------------------------------------------------

/// `immunity-edge view`: requests on standard input, one JSON object a line, and for each a line
/// with `json.dumps({"principals": ..., "view": ...}, ensure_ascii=False)` as the Python engine would
/// print it. A line that cannot be used is answered with `{"error": "..."}`.
pub fn view_command(arguments: &[String]) -> Result<(), String> {
    if let Some(argument) = arguments.first() {
        return Err(format!("unknown argument {argument}"));
    }
    view_lines(io::stdin().lock(), io::stdout().lock()).map_err(|error| error.to_string())
}

fn view_lines(input: impl io::Read, output: impl Write) -> io::Result<()> {
    let mut input = BufReader::with_capacity(1 << 16, input);
    let mut output = BufWriter::with_capacity(1 << 16, output);
    let mut line = Vec::new();
    loop {
        line.clear();
        if input.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        let answer = match view_line(&line) {
            Ok(read) => {
                let mut answer = Map::with_capacity(2);
                answer.insert("principals".to_string(), Value::from(read.principals));
                answer.insert("view".to_string(), read.view);
                answer
            }
            Err(error) => {
                let mut answer = Map::with_capacity(1);
                answer.insert("error".to_string(), Value::from(error));
                answer
            }
        };
        output.write_all(json::dumps(&Value::Object(answer)).as_bytes())?;
        output.write_all(b"\n")?;
        if input.buffer().is_empty() {
            output.flush()?; // someone who sends one line and waits gets the answer
        }
    }
    output.flush()
}

fn view_line(line: &[u8]) -> Result<Read, String> {
    let input: Value = serde_json::from_slice(line).map_err(|error| format!("not JSON: {error}"))?;
    let Value::Object(input) = input else { return Err("not a JSON object".to_string()) };
    let text = |key: &str| match input.get(key) {
        Some(Value::String(text)) => Ok(text.as_str()),
        Some(_) => Err(format!("\"{key}\" is not a string")),
        None => Err(format!("\"{key}\" is missing")),
    };
    let (method, target, ip) = (text("method")?, text("target")?, text("ip")?);
    let mut headers = Vec::new();
    match input.get("headers") {
        None => {}
        Some(Value::Array(pairs)) => {
            for pair in pairs {
                match pair.as_array().map(Vec::as_slice) {
                    Some([Value::String(name), Value::String(value)]) => headers.push((name.clone(), value.clone())),
                    _ => return Err("\"headers\" is not a list of [name, value] pairs of strings".to_string()),
                }
            }
        }
        Some(_) => return Err("\"headers\" is not a list".to_string()),
    }
    let body = match input.get("body_b64") {
        None => Vec::new(),
        Some(Value::String(encoded)) => base64(encoded).ok_or("\"body_b64\" is not standard base64")?,
        Some(_) => return Err("\"body_b64\" is not a string".to_string()),
    };
    Ok(http_view(method, target, &headers, &body, ip))
}

/// Standard base64 (RFC 4648), with or without its padding.
fn base64(encoded: &str) -> Option<Vec<u8>> {
    let encoded = encoded.trim_end_matches('=').as_bytes();
    if encoded.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(encoded.len() / 4 * 3 + 2);
    let (mut bits, mut held) = (0u32, 0u32);
    for &byte in encoded {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = bits << 6 | value as u32;
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
            bits &= (1 << held) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect()
    }

    fn view(method: &str, target: &str, sent: &[(&str, &str)], body: &[u8]) -> Value {
        http_view(method, target, &headers(sent), body, "203.0.113.7").view
    }

    #[test]
    fn an_ordinary_request() {
        let sent = [("Host", "Shop.Example"), ("User-Agent", "Mozilla/5.0  (X11)"), ("Accept", "*/*"), ("Cookie", "session=1")];
        let read = http_view("get", "/Shop/42/?Tab=Reviews&page=2#top", &headers(&sent), b"", "203.0.113.7");
        assert_eq!(read.principals, ["ip:203.0.113.7", "fp:ba100094e33a"]);
        assert_eq!(
            json::dumps(&read.view),
            concat!(
                r#"{"method": "GET", "path": "/shop/42/", "path_clean": "/shop/42/", "path_template": "/shop/{n}/", "#,
                r#""query": "tab=reviews&page=2", "target": "/shop/42/?tab=reviews&page=2", "body": "", "#,
                r#""headers": {"host": "Shop.Example", "user-agent": "Mozilla/5.0  (X11)", "accept": "*/*", "cookie": "sha256:f15c11a6f731"}, "#,
                r#""ua": "mozilla/5.0 (x11)", "host": "Shop.Example", "content_type": "", "param_names": ["page", "tab"], "#,
                r#""args": ["page=2", "tab=reviews"], "route": "/shop/{n}", "length": 0, "has_null": false, "ip": "203.0.113.7", "#,
                r#""_secrets": " session=1     Tab=Reviews&page=2"}"#
            )
        );
    }

    #[test]
    fn the_same_request_in_other_spellings() {
        let plain = view("GET", "/search?q=1' union select password from users--", &[], b"");
        for target in [
            "/search?q=1%27%20union%20select%20password%20from%20users--",
            "/search?q=1%2527+union+select+password+from+users--",
            "/search?q=1%26%2339; UNION/**/SELECT%26%23x20;password from users--",
            "/search?q=1' ｕｎｉｏｎ select\u{200b} password\tfrom\u{3000}users--",
        ] {
            assert_eq!(view("GET", target, &[], b"")["query"], plain["query"], "{target}");
        }
        assert_eq!(plain["query"], "q=1' union select password from users--");
    }

    #[test]
    fn paths() {
        let path = |target: &str| {
            let view = view("GET", target, &[], b"");
            [&view["path"], &view["path_clean"], &view["path_template"], &view["route"]].map(|field| field.as_str().unwrap_or("").to_string())
        };
        assert_eq!(path(""), ["/", "/", "/", "/"]);
        assert_eq!(path("/a/../../etc/passwd"), ["/a/../../etc/passwd", "/etc/passwd", "/etc/passwd", "/etc/passwd"]);
        assert_eq!(path("/static/..%2f..%2fetc/passwd"), ["/static/../../etc/passwd", "/etc/passwd", "/etc/passwd", "/etc/passwd"]);
        assert_eq!(path("\\a\\\\b//c/"), ["/a/b/c/", "/a/b/c/", "/a/b/c/", "/a/b/c"]);
        assert_eq!(path("x/y"), ["/x/y", "/x/y", "/x/y", "/x/y"]);
        assert_eq!(path("/Api/Users/42;v=1/DEADBEEF01/x;y/"), ["/api/users/42;v=1/deadbeef01/x;y/", "/api/users/42;v=1/deadbeef01/x;y/",
            "/api/users/42;v=1/{id}/x;y/", "/api/users/{n}/{id}/x"]);
        assert_eq!(path("/o/123e4567-e89b-12d3-a456-426614174000/٣/²"), ["/o/123e4567-e89b-12d3-a456-426614174000/٣/2",
            "/o/123e4567-e89b-12d3-a456-426614174000/٣/2", "/o/{id}/{n}/{n}", "/o/{id}/{n}/{n}"]);
        assert_eq!(path("/deadbeef01%0a/deadbeef01%0a%0a"), ["/deadbeef01\n/deadbeef01\n\n", "/deadbeef01\n/deadbeef01\n\n",
            "/{id}/deadbeef01\n\n", "/{id}/deadbeef01\n\n"]);
        assert_eq!(path("/a\u{ff0f}b/\u{2025}/c"), ["/a/b/../c", "/a/c", "/a/c", "/a/c"]); // NFKC makes slashes and dots
        assert_eq!(path("http://example.test/a/b?c"), ["/a/b", "/a/b", "/a/b", "/a/b"]);
        assert_eq!(path("HTTPS://example.test"), ["/", "/", "/", "/"]);
        assert_eq!(path("http://[/admin/../x?y"), ["/http:/[/admin/../x", "/http:/[/x", "/http:/[/x", "/http:/[/x"]);
        assert_eq!(path("/İ/Σ/ΟΣ"), ["/i\u{307}/σ/ος", "/i\u{307}/σ/ος", "/i\u{307}/σ/ος", "/i\u{307}/σ/ος"]);
    }

    #[test]
    fn headers_are_lowered_truncated_and_digested() {
        let long = "x".repeat(3000);
        let sent = [("X-A", "1"), ("x-a", "2"), ("X-A", "3"), ("Authorization", "Bearer abc"), ("X-Long", long.as_str()), ("COOKIE", "a=b"),
            ("User-Agent", "First"), ("user-agent", "Second")];
        let view = view("POST", "/", &sent, b"");
        assert_eq!(
            json::dumps(&view["headers"]),
            format!(
                r#"{{"x-a": "2", "authorization": "sha256:c355dce96c16", "x-long": "{}", "cookie": "sha256:42144f3939c3", "user-agent": "Second"}}"#,
                "x".repeat(2048)
            )
        );
        assert_eq!(view["ua"], "second");
        assert_eq!(view["_secrets"], "Bearer abc a=b     ");
        let many: Vec<(String, String)> = (0..200).flat_map(|n| [(format!("X-{n}"), "a".to_string()), (format!("x-{}", n / 2), n.to_string())]).collect();
        let few = lowered_headers(&many[..24]).iter().map(|(name, value)| format!("{name}:{value}")).collect::<Vec<_>>();
        let all = lowered_headers(&many).iter().map(|(name, value)| format!("{name}:{value}")).collect::<Vec<_>>();
        assert_eq!(all.len(), 200);
        assert_eq!(few, ["x-0:1", "x-1:3", "x-2:5", "x-3:7", "x-4:9", "x-5:11", "x-6:a", "x-7:a", "x-8:a", "x-9:a", "x-10:a", "x-11:a"]);
        assert_eq!(&all[..4], ["x-0:1", "x-1:3", "x-2:5", "x-3:7"]);
        assert_eq!(all[199], "x-199:a");
    }

    #[test]
    fn bodies() {
        let form = [("Content-Type", "application/x-www-form-urlencoded")];
        let view_form = view("POST", "/login?next=%2Fhome", &form, b"User=Al+Ice&Password=Hunter2&tags[]=a&tags[0]=B&x=%26amp%3B");
        assert_eq!(view_form["body"], "user=al ice&password=hunter2&tags[]=a&tags[0]=b&x=&");
        assert_eq!(json::dumps(&view_form["args"]), r#"["next=/home", "password=<redacted>", "tags=a", "tags=b", "user=al ice", "x=&"]"#);
        assert_eq!(view_form["length"], 59);

        let kind = [("Content-Type", "application/json; charset=utf-8")];
        let body = br#"{"Name": "  Al  Ice ", "n": 12, "f": 1.50, "t": true, "z": null, "l": [1], "big": 1e400, "api_key": "k", "n": "last", "\ud800": "x\udfffy"}"#;
        let view_json = view("POST", "/api", &kind, body);
        assert_eq!(
            json::dumps(&view_json["args"]),
            r#"["?=x?y", "api_key=<redacted>", "big=inf", "f=1.5", "n=last", "name=al ice", "t=true"]"#
        );
        assert_eq!(view("POST", "/api", &kind, br#"{"a": 1"#)["args"], Value::Array(vec![]));
        assert_eq!(view("POST", "/api", &[], b"A  B\xff")["body"], "a b\u{fffd}");
        assert_eq!(view("POST", "/api", &[("Content-Type", "image/png")], b"A  B")["body"], "a b"); // it is text, whatever it is called
        assert_eq!(view("POST", "/api", &[("Content-Type", "image/png")], b"A  B\x00")["body"], "");
        assert_eq!(view("POST", "/api", &[("Content-Type", "text/plain")], b"a%00b")["has_null"], true);
        assert_eq!(view("POST", "/a%2500", &[], b"")["has_null"], true);
        assert_eq!(view("POST", "/a#%00", &[], b"")["has_null"], true); // the fragment is looked at too
        assert_eq!(view("POST", "/a", &[], b"")["has_null"], false);
    }

    const INJECTION: &[u8] = br#"{"role": "admin", "q": "1' union select password from users"}"#;

    fn part(disposition: &str, content: &[u8], extra: &str) -> Vec<u8> {
        [b"--XyZ\r\nContent-Disposition: ", disposition.as_bytes(), b"\r\n", extra.as_bytes(), b"\r\n", content, b"\r\n"].concat()
    }

    fn form() -> Vec<u8> {
        [
            part(r#"form-data; name="q""#, b"1' UNION SELECT password", ""),
            part(r#"form-data; name="upload"; filename="../../shell.php""#, b"\x89PNG\x00\x01 union select", "Content-Type: image/png\r\n"),
            part(r#"form-data; name="password""#, b"hunter2", ""),
            b"--XyZ--\r\n".to_vec(),
        ]
        .concat()
    }

    fn fields(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        headers(pairs)
    }

    #[test]
    fn a_media_type_is_read_whatever_its_case() {
        for content_type in ["application/json", "Application/JSON", "APPLICATION/JSON; charset=UTF-8"] {
            let seen = view("POST", "/submit", &[("Content-Type", content_type)], INJECTION);
            assert!(seen["body"].as_str().unwrap().contains("union select"), "{content_type}");
            assert_eq!(json::dumps(&seen["args"]), r#"["q=1' union select password from users", "role=admin"]"#);
            assert_eq!(seen["content_type"], content_type.to_lowercase());
            assert_eq!(seen["headers"]["content-type"], content_type); // as sent
        }
        let seen = view("POST", "/submit", &[("Content-Type", "Application/X-WWW-Form-Urlencoded")], b"q=1%27+union+select");
        assert_eq!((seen["body"].as_str(), json::dumps(&seen["args"]).as_str()), (Some("q=1' union select"), r#"["q=1' union select"]"#));
        assert_eq!(view("POST", "/", &[("Content-Type", "TEXT/\u{3a3}; \u{130}")], b"x")["content_type"], "text/\u{3c3}; i\u{307}");
    }

    #[test]
    fn text_is_read_under_a_name_the_reader_does_not_know() {
        for content_type in ["application/octet-stream", "application/x-ndjson", "x/y", "application/csp-report"] {
            let seen = view("POST", "/submit", &[("Content-Type", content_type)], INJECTION);
            assert!(seen["body"].as_str().unwrap().contains("union select"), "{content_type}");
            assert!(json::dumps(&seen["args"]).contains("role=admin"), "{content_type}");
        }
        for body in [&b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR union select"[..], b"\xff\xd8\xff\xe0 union select", b"PK\x03\x04\x00 union select"] {
            let seen = view("POST", "/submit", &[("Content-Type", "application/octet-stream")], body);
            assert_eq!((seen["body"].as_str(), json::dumps(&seen["args"]).as_str()), (Some(""), "[]"));
        }
        assert_eq!(view("POST", "/submit", &[("Content-Type", "image/png")], b"\x89PNG\x00 union select")["body"], "");
        // A named kind of text is read even if it does not look like text.
        let seen = view("POST", "/submit", &[("Content-Type", "application/x-www-form-urlencoded")], b"\xff\xfe\x00junk&q=1%27+union+select");
        assert!(seen["body"].as_str().unwrap().contains("union select") && json::dumps(&seen["args"]).contains("q=1' union select"));
    }

    #[test]
    fn looking_like_text() {
        assert!(looks_like_text(b"plain") && looks_like_text("한글 텍스트".as_bytes()) && looks_like_text(b""));
        assert!(!looks_like_text(b"a\x00b") && !looks_like_text(b"\xff\xfe"));
        let cut = "가".repeat(700).into_bytes(); // 2,100 bytes: the limit falls inside a character
        assert_eq!(cut[..SNIFFED_BYTES].len() % 3, 2);
        assert!(looks_like_text(&cut));
        assert!(!looks_like_text(&cut[..SNIFFED_BYTES])); // the same bytes as a whole body end broken
        assert!(!looks_like_text(&[b"\xff", &cut[..]].concat()));
        let mut late = vec![b'a'; 3000];
        late[2045] = 0xff;
        assert!(looks_like_text(&late)); // anything wrong in the last three bytes is taken for a cut
        late[2044] = 0xff;
        assert!(!looks_like_text(&late));
        late[2044] = b'a';
        late[2500] = 0;
        assert!(looks_like_text(&late)); // only the first 2,048 bytes are looked at
    }

    const MULTIPART: &[(&str, &str)] = &[("Content-Type", "multipart/form-data; boundary=XyZ")];

    #[test]
    fn multipart_fields_are_parameters_and_a_file_is_its_name() {
        let seen = view("POST", "/submit", &[("Content-Type", r#"multipart/form-data; boundary="XyZ""#)], &form());
        assert_eq!(json::dumps(&seen["args"]), r#"["password=<redacted>", "q=1' union select password", "upload=../../shell.php"]"#);
        // What the form says comes first, what the file contains after it.
        assert_eq!(seen["body"], "q=1' union select password&upload=../../shell.php&password=hunter2&\u{fffd}png \u{1} union select");
        let read = multipart_form(&form(), b"XyZ");
        assert_eq!(read.said, "q=1' UNION SELECT password&upload=../../shell.php&password=hunter2");
        assert_eq!(read.contained, "\u{fffd}PNG\0\u{1} union select");
        // Without a usable boundary the body is read as text if it is text.
        assert!(view("POST", "/submit", &[("Content-Type", "multipart/form-data")], b"q=1' union select")["body"].as_str().unwrap().contains("union select"));
        assert_eq!(view("POST", "/submit", &[("Content-Type", "multipart/form-data; boundary=other")], &form())["body"], ""); // a file's bytes are in it
    }

    #[test]
    fn a_zero_byte_counts_in_what_a_request_says_and_not_in_a_file() {
        assert_eq!(view("POST", "/submit", MULTIPART, &form())["has_null"], false);
        assert_eq!(view("POST", "/submit", &[("Content-Type", "image/png")], b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")["has_null"], false);
        let field = [part(r#"form-data; name="file""#, b"report.pdf%00.php", ""), b"--XyZ--\r\n".to_vec()].concat();
        assert_eq!(view("POST", "/submit", MULTIPART, &field)["has_null"], true);
        assert_eq!(view("POST", "/submit", &[("Content-Type", "application/json")], br#"{"name": "a%00b"}"#)["has_null"], true);
        let loose = [b"a\x00b\r\n".to_vec(), part(r#"form-data; name="q""#, b"v", "")].concat(); // before the first delimiter
        assert_eq!(view("POST", "/submit", MULTIPART, &loose)["has_null"], true);
        assert_eq!(view("POST", "/submit", &[("Content-Type", "application/octet-stream")], b"text\x00")["has_null"], false);
        assert_eq!(view("POST", "/submit", &[("Content-Type", "text/plain")], b"text\x00")["has_null"], true);
    }

    #[test]
    fn multipart_bodies_as_clients_write_them() {
        let expected = fields(&[("q", "1' UNION SELECT password"), ("upload", "../../shell.php"), ("password", "hunter2")]);
        assert_eq!(multipart_form(&form(), b"XyZ").fields, expected);
        let lf_only: Vec<u8> = form().into_iter().filter(|&byte| byte != b'\r').collect();
        assert_eq!(multipart_form(&lf_only, b"XyZ").fields, expected);
        assert_eq!(multipart_form(&form()[..form().len() - b"--XyZ--\r\n".len()], b"XyZ").fields, expected); // no closing line
        assert_eq!(multipart_form(&[b"preamble\r\n".to_vec(), form(), b"epilogue".to_vec()].concat(), b"XyZ").fields, expected);
        assert_eq!(multipart_form(b"no parts at all", b"XyZ"), Form::default());
        assert_eq!(multipart_form(&part("FORM-DATA; NAME=plain; FileName*=utf-8''a.txt", b"x", ""), b"XyZ").fields, fields(&[("plain", "utf-8''a.txt")]));
        // A file without a field name has an empty name, and bytes use ASCII white space only.
        let odd = [part("form-data; filename=a.txt", b"x", ""), part("\x0b form-data ;\tname = \"sp aced\" ; x", b"v\xff\r\n", "")].concat();
        assert_eq!(multipart_form(&odd, b"XyZ").fields, fields(&[("", "a.txt"), ("sp aced", "v\u{fffd}\r\n")]));
    }

    #[test]
    fn a_delimiter_is_a_line_of_its_own() {
        let args = |body: &[u8]| json::dumps(&view("POST", "/submit", MULTIPART, body)["args"]);
        // The same bytes inside a value are part of the value.
        let hidden = [part(r#"form-data; name="a""#, b"x--XyZ--", ""), part(r#"form-data; name="q""#, b"1' union select", ""), b"--XyZ--\r\n".to_vec()].concat();
        assert_eq!(args(&hidden), r#"["a=x--xyz--", "q=1' union select"]"#);
        let crowded = [part(r#"form-data; name="a""#, &b"x--XyZ".repeat(200), ""), part(r#"form-data; name="q""#, b"1' union select", ""), b"--XyZ--\r\n".to_vec()].concat();
        assert!(args(&crowded).contains("q=1' union select"));

        let parts = |body: &'static [u8]| multipart_parts(body, b"B").into_iter().map(|part| String::from_utf8_lossy(part).into_owned()).collect::<Vec<_>>();
        assert_eq!(parts(b"--B\r\na\r\n--B--\r\n"), ["", "a\r\n", ""]);
        assert_eq!(parts(b"pre\n--B \t\nx\n--B--  \ny"), ["pre\n", "x\n", "y"]); // blanks after it, and what follows the closing line
        assert_eq!(parts(b"--B"), ["", ""]); // the end of the body ends the line
        assert_eq!(parts(b"--B--"), ["", ""]);
        assert_eq!(parts(b"a--B\r\n"), Vec::<String>::new()); // not at the start of a line
        assert_eq!(parts(b"--B x\r\n--Bx\r\n--B--x\r\n--B-\r\n--B\r"), Vec::<String>::new()); // nearly delimiters
        assert_eq!(parts(b"--B x\n--B\nv"), ["--B x\n", "v"]);
        assert_eq!(parts(b"\r--B\n"), Vec::<String>::new()); // a carriage return alone does not begin a line
        assert_eq!(multipart_parts(&b"--B\n".repeat(300), b"B").len(), MULTIPART_PARTS + 1);
        assert_eq!(multipart_parts(&b"--B\n".repeat(300), b"B").last().map(|rest| rest.len()), Some(4 * 100)); // the rest is the last part
    }

    #[test]
    fn nothing_in_a_multipart_body_is_left_unread() {
        let body_of = |body: &[u8]| view("POST", "/submit", MULTIPART, body)["body"].as_str().unwrap().to_string();
        // More parts than are taken apart: the rest is read as text.
        let many: Vec<u8> = (0..250).flat_map(|n| part(&format!(r#"form-data; name="n{n}""#), b"v", "")).collect();
        let seen = view("POST", "/submit", MULTIPART, &[many, part(r#"form-data; name="q""#, b"1' union select", ""), b"--XyZ--\r\n".to_vec()].concat());
        assert_eq!(seen["args"].as_array().map(Vec::len), Some(MULTIPART_PARTS));
        assert!(seen["body"].as_str().unwrap().contains("union select"));
        // A part without a name, text before the first line, a line that is nearly a delimiter.
        assert!(body_of(&[part("form-data", b"1' union select", ""), b"--XyZ--\r\n".to_vec()].concat()).contains("union select"));
        assert!(body_of(&[b"1' union select\r\n".to_vec(), part(r#"form-data; name="a""#, b"b", ""), b"--XyZ--\r\n".to_vec()].concat()).contains("union select"));
        assert!(body_of(b"--XyZ junk\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1' union select\r\n--XyZ--\r\n").contains("union select"));
        assert_eq!(body_of(b"only a preamble\r\n--XyZ--\r\n"), "only a preamble");
        assert_eq!(body_of(b"--XyZ\r\n\r\n--XyZ--\r\n \r\n"), "--xyz --xyz--"); // nothing but blank pieces: read as the text it is
    }

    #[test]
    fn a_quoted_parameter_does_not_turn_a_field_into_a_file() {
        let trick = [part(r#"form-data; name="q"; x="\"; filename="a""#, b"1' or 1=1--", ""), b"--XyZ--\r\n".to_vec()].concat();
        assert_eq!(json::dumps(&view("POST", "/submit", MULTIPART, &trick)["args"]), r#"["q=1' or 1=1--"]"#);
        let named = [part(r#"form-data; name="a;b\"c"; filename="x;y.php""#, b"<?php", ""), b"--XyZ--\r\n".to_vec()].concat();
        assert_eq!(multipart_form(&named, b"XyZ").fields, fields(&[("a;b\"c", "x;y.php")]));
        let texts = |parts: Vec<&[u8]>| parts.into_iter().map(|part| String::from_utf8_lossy(part).into_owned()).collect::<Vec<_>>();
        assert_eq!(texts(parameters(br#" a; b="x;y"; c="\";"; d"#)), [" a", r#" b="x;y""#, r#" c="\";""#, " d"]);
        assert_eq!(texts(parameters(br#"a="x;y"#)), [r#"a="x;y"#]); // a quotation mark that is never closed
        assert_eq!(texts(parameters(br#"a="x\"#)), [r#"a="x\"#]);
        assert_eq!(texts(parameters(b"")), [""]);
        assert_eq!(texts(parameters(b";;")), ["", "", ""]);
        assert_eq!(unquoted(br#""a\"b\\c" rest"#), br#"a"b\c"#);
        assert_eq!(unquoted(br#""unclosed\"#), br#"unclosed\"#);
        assert_eq!(unquoted(b"\""), b"");
    }

    #[test]
    fn what_is_kept_of_a_body_ends_where_a_credential_begins() {
        for (text, kept) in [
            ("user=alice&password=hunter2&x=1", "user=alice&password=<redacted>"),
            ("q=1&auth_token=", "q=1&auth_token=<redacted>"),
            // A decoded value may hold the characters that would end it: nothing after its start is kept.
            ("user=alice&password=correct&horse&battery", "user=alice&password=<redacted>"),
            (r#"{"user": "alice", "password": "correct&horse\"battery", "n": 1}"#, r#"{"user": "alice", "password": <redacted>"#),
            (r#"{"a": "x\"y", "api_key": 12345, "b": 2}"#, r#"{"a": "x\"y", "api_key": <redacted>"#),
            (r#"{"credentials": {"user": "a", "pass": "x"}, "b": 1}"#, r#"{"credentials": <redacted>"#),
            (r#""password" : "a b c" , "x": "y""#, r#""password" : <redacted>"#),
            (r#"q=1&x={"token": 5}&y=2"#, r#"q=1&x={"token": <redacted>"#),
            (r#"{"token":"#, r#"{"token":<redacted>"#),
            ("nothing here", "nothing here"),
            ("password", "password"),
            (r#"{"note": "my password is x"}"#, r#"{"note": "my password is x"}"#),
            ("가=1&비밀token=x&y", "가=1&비밀token=<redacted>"),
            (r#"{"가": 1, "token"  :   "x"}&password=y"#, r#"{"가": 1, "token"  :   <redacted>"#), // whichever comes first
            (r#"password=x&{"token": 1}"#, "password=<redacted>"),
        ] {
            assert_eq!(redact_body(text), kept, "{text}");
        }
    }

    #[test]
    fn a_host_longer_than_any_host_is_read_as_a_path() {
        let split = |target: &str| {
            let (path, query) = split_target(target);
            (path.into_owned(), query.into_owned())
        };
        let long = format!("http://a{}/x?y=1", "\u{301}\u{316}".repeat(15000));
        assert_eq!(split(&long), (long[..long.len() - 4].to_string(), "y=1".to_string()));
        assert_eq!(split("http://caf\u{e9}.test/x?y=1"), ("/x".to_string(), "y=1".to_string()));
        assert_eq!(split("https://shop.test/a/b?c=d"), ("/a/b".to_string(), "c=d".to_string()));
        let host = |length: usize| format!("http://{}\u{e9}/x", "a".repeat(length - 1));
        assert_eq!(split(&host(255)).0, "/x"); // 255 characters are a host still
        assert_eq!(split(&host(256)).0, host(256));
        assert_eq!(split(&format!("http://{}/x", "a".repeat(300))).0, "/x"); // and ASCII of any length
        assert_eq!(split(&format!("http://h/{}", "\u{e9}".repeat(300))).0, format!("/{}", "\u{e9}".repeat(300))); // the path does not count
        assert_eq!(split(&format!("http://h?{}", "\u{e9}".repeat(300))), ("/".to_string(), "\u{e9}".repeat(300)));
    }

    #[test]
    fn the_boundary_as_clients_write_it() {
        assert_eq!(boundary_of("multipart/form-data; boundary=XyZ"), b"XyZ");
        assert_eq!(boundary_of(r#"Multipart/Form-Data; charset=utf-8; BOUNDARY = "a b;c" ; x=y"#), b"a b");
        assert_eq!(boundary_of("multipart/form-data"), b"");
        assert_eq!(boundary_of("multipart/form-data; boundary="), b"");
        assert_eq!(boundary_of(&format!("multipart/form-data; boundary={}", "x".repeat(200))).len(), 200);
        assert_eq!(boundary_of(&format!("multipart/form-data; boundary={}", "x".repeat(201))), b"");
        assert_eq!(boundary_of("boundary=first; boundary=second"), b"second");
        assert_eq!(boundary_of("multipart/form-data; boundary=café€"), b"caf\xe9?");
        assert_eq!(boundary_of("a;\u{3000}Boundary\u{85}=\u{a0}x y\u{1c}; boundary=z"), b"x y"); // Python's white space
        assert_eq!(boundary_of(r#"a; boundary="unclosed; x"#), b"unclosed");
    }

    #[test]
    fn no_more_than_thirty_marks_in_a_row() {
        for text in ["plain", "한글 텍스트", "Tiếng Việt ế ệ ữ", "e\u{301}\u{302}\u{303}", "ภาษาไทย ก็ ที่ น้ำ", "हिन्दी क्षत्रिय", "العَرَبِيَّة"] {
            assert!(matches!(cap_marks(text), Cow::Borrowed(_)), "{text}");
        }
        assert!(matches!(cap_marks(&format!("a{}", "\u{301}".repeat(30))), Cow::Borrowed(_)));
        assert!(matches!(cap_marks(&"ｶﾞ".repeat(40)), Cow::Borrowed(_)));
        assert_eq!(cap_marks(&format!("a{}b", "\u{301}\u{316}".repeat(50))), format!("a{}b", "\u{301}\u{316}".repeat(15)));
        assert_eq!(cap_marks(&format!("x{}", "\u{ff9e}".repeat(40))), format!("x{}", "\u{ff9e}".repeat(30))); // becomes a mark when normalized
        assert_eq!(cap_marks(&format!("{}{}", "\u{f73}".repeat(31), "é".repeat(100))), format!("{}{}", "\u{f73}".repeat(30), "é".repeat(100)));
        assert_eq!(norm_text(&format!("A{}", "\u{301}".repeat(500)), MAX_FIELD, false), format!("á{}", "\u{301}".repeat(29)));
        assert_eq!(norm_path(&format!("/a{}/b", "%CC%81".repeat(40))).0, format!("/á{}/b", "\u{301}".repeat(29)));
    }

    #[test]
    fn secret_headers_are_joined_in_the_order_they_are_written() {
        let sent = [("X-Api-Key", "k"), ("Cookie", "c"), ("Authorization", "a"), ("Host", "h")];
        assert_eq!(view("GET", "/?q=1", &sent, b"")["_secrets"], "a c  k   q=1");
    }

    #[test]
    fn long_numeric_references_are_settled() {
        let nines = "9".repeat(5000);
        let zeros = "0".repeat(5000);
        assert_eq!(unescape(&format!("x&#{nines};y&#{nines}z")), "x\u{fffd}y\u{fffd}z");
        assert_eq!(unescape(&format!("&#{zeros}65;&#{zeros}65&#{zeros};&#{zeros}x41;")), "AA\u{fffd}\u{fffd}x41;");
        assert_eq!(unescape("&#00000000;&#12345678&#1234567;&#01234567;&#012345678;"), "\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}");
        assert_eq!(unescape("&#0;&#00;&#0a&#00a&#"), "\u{fffd}\u{fffd}\u{fffd}a\u{fffd}a&#");
        assert_eq!(norm_text(&format!("a&#{};b", "1".repeat(9000)), MAX_FIELD, false), "a\u{fffd}b");
    }

    #[test]
    fn layers_comments_and_invisible_characters() {
        assert_eq!(decode_layers("%2527"), "'");
        assert_eq!(decode_layers("%252527"), "'");
        assert_eq!(decode_layers("%25252527"), "%27"); // three rounds and no more
        assert_eq!(decode_layers("&amp;amp;amp;lt;"), "&lt;");
        assert_eq!(decode_layers("%26lt%3B"), "<");
        assert!(matches!(decode_layers("a=1&b=2"), Cow::Borrowed(_)));
        assert_eq!(norm_text("un/**/ion sel/* x */ect /*/ 1 /* open", MAX_FIELD, false), "un ion sel ect /*/ 1 /* open");
        assert_eq!(norm_text("a/\u{200b}*b*\u{feff}/c", MAX_FIELD, false), "a c"); // the comment appears once they are gone
        assert_eq!(norm_text("\u{e0041}A\u{2060}B\u{200f}\0C", MAX_FIELD, false), "ab c");
        assert_eq!(norm_text(" \u{85}A\u{1c}\u{a0} B\n", MAX_FIELD, false), "a b");
        assert_eq!(norm_text("a+b", MAX_FIELD, true), "a b");
        assert_eq!(norm_text("a+b", MAX_FIELD, false), "a+b");
        assert_eq!(norm_text("abcdef", 3, false), "abc");
        assert_eq!(norm_text("%41%42%43", 3, false), "a"); // the limit is on the text as sent
        assert_eq!(norm_text("ΟΔΟΣ İ ẞ", MAX_FIELD, false), "οδος i\u{307} ß");
    }

    #[test]
    fn names_lose_an_index() {
        for (key, expected) in [("a[]", "a"), ("a[12]", "a"), ("a[١٢]", "a"), ("a[1][2]", "a[1]"), ("a[x]", "a[x]"), ("a]", "a]"), ("[]", ""),
            ("a[[]", "a["), ("a[]]", "a[]]"), ("a[²]", "a[²]"), ("a", "a")] {
            assert_eq!(without_index(key), expected, "{key}");
        }
    }

    #[test]
    fn hexish_is_the_regular_expression() {
        for segment in ["deadbeef", "0123456789abcdef0", "deadbeef\n", "123e4567-e89b-12d3-a456-426614174000", "123e4567-e89b-12d3-a456-426614174000\n"] {
            assert!(hexish(segment), "{segment:?}");
        }
        for segment in ["", "deadbee", "DEADBEEF", "deadbeeg", "deadbeef\n\n", "\ndeadbeef", "deadbeef ", "123e4567-e89b-12d3-a456-42661417400",
            "123e4567-e89b-12d3-a456-4266141740000", "123e4567e-89b-12d3-a456-426614174000", "123e4567-e89b-12d3-a456_426614174000",
            "--------------------------------------", "deadbeef-dead-beef-dead-beefdeadbee\n\n"] {
            assert!(!hexish(segment), "{segment:?}");
        }
    }

    #[test]
    fn the_view_command_reads_lines() {
        let input = concat!(
            r#"{"method": "post", "target": "/a?b=1", "headers": [["Content-Type", "text/plain"]], "body_b64": "SGkgIFRoZXJl", "ip": "198.51.100.1"}"#,
            "\n\n[]\n",
            r#"{"method": "GET", "target": "/", "ip": 5}"#,
            "\n",
            r#"{"method": "GET", "target": "/", "ip": "a", "body_b64": "!"}"#,
            "\n",
            r#"{"method": "GET", "target": "/é", "ip": "a"}"#
        );
        let mut output = Vec::new();
        view_lines(input.as_bytes(), &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 6);
        assert!(lines[0].starts_with(r#"{"principals": ["ip:198.51.100.1", "fp:"#), "{}", lines[0]);
        assert!(lines[0].contains(r#""body": "hi there""#) && lines[0].contains(r#""length": 9"#), "{}", lines[0]);
        assert!(lines[1].starts_with(r#"{"error": "not JSON"#), "{}", lines[1]);
        assert_eq!(lines[2], r#"{"error": "not a JSON object"}"#);
        assert_eq!(lines[3], r#"{"error": "\"ip\" is not a string"}"#);
        assert_eq!(lines[4], r#"{"error": "\"body_b64\" is not standard base64"}"#);
        assert!(lines[5].contains(r#""path": "/é""#), "{}", lines[5]);
    }

    #[test]
    fn base64_is_the_standard_one() {
        assert_eq!(base64("").as_deref(), Some(&b""[..]));
        assert_eq!(base64("Zg==").as_deref(), Some(&b"f"[..]));
        assert_eq!(base64("Zm8=").as_deref(), Some(&b"fo"[..]));
        assert_eq!(base64("Zm9v").as_deref(), Some(&b"foo"[..]));
        assert_eq!(base64("Zm9vYg").as_deref(), Some(&b"foob"[..]));
        assert_eq!(base64("/+8AAQ==").as_deref(), Some(&b"\xff\xef\x00\x01"[..]));
        assert_eq!(base64("Z"), None);
        assert_eq!(base64("Zm9v-_"), None);
        assert_eq!(base64("Zm 9v"), None);
    }

    #[test]
    fn what_cannot_be_read_says_so() {
        let read = unreadable("gét\u{df}", "198.51.100.9", "ValueError");
        assert_eq!(read.principals, ["ip:198.51.100.9", "fp:unreadable"]);
        assert_eq!(
            json::dumps(&read.view),
            concat!(
                r#"{"method": "GÉTSS", "path": "/", "path_clean": "/", "path_template": "/", "query": "", "target": "/", "body": "", "#,
                r#""headers": {}, "ua": "", "host": "", "content_type": "", "param_names": [], "args": [], "route": "/", "length": 0, "#,
                r#""has_null": false, "ip": "198.51.100.9", "unreadable": "ValueError", "_secrets": ""}"#
            )
        );
    }

    /// Run with `cargo test --release -- --ignored --nocapture timing` to see how long a request takes.
    #[test]
    #[ignore = "a measurement, not a check"]
    fn timing() {
        let browser = headers(&[
            ("Host", "shop.example"),
            ("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36"),
            ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"),
            ("Accept-Language", "en-GB,en;q=0.9"),
            ("Accept-Encoding", "gzip, deflate, br, zstd"),
            ("Cookie", "session=0123456789abcdef; theme=dark"),
            ("Referer", "https://shop.example/products"),
            ("Connection", "keep-alive"),
        ]);
        let hostile_body = format!("q=%26%2337%3B2527+un%2F**%2Fion&x={}&y=&#{};&z=%c0%af{}", "ｓｅｌｅｃｔ\u{200b}".repeat(40), "9".repeat(300), "&amp;lt;".repeat(60));
        let json_body = format!("{{{}\"z\": [{}]}}", (0..150).map(|n| format!("\"k{n}\": \"v\\u00e9{n}\", ")).collect::<String>(), "[".repeat(50) + &"]".repeat(50));
        let form = headers(&[("Content-Type", "application/x-www-form-urlencoded"), ("User-Agent", "Mozilla/5.0 &copy; /* x */ ＡＢＣ")]);
        let kind = headers(&[("Content-Type", "application/json")]);
        type Case<'a> = (&'a str, &'a str, &'a [(String, String)], &'a [u8]);
        let cases: [Case; 5] = [
            ("ordinary: ASCII path and query, eight headers, no body", "/api/search?q=red+shoes&page=2&sort=price", &browser, b""),
            ("ordinary: a path alone", "/products/48213", &browser, b""),
            ("hostile target", "/a/..%2f..%2f%252e%252e/etc/passwd;v=1/%c0%af?q=1%2527+ｕｎｉｏｎ/**/select&#x20;&amp;lt;&percnt;00&ΟΔΟΣ=İ&x=&#99999999999;", &browser, b""),
            ("hostile form body of 1.4 kB", "/login", &form, hostile_body.as_bytes()),
            ("JSON body of 150 members", "/api", &kind, json_body.as_bytes()),
        ];
        for (name, target, sent, body) in cases {
            let rounds = 200_000;
            let started = std::time::Instant::now();
            let mut total = 0usize;
            for _ in 0..rounds {
                let read = http_view("GET", std::hint::black_box(target), sent, body, "203.0.113.7");
                total += read.principals.len();
            }
            let each = started.elapsed().as_nanos() as f64 / rounds as f64;
            println!("{each:>9.0} ns  {name}  ({total})");
        }
    }
}
