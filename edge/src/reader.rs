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
use std::collections::{HashMap, HashSet};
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
const REDACTED: &str = "<redacted>";
/// `events.INSPECTED_BYTES`: how much of a body is read, from its start.
const INSPECTED_BYTES: usize = 65536;
/// `events.TEXT_TYPES`: what a content type contains when it names text.
const TEXT_TYPES: [&str; 5] = ["json", "x-www-form-urlencoded", "xml", "text/", "graphql"];
/// `events.MULTIPART_PARTS`.
const MULTIPART_PARTS: usize = 200;
/// `events.DISPOSITION_BYTES`: how much of a Content-Disposition line is read.
const DISPOSITION_BYTES: usize = 2048;
/// `events.FILE_NAMES`: how many file names of one part are read as fields.
const FILE_NAMES: usize = 4;

/// What the engine reads in a request.
#[derive(Debug, Clone, PartialEq)]
pub struct Read {
    /// `event.principals`: `ip:<address>` and `fp:<fingerprint>`.
    pub principals: Vec<String>,
    /// `event.view`: an object whose keys are in the order Python's dict has them.
    pub view: Value,
    /// `event.respelled`: parameters whose value was sent in another spelling than the view has.
    pub respelled: Vec<String>,
    /// `events.more(args, body)`: what rules about `args` see besides.
    pub more: Vec<String>,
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

/// Like normalize._fold_comments, preserve value boundaries and conditional SQL.
fn without_comments(text: &str) -> Cow<'_, str> {
    if !text.contains("/*") { return Cow::Borrowed(text) }
    let mut out = String::with_capacity(text.len());
    for mut part in text.split_inclusive(['&', ';', '"', '\r', '\n']) {
        while let Some(at) = part.find("/*") {
            let body = &part[at + 2..];
            let Some(end) = body.find("*/") else { break };
            out.push_str(&part[..at]);
            out.push(' ');
            let inside = &body[..end];
            if let Some(code) = inside.strip_prefix('!').or_else(|| inside.strip_prefix("M!"))
                .or_else(|| inside.strip_prefix("m!")) {
                let digits = code.bytes().take_while(u8::is_ascii_digit).count();
                out.push_str(if matches!(digits, 5 | 6) { &code[digits..] } else { code });
                out.push(' ');
            }
            part = &body[end + 2..];
        }
        out.push_str(part);
    }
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

/// `events._credential`: whether a parameter is named like a credential, by its name as it was sent
/// and as it reads once normalized. `tok%2565n` and a full-width `token` are `token` in what is kept,
/// and a name is cut to 128 characters among the parameters but not in the query, so the word may
/// stand only in what one of the two keeps. The value must not be kept beside either.
///
/// `cut` is `norm_text(name, 128)` where the caller has it: for a name of no more than 128
/// characters that is `norm_text(name)`, which reads its text only as far as its limit.
fn credential(name: &str, cut: Option<&str>) -> bool {
    names_secret(&text::lower(name))
        || match cut {
            Some(cut) if text::len(name) <= 128 => names_secret(cut),
            _ => names_secret(&norm_text(name, MAX_FIELD, false)),
        }
}

/// `events._query`: the query as its pairs put together again, twice: as rules see it, and as it is
/// kept, where the value of a parameter whose name looks like a credential is replaced. The second
/// is None when it is the first.
fn query_of(pairs: &[(String, String)]) -> (String, Option<String>) {
    let secret = |name: &str| credential(name, None);
    let mut seen = String::new();
    let mut kept: Option<String> = None;
    for (at, (name, value)) in pairs.iter().enumerate() {
        if at > 0 {
            seen.push('&');
            if let Some(kept) = kept.as_mut() {
                kept.push('&');
            }
        }
        if secret(name) {
            // From here on what is kept is another text than what is seen.
            let kept = kept.get_or_insert_with(|| seen.clone());
            kept.push_str(name);
            kept.push('=');
            kept.push_str(REDACTED);
        } else if let Some(kept) = kept.as_mut() {
            kept.push_str(name);
            kept.push('=');
            kept.push_str(value);
        }
        seen.push_str(name);
        seen.push('=');
        seen.push_str(value);
    }
    (seen.clone(), kept.filter(|kept| *kept != seen))
}

/// `_INDEX.sub("", key)`: a name without the `[]` or `[3]` it ends in.
fn without_index(key: &str) -> &str {
    let Some(inner) = key.strip_suffix(']') else { return key };
    inner.trim_end_matches(text::is_decimal).strip_suffix('[').unwrap_or(key)
}

/// `_BOUNDARY`: what a boundary that is not quoted is made of.
fn in_boundary(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'\'' | b'+' | b'_' | b'-' | b'.')
}

/// `_BOUNDARY_QUOTED`: what a quoted one may hold besides.
fn in_quoted_boundary(byte: u8) -> bool {
    in_boundary(byte) || matches!(byte, b'(' | b')' | b',' | b'/' | b':' | b'=' | b'?' | b' ')
}

/// `events.boundary_of`: the boundary of a `multipart/form-data` content type, as the bytes it is in
/// the body: empty unless the header names one, once, in a way every reader takes alike.
///
/// The media type (before the first `;`) is `multipart/form-data` and nothing else. One parameter
/// has a name that begins with `boundary`, the name is `boundary`, and it has a `=` with nothing
/// before it and nothing before the value: a token of the characters a boundary is made of, or a quoted string of them
/// that closes and does not end in a blank. No more than 200 characters. A body under any other
/// header is not taken apart: it is read as text, whole.
pub fn boundary_of(content_type: &str) -> Vec<u8> {
    const BLANKS: [char; 2] = [' ', '\t'];
    let (media, rest) = content_type.split_once(';').unwrap_or((content_type, ""));
    if text::lower(media.trim_matches(BLANKS)) != "multipart/form-data" {
        return Vec::new();
    }
    let mut boundary: Option<&str> = None;
    for parameter in rest.split(';') {
        let (written, value) = parameter.split_once('=').map_or((parameter, None), |(name, value)| (name, Some(value)));
        let name = text::lower(written.trim_matches(BLANKS));
        if !name.starts_with("boundary") {
            continue;
        }
        let spaced = written != written.trim_end_matches(BLANKS);
        let Some(value) = value.filter(|_| name == "boundary" && boundary.is_none() && !spaced) else { return Vec::new() };
        let value = value.trim_end_matches(BLANKS);
        // Whatever is not ASCII is in neither set of characters, and is no quotation mark.
        let bytes = value.as_bytes();
        let named = if bytes.first() == Some(&b'"') {
            let closed = bytes.len() >= 3 && bytes[bytes.len() - 1] == b'"' && bytes[bytes.len() - 2] != b' ';
            if !closed || !bytes[1..bytes.len() - 1].iter().copied().all(in_quoted_boundary) {
                return Vec::new();
            }
            &value[1..value.len() - 1]
        } else if bytes.is_empty() || !bytes.iter().copied().all(in_boundary) {
            return Vec::new();
        } else {
            value
        };
        boundary = Some(named);
    }
    boundary.filter(|boundary| (1..=200).contains(&boundary.len())).map_or_else(Vec::new, |boundary| boundary.as_bytes().to_vec())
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

/// `events._parameters`: the text split at the semicolons outside quoted strings, where a backslash
/// keeps a quotation mark from ending the string.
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

/// What a parameter of a Content-Disposition says: the bytes as sent, or a quoted string read.
pub(crate) type Parameter<'a> = Cow<'a, [u8]>;

/// `events._disposition`: the `name` and the file names a part's Content-Disposition gives it, read
/// the forgiving way: any line that begins like one, parameters in any spelling, no more than four
/// file names. For a part that is not written the plain way, of which everything is read anyway.
pub(crate) fn disposition(head: &[u8]) -> (Option<Parameter<'_>>, Vec<Parameter<'_>>) {
    let mut name = None;
    let mut filenames = Vec::new();
    for line in head.split(|&byte| byte == b'\n') {
        let line = text::bytes_strip(line);
        let line = &line[..line.len().min(DISPOSITION_BYTES)];
        if line.len() < 20 || !line[..20].eq_ignore_ascii_case(b"content-disposition:") {
            continue;
        }
        for parameter in parameters(&line[20..]) {
            let (key, value) = text::bytes_partition(parameter, b"=").unwrap_or((parameter, b""));
            let (key, value) = (text::bytes_strip(key), text::bytes_strip(value));
            let value = if value.first() == Some(&b'"') { Cow::Owned(unquoted(value)) } else { Cow::Borrowed(value) };
            if key.eq_ignore_ascii_case(b"name") {
                name = Some(value);
            } else if (key.eq_ignore_ascii_case(b"filename") || key.eq_ignore_ascii_case(b"filename*")) && filenames.len() < FILE_NAMES {
                filenames.push(value);
            }
        }
    }
    (name, filenames)
}

/// `_TOKEN`: what the name of a header and a value that is not quoted are made of.
fn in_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
}

/// `_NOT_IN_A_LINE`: control bytes other than the tab.
fn not_in_a_line(byte: u8) -> bool {
    byte < 9 || (10..32).contains(&byte) || byte == 127
}

/// A part written the plain way (`events._plain`), taken apart: what its Content-Disposition says,
/// its header, its content.
#[derive(Debug, PartialEq)]
pub(crate) struct Plain<'a> {
    pub name: &'a [u8],
    pub filename: Option<&'a [u8]>,
    /// `filename*`.
    pub extended: Option<&'a [u8]>,
    pub head: &'a [u8],
    pub content: &'a [u8],
}

/// `events._plain`: a part written the way HTTP clients write one, or None for any other part.
///
/// Plain is: header lines that end in CR LF, each `Name: value` with nothing before the name or the
/// colon and no control byte but the tab, an empty line after them; one Content-Disposition line of
/// no more than 2,048 bytes after the colon, `form-data` and then `name`, `filename`, `filename*`,
/// each at most once, each `key=value` with nothing around the `=`, the value a token or (not for
/// `filename*`) a quoted string with no quotation mark or backslash in it and no semicolon; and a
/// `name` among them.
///
/// A header written any other way is read differently by different applications, so only a plain
/// part can be a file whose content is left unread.
pub(crate) fn plain(part: &[u8]) -> Option<Plain<'_>> {
    /// `bytes.strip(b" \t")`.
    fn stripped(text: &[u8]) -> &[u8] {
        let start = text.iter().take_while(|byte| matches!(byte, b' ' | b'\t')).count();
        let end = text.len() - text[start..].iter().rev().take_while(|byte| matches!(byte, b' ' | b'\t')).count();
        &text[start..end]
    }
    let end = text::bytes_find(part, b"\r\n\r\n")?;
    let head = &part[..end];
    let mut disposition: Option<&[u8]> = None;
    let mut rest = head;
    loop {
        // `part[:end].split(b"\r\n")`: every line, also an empty one.
        let (line, more) = match text::bytes_find(rest, b"\r\n") {
            Some(at) => (&rest[..at], Some(&rest[at + 2..])),
            None => (rest, None),
        };
        let (name, value) = text::bytes_partition(line, b":")?;
        if name.is_empty() || !name.iter().copied().all(in_token) || line.iter().copied().any(not_in_a_line) {
            return None;
        }
        if name.eq_ignore_ascii_case(b"content-disposition") {
            if disposition.is_some() || value.len() > DISPOSITION_BYTES {
                return None;
            }
            disposition = Some(value);
        }
        match more {
            Some(more) => rest = more,
            None => break,
        }
    }
    let mut pieces = disposition?.split(|&byte| byte == b';');
    if !stripped(pieces.next().unwrap_or(b"")).eq_ignore_ascii_case(b"form-data") {
        return None;
    }
    let (mut name, mut filename, mut extended) = (None, None, None);
    for piece in pieces {
        let (key, value) = text::bytes_partition(stripped(piece), b"=")?;
        let slot = if key.eq_ignore_ascii_case(b"name") {
            &mut name
        } else if key.eq_ignore_ascii_case(b"filename") {
            &mut filename
        } else if key.eq_ignore_ascii_case(b"filename*") {
            &mut extended
        } else {
            return None;
        };
        if slot.is_some() {
            return None;
        }
        let quoted = value.first() == Some(&b'"') && !key.eq_ignore_ascii_case(b"filename*");
        let value = if quoted {
            if value.len() < 2 || value[value.len() - 1] != b'"' || value[1..value.len() - 1].iter().any(|byte| matches!(byte, b'"' | b'\\')) {
                return None;
            }
            &value[1..value.len() - 1]
        } else if value.is_empty() || !value.iter().copied().all(in_token) {
            return None;
        } else {
            value
        };
        *slot = Some(value);
    }
    Some(Plain { name: name?, filename, extended, head, content: &part[end + 4..] })
}

/// `events._is_a_file`: whether the parameters of a plain part make it a file to every application:
/// a `filename` that is not empty, and no `filename*` that some would read as an empty one
/// (`charset'language'name` with a charset and a name). `filename*` alone does not make a file.
pub(crate) fn is_a_file(filename: Option<&[u8]>, extended: Option<&[u8]>) -> bool {
    if filename.is_none_or(<[u8]>::is_empty) {
        return false;
    }
    let Some(extended) = extended else { return true };
    let pieces: Vec<&[u8]> = extended.split(|&byte| byte == b'\'').collect();
    pieces.len() == 3 && !pieces[0].is_empty() && !pieces[2].is_empty()
}

/// The value of a digit of base64, or None for any other byte.
fn base64_digit(byte: u8) -> Option<u32> {
    match byte {
        b'A'..=b'Z' => Some(u32::from(byte - b'A')),
        b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// `events._decoded`: what the content of a part is to an application that follows the part's
/// Content-Transfer-Encoding: for each such line (read the forgiving way), once for each encoding,
/// in the order the lines appear.
///
/// base64 is read forgivingly: whatever is no digit is skipped, the first `=` ends it, and a single
/// digit left over at the end says nothing. Quoted-printable: `=XX` is the byte, `=` before the end
/// of a line is nothing, everything else stays.
pub(crate) fn decoded(head: &[u8], content: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    for line in head.split(|&byte| byte == b'\n') {
        let line = text::bytes_strip(line);
        if line.len() < 26 || !line[..26].eq_ignore_ascii_case(b"content-transfer-encoding:") {
            continue;
        }
        let how = text::bytes_strip(&line[26..]).to_ascii_lowercase();
        if seen.contains(&how) {
            continue;
        }
        if how == b"base64" {
            let digits: Vec<u32> = content.iter().take_while(|&&byte| byte != b'=').filter_map(|&byte| base64_digit(byte)).collect();
            let mut bytes = Vec::with_capacity(digits.len() / 4 * 3 + 2);
            for group in digits.chunks(4) {
                let word = group.iter().fold(0u32, |word, digit| word << 6 | digit) << (6 * (4 - group.len()));
                // Four digits are three bytes, three are two, two are one, and one is none.
                bytes.extend_from_slice(&word.to_be_bytes()[1..group.len().max(1)]);
            }
            out.push(bytes);
        } else if how == b"quoted-printable" {
            let hex = |byte: u8| (byte as char).to_digit(16);
            let mut bytes = Vec::with_capacity(content.len());
            let mut at = 0;
            while at < content.len() {
                if content[at] == b'=' {
                    let after = &content[at + 1..];
                    if after.first() == Some(&b'\n') {
                        at += 2;
                        continue;
                    }
                    if after.starts_with(b"\r\n") {
                        at += 3;
                        continue;
                    }
                    if let (Some(high), Some(low)) = (after.first().and_then(|&byte| hex(byte)), after.get(1).and_then(|&byte| hex(byte))) {
                        bytes.push((high * 16 + low) as u8);
                        at += 3;
                        continue;
                    }
                }
                bytes.push(content[at]);
                at += 1;
            }
            out.push(bytes);
        }
        seen.insert(how);
    }
    out
}

/// What `events.multipart_form` reads in a `multipart/form-data` body.
#[derive(Debug, Default, PartialEq)]
pub struct Form {
    /// The fields as (name, value). For a file the value is the name it was sent under; what it
    /// contains is not read. A part that is not a file for certain is a field, what its content is
    /// when decoded another, and each of its file names one more.
    pub fields: Vec<(String, String)>,
    /// What the form says, as one text: the fields as `name=value&...`, then whatever in the body
    /// is no part a form would have (text before the first delimiter, parts without a name) and
    /// the headers of the parts that are not written the plain way.
    pub said: String,
}

/// `events.multipart_form`.
///
/// A part is a file, and its content is left unread, only if it is written the plain way (`plain`)
/// in a form that is plain all through, and has a file name every application takes for one
/// (`is_a_file`). Any other part is read as a field: its content, its content decoded where the part
/// names an encoding (`decoded`), its file names, and its header too if that is not plain.
///
/// Plain all through: nothing before the first delimiter, every part plain and without anything in
/// its content that could be a delimiter to somebody, nothing after the last part but perhaps an
/// empty rest. A part is where it is only if every reader took the parts before it apart alike: one
/// part whose header never ends is, to an application that reads on to the next empty line, the
/// owner of the next part's content, file or not.
///
/// A part that names a file by a name that is not empty, and is not one for certain, is read
/// without its zero bytes: to some application it is a file, and files are made of them. One that is
/// written out (`%00`) is still in what is read.
pub fn multipart_form(body: &[u8], boundary: &[u8]) -> Form {
    let parts = multipart_parts(body, boundary);
    let marker = [b"--", boundary].concat();
    let blank = |part: &[u8]| text::bytes_strip(part).is_empty();
    let lossy = |bytes: &[u8]| text::decode_utf8(bytes).into_owned();
    let mut form = Form::default();
    let mut loose: Vec<&[u8]> = parts.first().copied().filter(|part| !blank(part)).into_iter().collect();
    let read: Vec<Option<Plain<'_>>> = parts.iter().skip(1).map(|part| plain(part)).collect();
    let last = read.len().saturating_sub(1);
    let whole = loose.is_empty()
        && read.iter().enumerate().all(|(at, part)| {
            part.as_ref().is_some_and(|part| text::bytes_find(part.content, &marker).is_none()) || (at == last && parts.last().is_some_and(|rest| blank(rest)))
        });
    for (&part, read) in parts.iter().skip(1).zip(read) {
        let (name, filenames, head, content, certain): (Parameter<'_>, Vec<Parameter<'_>>, &[u8], &[u8], bool);
        if let Some(read) = read {
            name = Cow::Borrowed(read.name);
            filenames = [read.filename, read.extended].into_iter().flatten().map(Cow::Borrowed).collect();
            (head, content) = (read.head, read.content);
            certain = whole && is_a_file(read.filename, read.extended);
        } else {
            // The header ends at the first empty line, whichever way its lines end: the earlier of
            // LF CR LF and LF LF. Without one the part has no header block.
            let split = match (text::bytes_find(part, b"\n\r\n"), text::bytes_find(part, b"\n\n")) {
                (Some(crlf), lf) if lf.is_none_or(|lf| crlf < lf) => Some((&part[..crlf], &part[crlf + 3..])),
                (_, Some(lf)) => Some((&part[..lf], &part[lf + 2..])),
                _ => None,
            };
            let (named, files) = split.map_or((None, Vec::new()), |(head, _)| disposition(head));
            if named.is_none() && files.is_empty() {
                if !blank(part) {
                    loose.push(part);
                }
                continue;
            }
            (head, content) = split.unwrap_or((part, &b""[..]));
            loose.push(head);
            name = named.unwrap_or(Cow::Borrowed(b""));
            filenames = files;
            certain = false;
        }
        let content = content.strip_suffix(b"\r\n").or_else(|| content.strip_suffix(b"\n")).unwrap_or(content);
        let key = lossy(&name);
        if !certain {
            // What a part that names a file says, read as a field: without its zero bytes. It names
            // one by a name that is not empty (an empty one makes a field of it to several), and
            // `charset'language'name` names what stands after its second apostrophe.
            let named = filenames.iter().any(|name| {
                let mut apostrophes = name.iter().enumerate().filter(|(_, &byte)| byte == b'\'').map(|(at, _)| at);
                match (apostrophes.next(), apostrophes.next()) {
                    (Some(_), Some(second)) => second + 1 < name.len(),
                    _ => !name.is_empty(),
                }
            });
            let said = |bytes: &[u8]| if !named || !bytes.contains(&0) { lossy(bytes) } else { lossy(&bytes.iter().copied().filter(|&byte| byte != 0).collect::<Vec<u8>>()) };
            form.fields.push((key.clone(), said(content)));
            form.fields.extend(decoded(head, content).iter().map(|bytes| (key.clone(), said(bytes))));
        }
        form.fields.extend(filenames.iter().map(|filename| (key.clone(), lossy(filename))));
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
    form
}

/// `events._says_null`: a zero byte in the beginning of a body: the byte, one written as `%00`, or,
/// in what begins like JSON (after a byte order mark and white space), one written the way JSON
/// writes it.
fn says_null(text: &str) -> bool {
    has_null(text) || (matches!(text.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']).as_bytes().first(), Some(b'{' | b'[')) && json_null(text))
}

/// `_JSON_NULL.search(text)`: `\u0000` after an even number of backslashes. After an odd number the
/// backslash before the `u` is itself escaped, and the text says a backslash and "u0000". So: a
/// `u0000` with an odd number of backslashes right before it.
fn json_null(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut from = 0;
    while let Some(found) = text::bytes_find(&bytes[from..], b"u0000") {
        let at = from + found;
        if bytes[..at].iter().rev().take_while(|&&byte| byte == b'\\').count() % 2 == 1 {
            return true;
        }
        from = at + 1;
    }
    false
}

/// `events._request_args`: the request's parameters as `name=value`, from the query, a form body,
/// the fields of a multipart body or the top level of a JSON body, sorted. `pairs` is `parse_qsl` of
/// the query; `any_json` reads a body that begins like JSON as JSON whatever its content type says.
///
/// Twice: whole, for rules, and for keeping, with the value of a parameter whose name looks like a
/// credential replaced. An attack is sent in whichever parameter is weak, and that may well be one
/// called `token`; what is written down still has `<redacted>` there. The second is None when it
/// is the first. The third names the parameters whose value was sent in another spelling, the fourth those whose value has
/// several lines.
pub fn request_args(
    pairs: &[(String, String)],
    body_text: &str,
    content_type: &str,
    fields: &[(String, String)],
    any_json: bool,
) -> (Vec<String>, Option<Vec<String>>, Vec<String>, Vec<String>) {
    const MOST: usize = 200;
    const LONGEST: usize = 200;
    let mut seen: Vec<String> = Vec::new();
    let mut kept: Option<Vec<String>> = None;
    let mut respelled: Vec<String> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    // `text`: the value was sent as text. A number in JSON has no other spelling.
    let mut add = |name: &str, value: &str, text: bool| {
        let cut = norm_text(name, 128, false);
        let key = without_index(&cut);
        if key.is_empty() {
            return;
        }
        let read = norm_text(value, LONGEST, false);
        if text && text::prefix(value, LONGEST) != read {
            respelled.push(key.to_string());
        }
        if text && several_lines(value) {
            lines.push(key.to_string());
        }
        let said = [key, "=", &read].concat();
        if names_secret(key) || credential(name, Some(&cut)) {
            // From here on what is kept is another list than what is seen.
            kept.get_or_insert_with(|| seen.clone()).push([key, "=", REDACTED].concat());
        } else if let Some(kept) = kept.as_mut() {
            kept.push(said.clone());
        }
        seen.push(said);
    };
    for (name, value) in pairs.iter().take(MOST) {
        add(name, value, true);
    }
    // Only the first 200 pairs count, the query's first; a body is not read for pairs that would not.
    let mut left = MOST.saturating_sub(pairs.len());
    for (name, value) in fields.iter().take(left) {
        add(name, value, true);
    }
    left = left.saturating_sub(fields.len());
    // Each way that the type names: what is called `x-www-form-urlencoded+json` is the one to some applications and the other to others.
    if left > 0 && content_type.contains("urlencoded") {
        let form = urllib::parse_qsl(text::prefix(body_text, MAX_FIELD));
        for (name, value) in form.iter().take(left) {
            add(name, value, true);
        }
        left = left.saturating_sub(form.len());
    }
    if left > 0 && (content_type.contains("json") || any_json) && body_text.starts_with('{') {
        let members = json::loads_object(text::prefix(body_text, MAX_FIELD)).unwrap_or_default();
        for (name, value, text) in members.iter().filter_map(|(name, member)| Some((name, member.str()?, matches!(member, json::Member::Text(_))))).take(left) {
            add(name, &value, text);
        }
    }
    let sorted = |mut args: Vec<String>| {
        args.sort_unstable();
        args.dedup();
        args
    };
    let seen = sorted(seen);
    let kept = kept.map(sorted).filter(|kept| *kept != seen);
    (seen, kept, sorted(respelled), sorted(lines))
}

/// `events._address`: the address that a host written in numbers stands for, in the usual four decimals. `0177.1`, `0x7f000001`,
/// `2130706433` and `[::ffff:7f00:1]` all lead back to the machine itself.
fn address(host: &str) -> Option<String> {
    let host = host.strip_prefix('[').unwrap_or(host);
    let host = host.strip_suffix(']').unwrap_or(host);
    let digits = |text: &str, base: u32, most: usize| text.len() <= most && text.chars().all(|c| c.is_digit(base) && !c.is_ascii_uppercase());
    let mut mapped = String::new();
    let host = match host {
        "::" => return Some("0.0.0.0".to_string()),
        "::1" => return Some("127.0.0.1".to_string()),
        _ => match host.strip_prefix("::ffff:") {
            None => host,
            Some(rest) => match rest.split_once(':') {
                None => rest,
                Some((high, low)) => {
                    if high.is_empty() || low.is_empty() || !digits(high, 16, 4) || !digits(low, 16, 4) {
                        return None;
                    }
                    mapped.push_str(&format!("0x{high:0>4}{low:0>4}"));
                    &mapped
                }
            },
        },
    };
    let parts: Vec<&str> = host.strip_suffix('.').unwrap_or(host).split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    let mut total: u64 = 0;
    for (n, part) in parts.iter().enumerate() {
        let (text, base, most) = if let Some(hex) = part.strip_prefix("0x") {
            (hex.trim_start_matches('0'), 16, 8)
        } else if part.starts_with('0') {
            (part.trim_start_matches('0'), 8, 11)
        } else if part.is_empty() {
            return None;
        } else {
            (*part, 10, 10)
        };
        if !digits(text, base, most) {
            return None;
        }
        let number = if text.is_empty() { 0 } else { u64::from_str_radix(text, base).ok()? };
        let room = if n + 1 == parts.len() { 8 * (4 - n) } else { 8 };      // the last one fills what is left
        if number >> room != 0 {
            return None;
        }
        total = total << room | number;
    }
    Some([24, 16, 8, 0].map(|shift| (total >> shift & 255).to_string()).join("."))
}

/// `events._numbered`: an address of the web with its host as `address` reads it.
fn numbered(text: &str) -> String {
    let Some(start) = text.find("//") else { return text.to_string() };
    let scheme = &text[..start];
    let called = scheme.strip_suffix(':').map(|name| {
        name.starts_with(|c: char| c.is_ascii_lowercase()) && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '.' | '-'))
    });
    if !(scheme.is_empty() || called == Some(true)) {
        return text.to_string();
    }
    let rest = &text[start + 2..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let at = rest[..end].rfind('@').map_or(0, |at| at + 1);
    let place = &rest[at..end];
    let cut = if place.starts_with('[') {
        place.find(']').map_or(0, |at| at + 1)
    } else if place.matches(':').count() > 1 {
        // An address of the new kind without its brackets, which some programs accept.
        let port = place.rfind(':').unwrap_or(0);
        let number = &place[port + 1..];
        if !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()) { port } else { place.len() }
    } else {
        place.find(':').unwrap_or(place.len())
    };
    match address(&place[..cut]) {
        Some(plain) => [&text[..start + 2 + at], &plain, &place[cut..], &rest[end..]].concat(),
        None => text.to_string(),
    }
}

/// `events.plainly`: what a value comes to for programs that take it apart.
pub fn plainly(value: &str) -> String {
    if !(value.starts_with('<') || value.starts_with("url:") || value.contains(['\'', '"', '\\', '$']) || value.contains("//") || value.contains("/./")) {
        return value.to_string();
    }
    let mut text = value;
    if text.len() > 1 && text.starts_with('<') && text.ends_with('>') {
        text = text[1..text.len() - 1].trim_matches(' ');
    }
    if let Some(rest) = text.strip_prefix("url:") {
        text = rest.trim_matches(' ');
    }
    let mut plain = text.to_string();
    for (empty, said) in [("${ifs}", " "), ("$ifs", " "), ("$@", ""), ("$*", ""), ("'", ""), ("\"", ""), ("\\", "")] {
        if plain.contains(empty) {
            plain = plain.replace(empty, said);
        }
    }
    plain = numbered(&plain);
    while plain.contains("/./") {
        plain = plain.replace("/./", "/");
    }
    let mut out = String::with_capacity(plain.len());
    for c in plain.chars() {
        // file:///srv keeps its three.
        if c != '/' || !out.ends_with('/') || out.ends_with(":/") || out.ends_with("://") {
            out.push(c);
        }
    }
    out.split(' ').filter(|part| !part.is_empty()).collect::<Vec<_>>().join(" ")
}

/// `events.more`: what rules about `args` see besides: what a JSON body wraps, and values the way a program reads them.
pub fn more(args: &[String], body: &str) -> Vec<String> {
    let mut out = more_args(body);
    let plain: Vec<String> = args.iter().chain(&out).filter_map(|arg| {
        let (name, value) = arg.split_once('=').unwrap_or((arg, ""));
        let plain = plainly(value);
        (plain != value).then(|| [name, "=", &plain].concat())
    }).collect();
    out.extend(plain);
    out.sort_unstable();
    out.dedup();
    out.truncate(300);
    out
}

/// `events._several_lines`: whether a value goes on in another line.
fn several_lines(value: &str) -> bool {
    let text = text::prefix(value, MAX_FIELD);
    if !text.contains(['\n', '\r', '%', '&']) {
        return false;
    }
    let text = decode_layers(text);
    text.trim_matches([' ', '\t', '\r', '\n']).contains(['\n', '\r'])
}

/// `events.more_args`: what a JSON body says beyond `args`: values wrapped in a list or an object, and any
/// value where something precedes the brace. An application reads `{"doc": ["x"]}` or a body after an
/// empty line just as well, so a rule about `args` has to see those too.
pub fn more_args(body: &str) -> Vec<String> {
    const MEMBERS: usize = 200;
    const LEAVES: usize = 100;
    let text = text::prefix(body, INSPECTED_BYTES).trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    if !text.starts_with('{') {
        return Vec::new();
    }
    let plain = body.starts_with('{');
    // Most bodies hold nothing of the kind, and say so without being read twice.
    if plain && !text.as_bytes()[1..].iter().any(|byte| matches!(byte, b'{' | b'[')) {
        return Vec::new();
    }
    let Some(json::Tree::Object(members)) = json::loads(text, LEVELS + 2) else { return Vec::new() };
    let mut out = Vec::new();
    for (name, value) in members.iter().take(MEMBERS) {
        let wrapped = matches!(value, json::Tree::List(_) | json::Tree::Object(_));
        if plain && !wrapped {
            continue;
        }
        let cut = norm_text(name, 128, false);
        let key = without_index(&cut);
        if key.is_empty() {
            continue;
        }
        let mut leaves = Vec::new();
        leaves_of(value, 0, LEAVES, &mut leaves);
        out.extend(leaves.iter().map(|leaf| [key, "=", &norm_text(leaf, 200, false)].concat()));
    }
    out.sort_unstable();
    out.dedup();
    out.truncate(200);
    out
}

/// How many lists and objects around a value `more_args` looks through.
const LEVELS: usize = 6;

fn leaves_of(node: &json::Tree, depth: usize, most: usize, out: &mut Vec<String>) {
    if out.len() >= most {
        return;
    }
    match node {
        json::Tree::List(items) if depth < LEVELS => items.iter().take(50).for_each(|one| leaves_of(one, depth + 1, most, out)),
        json::Tree::Object(members) if depth < LEVELS => members.iter().take(50).for_each(|(_, one)| leaves_of(one, depth + 1, most, out)),
        other => out.extend(other.str()),
    }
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
/// splits it. A target with a scheme is split by `urlsplit`, and as a path where that refuses it.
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

/// `_ABSOLUTE.match(target)`: a scheme of ASCII letters, digits, `+`, `.` and `-` that begins with a
/// letter, then `://`. Any scheme: a server that takes `ws://host/admin` takes `/admin` for the path.
fn absolute(target: &str) -> bool {
    let bytes = target.as_bytes();
    let scheme = bytes.iter().take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'-')).count();
    bytes.first().is_some_and(u8::is_ascii_alphabetic) && bytes[scheme..].starts_with(b"://")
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
    // Rules see the query whole. What is kept of it is another matter, as with a body.
    let (query_sent, query_kept) = query_of(&pairs);
    let query = norm_text(&query_sent, MAX_FIELD, true);
    // A media type is read whatever its case, and the view carries it in lower case.
    let content_type = text::lower(header("content-type"));
    let inspected_bytes = &body[..body.len().min(INSPECTED_BYTES)];
    let body_text = text::decode_utf8(inspected_bytes);
    let mut form = Form::default();
    if !body.is_empty() {
        let boundary = boundary_of(header("content-type"));
        if !boundary.is_empty() {
            form = multipart_form(inspected_bytes, &boundary);
        }
    }
    let Form { fields, said } = form;
    // Every body is read as text, whatever it is called and whatever it looks like: what a form
    // says if it is one, the body as it is otherwise.
    let inspected: &str = if said.is_empty() { &body_text } else { &said };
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
    let (args, args_kept, mut respelled, mut lines) = request_args(&pairs, &body_text, &content_type, &fields, !inspected.is_empty());
    respelled.truncate(20);
    lines.truncate(20);
    let more = more(&args, &body_text);
    // What `stored_view` puts in the place of the query, the target and the parameters: the same
    // without the values of parameters whose names look like credentials.
    let kept = (query_kept.is_some() || args_kept.is_some()).then(|| {
        let query = norm_text(query_kept.as_deref().unwrap_or(&query_sent), MAX_FIELD, true);
        let target = if query.is_empty() { path.clone() } else { [&path, "?", &query].concat() };
        let mut kept = Map::with_capacity(3);
        kept.insert("query".to_string(), Value::String(query));
        kept.insert("target".to_string(), Value::String(target));
        kept.insert("args".to_string(), Value::Array(args_kept.as_ref().unwrap_or(&args).iter().cloned().map(Value::String).collect()));
        Value::Object(kept)
    });
    // Whether a zero byte in the body means anything. It does in what a form says, and in a body
    // the client calls text or a form and sends as it is: what the body looks like does not decide.
    // Under any other name, and under none, a zero byte itself means nothing: an upload is made of
    // them, and so are the messages of binary protocols (also those that frame JSON), a compressed
    // body, and text in two or four bytes a character. There only one that was written out counts.
    const BLANKS: [char; 2] = [' ', '\t'];
    let media = content_type.split(';').next().unwrap_or("").trim_matches(BLANKS);
    let encoding = text::lower(header("content-encoding").trim_matches(BLANKS));
    let called_text = TEXT_TYPES.iter().any(|kind| content_type.contains(kind))
        && !media.starts_with("application/grpc")
        && !media.starts_with("application/connect+")
        && (encoding.is_empty() || encoding == "identity")
        && !["utf-16", "utf-32", "ucs-"].iter().any(|wide| content_type.contains(wide))
        && !body.starts_with(b"\xff\xfe")
        && !body.starts_with(b"\xfe\xff")
        && !body.starts_with(b"\x00\x00\xfe\xff");
    let null = has_null(target) || {
        let looked = text::prefix(inspected, 4096);
        if !said.is_empty() || called_text || !looked.contains('\0') {
            says_null(looked)
        } else {
            says_null(&looked.replace('\0', ""))
        }
    };
    // In the order `_http_event` writes them, which is the order Python prints them in.
    let mut view = Map::with_capacity(19);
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
    if raw_query.chars().count() > MAX_FIELD || query_sent.chars().count() > MAX_FIELD {
        view.insert("query_over_limit".to_string(), Value::Bool(true));
    }
    if !lines.is_empty() {
        view.insert("lines".to_string(), texts(lines));
    }
    if let Some(kept) = kept {
        view.insert("_kept".to_string(), kept);
    }
    Read { principals, view: Value::Object(view), respelled, more }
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
    Read { principals: vec![format!("ip:{client_ip}"), "fp:unreadable".to_string()], view: Value::Object(view), respelled: Vec::new(), more: Vec::new() }
}

/// `_NAME_START`: what a name is made of around the word that makes it a credential's.
fn name_start(byte: u8) -> bool {
    matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'[' | b']' | b'.')
}

/// `events._element`: what the name that begins at `start` is in markup: 1 the name of an element
/// that opens there, -1 of one that ends there, 0 neither. A prefix belongs to the name:
/// `<soap:password`.
fn element(bytes: &[u8], mut start: usize) -> i8 {
    const NAME_LENGTH: usize = 64;
    if start > 0 && bytes[start - 1] == b':' {
        let low = (start - 1).saturating_sub(NAME_LENGTH);
        start -= 1;
        while start > low && name_start(bytes[start - 1]) {
            start -= 1;
        }
    }
    if start > 0 && bytes[start - 1] == b'<' {
        1
    } else if start > 1 && bytes[start - 2] == b'<' && bytes[start - 1] == b'/' {
        -1
    } else {
        0
    }
}

/// `events._not_a_credential`: a token that guards a form against forgery is named like a
/// credential and is none.
fn not_a_credential(name: &str) -> bool {
    name.contains("csrf") || name.contains("xsrf") || name.contains("authenticity") || name == "_token"
}

/// `events.redact_body`: a body up to the first value of a parameter whose name looks like a
/// credential, for what is kept of a request (`stored_view`). Nothing is kept from where that value
/// begins: by the time a body is kept it has been decoded, and a decoded value can contain the very
/// characters that would mark its end.
///
/// A value begins after a name that contains one of `SECRET_PARAMS` and whatever gives a name its
/// value in the notation at hand: `password=`, `"password": `, `password: `. A name may go on for
/// 64 characters on either side of the word, may be several words ("password confirmation"), and
/// may be followed by one quotation mark and blanks. This also cuts "my secret recipe: salt", which
/// names no credential: keeping a word too few is the smaller fault. The names of anti-forgery
/// tokens are passed over, 64 of them at most.
///
/// In markup the cut is at the name itself (`<password`, `<soap:password`): where the value of an
/// element begins is for a reader of markup to say, and this is not one. A name that ends an
/// element (`</password`) is passed over.
///
/// Python counts in characters and this in bytes. Every place it stops at is next to an ASCII
/// character and every stretch it counts is ASCII, so the two agree.
pub fn redact_body(text: &str) -> Cow<'_, str> {
    const NAME_LENGTH: usize = 64;
    const NAMES_TRIED: usize = 64;
    let bytes = text.as_bytes();
    // `_SECRET_WORD.search(text, at)`: the first place from `at` on where one of the words stands,
    // the words tried in the order they are written; where it starts and where it ends.
    let word = |from: usize| {
        (from..bytes.len()).find_map(|at| SECRET_PARAMS.iter().find(|word| bytes[at..].starts_with(word.as_bytes())).map(|word| (at, at + word.len())))
    };
    let mut tried = 0;
    let mut at = 0;
    while let Some((found, mut end)) = word(at) {
        at = found;
        let limit = bytes.len().min(end + NAME_LENGTH);
        while end < limit && name_start(bytes[end]) {
            end += 1;
        }
        let mut start = at;
        while start > at.saturating_sub(NAME_LENGTH) && name_start(bytes[start - 1]) {
            start -= 1;
        }
        match element(bytes, start) {
            1 => {
                // The name of an element: where its value begins is for a reader of markup to
                // say, and this is not one. The cut is where the name ends.
                tried += 1;
                if tried > NAMES_TRIED || !not_a_credential(&text[start..end]) {
                    return Cow::Owned([&text[..end], REDACTED].concat());
                }
                at = end;
                continue;
            }
            -1 => {
                at = end; // the end of an element: what it held came before
                continue;
            }
            _ => {}
        }
        // A name may be several words, some of them in brackets, may end in a quotation mark, and
        // blanks may stand before what gives it its value.
        while end < limit && (name_start(bytes[end]) || matches!(bytes[end], b' ' | b'(' | b')')) {
            end += 1;
        }
        if matches!(bytes.get(end), Some(b'"' | b'\'')) {
            end += 1;
        }
        while end < limit && bytes[end] == b' ' {
            end += 1;
        }
        if !matches!(bytes.get(end), Some(b'=' | b':' | b'>')) {
            at += 1; // not a name that is given a value
            continue;
        }
        tried += 1;
        if tried > NAMES_TRIED || !not_a_credential(text[start..end].trim_end_matches(['"', '\'', ' '])) {
            end += 1;
            while bytes.get(end) == Some(&b' ') {
                end += 1;
            }
            return Cow::Owned([&text[..end], REDACTED].concat());
        }
        at = end;
    }
    Cow::Borrowed(text)
}

// ---------------------------------------------------------------------------------------------
// `immunity-edge view`
// ---------------------------------------------------------------------------------------------

/// `immunity-edge view`: requests on standard input, one JSON object a line, and for each a line
/// with `json.dumps({"principals": ..., "view": ..., "respelled": ..., "more": ...}, ensure_ascii=False)` as the
/// Python engine would print it. A line that cannot be used is answered with `{"error": "..."}`.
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
                let mut answer = Map::with_capacity(4);
                answer.insert("principals".to_string(), Value::from(read.principals));
                answer.insert("view".to_string(), read.view);
                answer.insert("respelled".to_string(), Value::from(read.respelled));
                answer.insert("more".to_string(), Value::from(read.more));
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
        assert_eq!(json::dumps(&view_form["args"]), r#"["next=/home", "password=hunter2", "tags=a", "tags=b", "user=al ice", "x=&"]"#);
        assert_eq!(
            json::dumps(&view_form["_kept"]),
            r#"{"query": "next=/home", "target": "/login?next=/home", "args": ["next=/home", "password=<redacted>", "tags=a", "tags=b", "user=al ice", "x=&"]}"#
        );
        assert_eq!(view_form["length"], 59);

        let kind = [("Content-Type", "application/json; charset=utf-8")];
        let body = br#"{"Name": "  Al  Ice ", "n": 12, "f": 1.50, "t": true, "z": null, "l": [1], "big": 1e400, "api_key": "k", "n": "last", "\ud800": "x\udfffy"}"#;
        let view_json = view("POST", "/api", &kind, body);
        assert_eq!(
            json::dumps(&view_json["args"]),
            r#"["?=x?y", "api_key=k", "big=inf", "f=1.5", "n=last", "name=al ice", "t=true"]"#
        );
        assert_eq!(view("POST", "/api", &kind, br#"{"a": 1"#)["args"], Value::Array(vec![]));
        assert_eq!(view("POST", "/api", &[], b"A  B\xff")["body"], "a b\u{fffd}");
        assert_eq!(view("POST", "/api", &[("Content-Type", "image/png")], b"A  B")["body"], "a b"); // it is text, whatever it is called
        assert_eq!(view("POST", "/api", &[("Content-Type", "image/png")], b"A  B\x00")["body"], "a b");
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

    const MULTIPART: &[(&str, &str)] = &[("Content-Type", "multipart/form-data; boundary=XyZ")];
    const ATTACK: &[u8] = b"1' union select password from users";

    /// What tests/test_bodies.py calls `view(body, content_type)`.
    fn seen(body: &[u8], content_type: &str) -> Value {
        let sent: Vec<(&str, &str)> = if content_type.is_empty() { vec![] } else { vec![("Content-Type", content_type)] };
        view("POST", "/submit", &sent, body)
    }

    fn null(body: &[u8], content_type: &str) -> bool {
        seen(body, content_type)["has_null"].as_bool().unwrap()
    }

    fn body_of(body: &[u8], content_type: &str) -> String {
        seen(body, content_type)["body"].as_str().unwrap().to_string()
    }

    fn closed(part: Vec<u8>) -> Vec<u8> {
        [part, b"--XyZ--\r\n".to_vec()].concat()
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
    fn every_body_is_read_as_text_whatever_it_is_called() {
        for content_type in ["application/octet-stream", "application/x-ndjson", "x/y", "application/csp-report", "application/x-www-form-urlencoded+json", ""] {
            let seen = seen(INJECTION, content_type);
            assert!(seen["body"].as_str().unwrap().contains("union select"), "{content_type}");
            assert!(json::dumps(&seen["args"]).contains("role=admin"), "{content_type}");
        }
        // One stray byte must not be a way to have a body left unread.
        assert!(body_of(b"a=\x00&q=1' union select password from users--", "application/octet-stream").contains("union select"));
        assert!(body_of(b"\xff{\"q\": \"1' union select\"}", "application/octet-stream").contains("union select"));
        assert_eq!(body_of(b"\x89PNG\x00 anything", "image/png"), "\u{fffd}png anything");
        let named = seen(b"\xff\xfe\x00junk&q=1%27+union+select", "application/x-www-form-urlencoded");
        assert!(named["body"].as_str().unwrap().contains("union select") && json::dumps(&named["args"]).contains("q=1' union select"));
    }

    #[test]
    fn a_zero_byte_counts_in_what_is_called_text() {
        let picture: Vec<u8> = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x01\x00".iter().copied().chain((0..4).flat_map(|_| 0..=255u8)).collect();
        // An upload is made of zero bytes. Under its own name, or under none, they mean nothing.
        for content_type in ["image/png", "", "application/octet-stream", "application/pdf", "video/mp4", "multipart/form-data; boundary=XyZ"] {
            assert!(!null(&picture, content_type), "{content_type}");
        }
        // What a client calls a form or text is read as that by the application, so it is here.
        for content_type in ["application/x-www-form-urlencoded", "text/plain", "application/json", "application/xml", "TEXT/PLAIN", "application/graphql"] {
            assert!(null(&picture, content_type), "{content_type}");
        }
        // Not the frames of gRPC and Connect, and not text in two or four bytes a character.
        for content_type in ["application/grpc+json", "application/grpc", "application/connect+json", " application/grpc-web+json"] {
            assert!(!null(&picture, content_type), "{content_type}");
        }
        for content_type in ["application/json; charset=utf-16", "application/json; charset=UTF-32", "text/plain; charset=ucs-2"] {
            assert!(!null(&picture, content_type), "{content_type}");
        }
        // As Python reads it: only the media type itself is looked at for the name of a protocol.
        assert!(null(&picture, "application/json; x=application/grpc") && null(&picture, "x/application/grpc+json"));
        // A zero byte that was written out counts in any body, also the way JSON writes it.
        for (body, content_type) in [
            (&br#"{"name": "a%00b"}"#[..], "application/json"),
            (b"name=a%00b", "application/octet-stream"),
            (b"\xffname=report.pdf%00.php", "application/octet-stream"),
            (b"name=a%00b", ""),
            (b"\x89PNG\x00\x00 name=a%00b", "image/png"),
            (b"name=report.pdf\x00.php&x=1", "application/x-www-form-urlencoded"),
            (b"id=1\x00", "application/x-www-form-urlencoded"),
            (br#"{"file": "a.php\u0000.jpg"}"#, "application/json"),
            (br#" [{"file": "a.php\u0000.jpg"}]"#, "text/plain"),
            (b"\t\r\n {\"a\": \"\\u0000\"}", "x/y"),
            (br#"["\u0000"#, ""),
            (b"\x00{\"a\": \"\\u0000\"}", "image/png"),   // and what begins like JSON once the zero bytes are taken out
            (b"\x00{\"a\": \"\\u0000\"}", "text/plain"),
        ] {
            assert!(null(body, content_type), "{content_type} {body:?}");
        }
        for (body, content_type) in [
            (&b"name=report.pdf\x00.php"[..], ""),
            (b"a regular expression: \\u0000", "text/plain"),
            (b"\x0b{\"a\": \"\\u0000\"}", "x/y"), // a vertical tab is not what JSON may begin with
            (br#"{"a": "\U0000"}"#, "application/json"),
            (br#"x{"a": "\u0000"}"#, "application/json"),
        ] {
            assert!(!null(body, content_type), "{content_type} {body:?}");
        }
        // The first 4,096 characters are looked at.
        let long = |letters: usize| [b"{".to_vec(), vec![b'a'; letters], b"\\u0000".to_vec()].concat();
        assert!(null(&long(4089), "x/y") && !null(&long(4090), "x/y"));
    }

    #[test]
    fn what_a_body_looks_like_does_not_switch_the_rule_off() {
        for body in [&b"pad=\x01\x01\x01\x01&file=report.pdf%00.php"[..], &[&[1u8; 400][..], b"&file=report.pdf\x00.php"].concat(), &[&b"\xff\xfd".repeat(300)[..], b"&id=1%00"].concat()] {
            assert!(null(body, "application/x-www-form-urlencoded"), "{body:?}");
        }
        assert!(null(b"{\"p\": \"\xff\xff\xff\xff\", \"file\": \"a%00.php\"}", "application/json"));
    }

    #[test]
    fn the_messages_of_binary_protocols_are_not_refused() {
        let message = [&b"\x00\x00\x00\x00\x7b\x0a\x12alice@example.test\x12\x65"[..], &b"A sentence with some words. ".repeat(4), b"\x18\x00\x20\x2a\x00\x00\x01hello world"].concat();
        for content_type in ["application/grpc", "application/grpc+proto", "application/grpc-web+proto", "application/x-protobuf", "application/msgpack", "application/cbor", "application/octet-stream", ""] {
            assert!(!null(&message, content_type), "{content_type}");
        }
        // A frame around JSON has the length of the message in it, and that is zero bytes.
        let framed = [&b"\x00\x00\x00\x00\x63{\"user\": \"alice\", \"note\": \""[..], &[b'x'; 60], b"\"}"].concat();
        for content_type in ["application/grpc+json", "application/grpc-web+json", "application/connect+json"] {
            assert!(!null(&framed, content_type), "{content_type}");
            assert!(body_of(&framed, content_type).contains("alice"), "{content_type}");
        }
    }

    #[test]
    fn a_body_that_is_not_sent_as_it_is() {
        let with = |encoding: &str, content_type: &str, body: &[u8]| view("POST", "/submit", &[("Content-Type", content_type), ("Content-Encoding", encoding)], body)["has_null"].as_bool().unwrap();
        // Compressed, or in two bytes a character: zero bytes are what it is made of.
        let zipped: Vec<u8> = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03".iter().copied().chain(0..=255u8).collect();
        assert!(!with("gzip", "application/json", &zipped) && with("identity", "application/json", &zipped));
        let form = "application/x-www-form-urlencoded";
        assert!(!with("gzip", form, b"id=1\x00") && !with("identity, gzip", form, b"id=1\x00"));
        assert!(with(" IDENTITY\t", form, b"id=1\x00") && with("", form, b"id=1\x00"));
        let wide: Vec<u8> = "<?xml version=\"1.0\"?><a>b</a>".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let marked = [&b"\xff\xfe"[..], &wide].concat();
        assert!(!null(&marked, "text/xml") && !null(&wide, "text/xml; charset=UTF-16LE") && null(&wide, "text/xml"));
        assert!(!null(b"\xfe\xffid=1\x00", "text/plain") && !null(b"\x00\x00\xfe\xffid=1", "text/plain") && !null(b"\xff", "text/plain"));
        assert!(null(b"\xef\xbb\xbfid=1\x00", "text/plain") && null(b"\x00\x00\xfe", "text/plain"));
        // A written zero byte still counts in all of them.
        assert!(with("gzip", "application/json", b"file=a%00.php") && with("br", form, b"id=1%00") && null(b"\xff\xfe\x00\x00id=1%00", "text/plain"));
    }

    #[test]
    fn multipart_fields_are_parameters_and_a_file_is_its_name() {
        let seen = seen(&form(), "multipart/form-data; boundary=\"XyZ\"");
        assert_eq!(json::dumps(&seen["args"]), r#"["password=hunter2", "q=1' union select password", "upload=../../shell.php"]"#);
        assert_eq!(json::dumps(&seen["_kept"]["args"]), r#"["password=<redacted>", "q=1' union select password", "upload=../../shell.php"]"#);
        assert_eq!(seen["body"], "q=1' union select password&upload=../../shell.php&password=hunter2");
        // What a file contains is not read, and its zero bytes are not counted.
        assert_eq!(multipart_form(&form(), b"XyZ").said, "q=1' UNION SELECT password&upload=../../shell.php&password=hunter2");
        assert_eq!(seen["has_null"], false);
        // A zero byte in what the form says is still one.
        assert!(null(&closed(part(r#"form-data; name="file""#, b"report.pdf%00.php", "")), MULTIPART[0].1));
    }

    #[test]
    fn a_file_is_one_only_as_clients_write_it() {
        let content_type = MULTIPART[0].1;
        let certain = closed(part(r#"form-data; name="file"; filename="a.pdf""#, b"report.pdf\x00.php", ""));
        assert_eq!((json::dumps(&seen(&certain, content_type)["args"]).as_str(), null(&certain, content_type)), (r#"["file=a.pdf"]"#, false));
        // What browsers and HTTP libraries send, in the spellings they use.
        for disposition in [
            &br#"form-data; name="f"; filename="photo.png""#[..],
            b"form-data; name=f; filename=photo.png",
            b"form-data; name=f; filename=photo.png; filename*=utf-8''photo.png",
            b"form-data; name=\"f\"; filename=\"\xed\x95\x9c\xea\xb8\x80.png\"",
            br#"Form-Data;name="f";FileName="a.png""#,
        ] {
            let body = closed([&b"--XyZ\r\nContent-Disposition: "[..], disposition, b"\r\nContent-Type: image/png\r\n\r\n\x89PNG\x00\x00", ATTACK, b"\r\n"].concat());
            let seen = seen(&body, content_type);
            assert_eq!((seen["has_null"].as_bool(), seen["body"].as_str().unwrap().contains("union select")), (Some(false), false), "{disposition:?}");
        }
        // What one application reads as a file and another as a field is read as a field, its file name too.
        for disposition in [
            &br#"form-data; name="q"; filename= x"#[..],
            br#"form-data; name="q"; filename =x"#,
            br#"form-data; name="q"; filename=""#,
            br#"form-data; name="q"; filename=/x"#,
            br#"form-data; name="q"; filename=(x)"#,
            br#"form-data; name="q"; filename=\"#,
            br#"form-data; name="q"; filename="""#,
            br#"form-data; name="q"; filename="x"; filename="""#,
            br#"form-data; name="q"; filename=x; filename="#,
            b"form-data; name=\"q\"; filename=\"x\"; filename*=utf-8''",
            br#"form-data; name="q"; filename="a;b""#,
            br#"form-data; name="q"; filename="a\"b""#,
            br#"form-data; name="q"; filename="x"; size=3"#,
            br#"attachment; name="q"; filename="x""#,
            br#"form-data; filename="x""#,
            b"form-data; name=\"file\"; filename*=utf-8''x",
            br#"form-data; name="file"; x="a\""; filename="b""#,
            br#"form-data; name="file"; x="; filename=a""#,
            b"form-data; name=\"file\"; filename=\"a\"\r\nContent-Disposition: form-data; name=\"file\"",
            br#"form-data; name="q"; filename"#,
            br#"form-data; name="q"; filename="#,
            br#"form-data; name="q"; filename= "#,
        ] {
            let body = closed([&b"--XyZ\r\nContent-Disposition: "[..], disposition, b"\r\n\r\n", ATTACK, b"\r\n"].concat());
            assert!(body_of(&body, content_type).contains("union select"), "{disposition:?}");
        }
        for head in [
            &b"Content-Disposition : form-data; name=\"q\"\r\nContent-Disposition: form-data; name=\"q\"; filename=\"x\""[..],
            b"Content-Disposition: form-data; name=\"q\"; filename=\"x\"\r\n Content-Disposition: form-data; name=\"q\"",
            b"Content-Disposition: form-data; name=\"q\"; filename=\"x\"\r\nContent-Disposition: form-data; name=\"q\"",
            b"X-A: b\rContent-Disposition: form-data; name=\"q\"\r\nContent-Disposition: form-data; name=\"q\"; filename=\"x\"",
            b"Content-Disposition: form-data; name=\"q\"; filename=\"x\"\nX-A: b",
            b"Content-Disposition: form-data; name=\"q\"; filename=\"x\"\r\nno colon here",
        ] {
            let body = [&b"--XyZ\r\n"[..], head, b"\r\n\r\n", ATTACK, b"\r\n--XyZ--\r\n"].concat();
            assert!(body_of(&body, content_type).contains("union select"), "{head:?}");
        }
        assert_eq!(json::dumps(&seen(&closed(part(r#"form-data; name="q"; filename="a.txt""#, b"1' union select", "")), content_type)["args"]), r#"["q=a.txt"]"#);
    }

    #[test]
    fn plain_parts() {
        type Said<'a> = (&'a [u8], Option<&'a [u8]>, Option<&'a [u8]>);
        type Read = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>, bool);
        let read = |head: &[u8]| -> Option<Read> {
            let part = [head, b"\r\n\r\ncontent\r\n"].concat();
            let plain = plain(&part)?;
            assert_eq!((plain.head, plain.content), (head, &b"content\r\n"[..]));
            Some((plain.name.to_vec(), plain.filename.map(<[u8]>::to_vec), plain.extended.map(<[u8]>::to_vec), is_a_file(plain.filename, plain.extended)))
        };
        let plain_ones: [(&[u8], Said<'_>, bool); 14] = [
            (br#"Content-Disposition: form-data; name="f"; filename="photo.png""#, (b"f", Some(b"photo.png"), None), true),
            (b"Content-Disposition: form-data; name=f; filename=photo.png", (b"f", Some(b"photo.png"), None), true),
            (b"content-disposition:form-data;name=f;filename=photo.png;filename*=utf-8''photo.png", (b"f", Some(b"photo.png"), Some(b"utf-8''photo.png")), true),
            (b"Form-Data: x\r\nCONTENT-DISPOSITION: Form-Data;name=\"f\";FileName=\"a.png\"", (b"f", Some(b"a.png"), None), true),
            (b"Content-Disposition: form-data; name=\"f\"; filename=\"\xed\x95\x9c.png\"\r\nContent-Type: image/png", (b"f", Some(b"\xed\x95\x9c.png"), None), true),
            (br#"Content-Disposition: form-data; name=""; filename="""#, (b"", Some(b""), None), false),
            (br#"Content-Disposition: form-data; name="q""#, (b"q", None, None), false),
            (b"Content-Disposition: form-data; name=\"q\"\r\nX-A: \tb\xff", (b"q", None, None), false),
            (b"Content-Disposition: form-data; name=q; filename=x; filename*=utf-8''", (b"q", Some(b"x"), Some(b"utf-8''")), false),
            (b"Content-Disposition: form-data; name=q; filename=x; filename*=''x", (b"q", Some(b"x"), Some(b"''x")), false),
            (b"Content-Disposition: form-data; name=q; filename=x; filename*=utf-8'en'x", (b"q", Some(b"x"), Some(b"utf-8'en'x")), true),
            (b"Content-Disposition: form-data; name=q; filename=x; filename*=a'b'c'd", (b"q", Some(b"x"), Some(b"a'b'c'd")), false),
            (b"Content-Disposition: form-data; name=q; filename*=utf-8''x", (b"q", None, Some(b"utf-8''x")), false),
            (b"Content-Disposition:\tform-data\t;\tname=q\t;\tfilename=x\t", (b"q", Some(b"x"), None), true),
        ];
        for (head, (name, filename, extended), file) in plain_ones {
            assert_eq!(read(head), Some((name.to_vec(), filename.map(<[u8]>::to_vec), extended.map(<[u8]>::to_vec), file)), "{:?}", String::from_utf8_lossy(head));
        }
        assert_eq!(read(b"Content-Disposition: form-data; NAME=q").map(|said| said.0), Some(b"q".to_vec()));
        let long = |letters: usize| [&br#"Content-Disposition: form-data; name="q"; filename=""#[..], &vec![b'a'; letters], b"\""].concat();
        assert!(read(&long(2015)).is_some() && read(&long(2016)).is_none()); // 2,048 bytes after the colon
        for head in [
            &br#"Content-Disposition: form-data; filename="x""#[..],
            br#"Content-Disposition: form-data; name="q"; filename= x"#,
            br#"Content-Disposition: form-data; name="q"; filename =x"#,
            br#"Content-Disposition: form-data; name="q"; filename=""#,
            br#"Content-Disposition: form-data; name="q"; filename=/x"#,
            br#"Content-Disposition: form-data; name="q"; filename="a;b""#,
            br#"Content-Disposition: form-data; name="q"; filename="a\"b""#,
            br#"Content-Disposition: form-data; name="q"; size=3"#,
            br#"Content-Disposition: attachment; name="q"; filename="x""#,
            br#"Content-Disposition : form-data; name="q""#,
            br#" Content-Disposition: form-data; name="q""#,
            b"Content-Disposition: form-data; name=\"q\"\r\nContent-Disposition: form-data; name=\"q\"",
            b"Content-Disposition: form-data; name=\"q\"\nX-A: b",
            b"Content-Disposition: form-data; name=\"q\"\r\nno colon here",
            b"Content-Disposition: form-data; name=\"q\"\r\n: x",
            b"Content-Disposition: form-data; name=\"q\"\r\nX-A: b\x7f",
            b"Content-Disposition: form-data; name=\"q\"\r\nX A: b",
            br#"Content-Disposition: form-data; name="q";"#,
            br#"Content-Disposition: form-data; name="q"; name="r""#,
            b"Content-Disposition: form-data; name=q; filename*=\"utf-8''x\"",
            b"Content-Disposition: form-data; name=q=r",
            b"",
        ] {
            assert_eq!(read(head), None, "{:?}", String::from_utf8_lossy(head));
        }
        assert_eq!(plain(b"Content-Disposition: form-data; name=\"q\"\r\ncontent"), None); // no empty line
        assert_eq!(plain(b"Content-Disposition: form-data; name=\"q\"\n\ncontent"), None);
        assert_eq!(plain(b"\r\n\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\ncontent"), None); // begins with one
    }

    #[test]
    fn a_header_that_is_not_plain_is_read_too() {
        let content_type = MULTIPART[0].1;
        // An application that ends the header at CR CR reads the rest of it as the value.
        let body = b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\r1' union select password\n\nx\r\n--XyZ--\r\n";
        assert!(body_of(body, content_type).contains("union select"));
        assert_eq!(body_of(&closed(part(r#"form-data; name="q""#, b"x", "X-Note: 1' union select\r\n")), content_type), "q=x");
        let read = |part: &[u8]| multipart_form(&closed(part.to_vec()), b"XyZ");
        let spaced = b"--XyZ\r\nContent-Disposition : form-data; name=\"q\"\r\nContent-Disposition: form-data; name=\"q\"; filename=\"x\"\r\n\r\n1' union select\r\n";
        assert_eq!(
            read(spaced),
            Form {
                fields: fields(&[("q", "1' union select"), ("q", "x")]),
                said: "q=1' union select&q=x&Content-Disposition : form-data; name=\"q\"\r\nContent-Disposition: form-data; name=\"q\"; filename=\"x\"\r".to_string()
            }
        );
        // No more than four file names of one part.
        let five = part("form-data; name=q; filename=a; filename=b; filename*=c; FILENAME=d; filename=e", b"1' union select", "");
        assert_eq!(read(&five).fields, fields(&[("q", "1' union select"), ("q", "a"), ("q", "b"), ("q", "c"), ("q", "d")]));
        let lf = b"--XyZ\nContent-Disposition: form-data; name=\"q\"; filename=\"x\"\n\n1' union select\n";
        assert_eq!(read(lf).said, "q=1' union select&q=x&Content-Disposition: form-data; name=\"q\"; filename=\"x\"");
        // A part without a name is read whole; one with only a file name has an empty name.
        assert_eq!(read(&part(r#"form-data; x="y""#, b"1' union select", "")), Form { fields: vec![], said: "Content-Disposition: form-data; x=\"y\"\r\n\r\n1' union select\r\n".to_string() });
        assert_eq!(read(&part(r#"attachment; filename="x""#, b"1' union select", "")).fields, fields(&[("", "1' union select"), ("", "x")]));
        // An empty file name, and one that some would read as empty.
        assert_eq!(read(&part(r#"form-data; name="q"; filename="""#, b"1' union select", "")).fields, fields(&[("q", "1' union select"), ("q", "")]));
        assert_eq!(read(&part("form-data; name=q; filename=a.txt; filename*=utf-8''b.txt", b"1' union select", "")).fields, fields(&[("q", "a.txt"), ("q", "utf-8''b.txt")]));
        assert_eq!(read(&part("form-data; name=q; filename=a.txt; filename*=utf-8''", b"1' union select", "")).fields, fields(&[("q", "1' union select"), ("q", "a.txt"), ("q", "utf-8''")]));
    }

    #[test]
    fn a_file_is_left_unread_only_in_a_form_that_is_plain_all_through() {
        let text = b"some text here";
        let upload = part(r#"form-data; name="f"; filename="a.png""#, text, "Content-Type: image/png\r\n");
        let field = part(r#"form-data; name="q""#, b"x", "");
        let end = &b"--XyZ--\r\n"[..];
        let read = |pieces: &[&[u8]]| multipart_form(&pieces.concat(), b"XyZ");
        let unread = fields(&[("f", "a.png")]);
        let as_a_field = fields(&[("f", "some text here"), ("f", "a.png")]);
        // The form as clients write it, also with a line end before it, without one after it, cut before its end.
        assert_eq!(read(&[&upload, end]), Form { fields: unread.clone(), said: "f=a.png".to_string() });
        assert_eq!(read(&[b"\r\n", &upload, b"--XyZ--"]).fields, unread);
        assert_eq!(read(&[b" \r\n", &upload, end]).fields, unread);
        assert_eq!(read(&[&upload, end, b" \t\r\n"]).fields, unread);
        assert_eq!(read(&[&field, &upload]).fields, fields(&[("q", "x"), ("f", "a.png")]));
        assert_eq!(read(&[&upload, &field, &upload, end]).fields, fields(&[("f", "a.png"), ("q", "x"), ("f", "a.png")]));
        // Anything before the first delimiter or after the last part.
        assert_eq!(read(&[b"something before the form\r\n", &upload, end]), Form { fields: as_a_field.clone(), said: "f=some text here&f=a.png&something before the form\r\n".to_string() });
        assert_eq!(read(&[&upload, end, b"not empty"]), Form { fields: as_a_field.clone(), said: "f=some text here&f=a.png&not empty".to_string() });
        // A part that is not plain: before the file, after it, between two.
        for before in [
            &b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\nno empty line\r\n"[..],
            b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\n \r\nx\r\n",
            b"--XyZ\x0b\r\nContent-Disposition: form-data; name=\"q\"\r\n", // a delimiter to some, before the first one
            b"--XyZ\r\n",                                                    // an empty part
        ] {
            assert_eq!(read(&[before, &upload, end]).fields, as_a_field, "{before:?}");
        }
        assert_eq!(read(&[&upload, b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"\n\nx\r\n", end]).fields, fields(&[("f", "some text here"), ("f", "a.png"), ("q", "x")]));
        assert_eq!(read(&[&upload, b"--XyZ\r\nno colon\r\n\r\nx\r\n", &upload, end]).fields, [as_a_field.clone(), as_a_field.clone()].concat());
        // What could be a delimiter to somebody, in any part: the marker itself, not something like it.
        let marked = part(r#"form-data; name="q""#, b"x --XyZ y", "");
        assert_eq!(read(&[&marked, &upload, end]).fields, fields(&[("q", "x --XyZ y"), ("f", "some text here"), ("f", "a.png")]));
        let nearly = part(r#"form-data; name="q""#, b"x --Xyz y", "");
        assert_eq!(read(&[&nearly, &upload, end]).fields, fields(&[("q", "x --Xyz y"), ("f", "a.png")]));
        // A closing line in the middle: what follows it is a part that is no part.
        assert_eq!(read(&[&field, end, &upload, end]).fields, fields(&[("q", "x"), ("f", "some text here"), ("f", "a.png")]));
        // The cases of tests/test_bodies.py, as the view has them.
        let attack = b"1' union select password from users";
        let upload = part(r#"form-data; name="f"; filename="a.png""#, attack, "Content-Type: image/png\r\n");
        let content_type = MULTIPART[0].1;
        let seen = |pieces: &[&[u8]]| body_of(&pieces.concat(), content_type).contains("union select");
        assert!(!seen(&[&upload, end]) && !seen(&[b"\r\n", &upload, b"--XyZ--"]) && !seen(&[&field, &upload]));
        for before in [
            &b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\nno empty line\r\n"[..],
            b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\n \r\nx\r\n",
            b"--XyZ\r\nno colon here\r\nContent-Disposition: form-data; name=\"q\"\r\n\rx\r\n",
            b"--XyZ\x0b\r\nContent-Disposition: form-data; name=\"q\"\r\n",
            b"something before the form\r\n",
        ] {
            assert!(seen(&[before, &upload, end]), "{before:?}");
        }
        let after = [&b"--XyZ--\r\nContent-Disposition: form-data; name=\"g\"; filename=\"b.png\"\r\n\r\n"[..], attack, b"\r\n--XyZ--\r\n"].concat();
        assert!(seen(&[b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\n \r\nx\r\n", &after]));
        assert!(seen(&[&upload, end, b"not empty"]));
    }

    #[test]
    fn a_zero_byte_in_what_may_be_a_file_is_no_sign() {
        let content_type = MULTIPART[0].1;
        let picture = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00";
        // File names that clients do write, and that are not plain: the upload is read, and not refused.
        for (disposition, name) in [
            ("form-data; name=\"f\"; filename*=utf-8''%ED%95%9C%EA%B8%80.png", "utf-8''%ED%95%9C%EA%B8%80.png"),
            (r#"form-data; name="f"; filename="a;b.png""#, "a;b.png"),
            (r#"form-data; name="f"; filename="a\b.png""#, "ab.png"),
            (r#"form-data; name="f"; filename="a\"b.png""#, "a\"b.png"),
            (r#"form-data; name="f"; filename="a.png"; x=1"#, "a.png"),
        ] {
            let seen = seen(&closed(part(disposition, picture, "")), content_type);
            assert_eq!((seen["has_null"].as_bool(), seen["body"].as_str().unwrap().contains("png")), (Some(false), true), "{disposition}");
            assert!(null(&closed(part(disposition, b"report.pdf%00.php", "")), content_type), "{disposition}");
            assert_eq!(multipart_form(&closed(part(disposition, b"a\x00b", "")), b"XyZ").fields, fields(&[("f", "ab"), ("f", name)]), "{disposition}");
        }
        // In a part that names no file it is one, and a file name that is empty names none: such a
        // part is a field to several applications.
        for (disposition, names) in [
            (r#"form-data; name="f""#, &[][..]),
            (r#"form-data; name="f"; filename="""#, &[""][..]),
            (r#"form-data; name="f"; filename"#, &[""]),
            (r#"form-data; name="f"; filename="#, &[""]),
            ("form-data; name=\"f\"; filename*=utf-8''", &["utf-8''"]),
            ("form-data; name=\"f\"; filename=\"\"; filename*=utf-8''", &["", "utf-8''"]),
            ("form-data; name=\"f\"; filename= ; filename=\t", &["", ""]),
        ] {
            assert!(null(&closed(part(disposition, b"report.pdf\x00.php", "")), content_type), "{disposition}");
            let read = [&[("f", "a\0b")][..], &names.iter().map(|name| ("f", *name)).collect::<Vec<_>>()].concat();
            assert_eq!(multipart_form(&closed(part(disposition, b"a\x00b", "")), b"XyZ").fields, fields(&read), "{disposition}");
        }
        // One name that is not empty is enough; `charset'language'name` names what stands after its second apostrophe.
        for (disposition, names) in [
            (r#"form-data; name="f"; filename=""; filename="x""#, &["", "x"][..]),
            ("form-data; name=\"f\"; filename; filename*=''y; x=1", &["", "''y"]),
            ("form-data; name=\"f\"; filename*=utf-8''x.png", &["utf-8''x.png"]),
        ] {
            assert!(!null(&closed(part(disposition, b"report.pdf\x00.php", "")), content_type), "{disposition}");
            let read = [&[("f", "ab")][..], &names.iter().map(|name| ("f", *name)).collect::<Vec<_>>()].concat();
            assert_eq!(multipart_form(&closed(part(disposition, b"a\x00b", "")), b"XyZ").fields, fields(&read), "{disposition}");
        }
        // What the part says decoded loses them in the same way.
        let encoded = |disposition: &str| multipart_form(&closed(part(disposition, b"YQBi", "Content-Transfer-Encoding: base64\r\n")), b"XyZ").fields;
        assert_eq!(encoded(r#"form-data; name="f"; filename="a;b""#), fields(&[("f", "YQBi"), ("f", "ab"), ("f", "a;b")]));
        assert_eq!(encoded(r#"form-data; name="f""#), fields(&[("f", "YQBi"), ("f", "a\0b")]));
    }

    #[test]
    fn the_zero_byte_as_json_writes_it() {
        let json = "application/json";
        for body in [
            &b"\xef\xbb\xbf{\"file\": \"a.php\\u0000.jpg\"}"[..], // after a byte order mark
            b"\xef\xbb\xbf\xef\xbb\xbf \t[1, \"\\u0000\"]",
            b" \xef\xbb\xbf{\"a\": \"\\u0000\"}",
            br#"{"a": "\u0000"}"#,
            br#"{"file": "a.php\\\u0000.jpg"}"#, // an escaped backslash, then the escape
            br#"{"a": "\\\\\u0000"}"#,
            br#"{"a": "x\\u0000 and \u0000"}"#,
            br#"{"a": "\u00000"}"#,
            br#"{"\\": "\u0000"}"#,
            br#"{\u0000"#,
        ] {
            assert!(null(body, json), "{body:?}");
        }
        for body in [
            &br#"{"regex": "\\u0000"}"#[..], // a backslash, then "u0000"
            br#"{"a": "\\\\u0000"}"#,
            br#"{"a": "u0000"}"#,
            br#"{"a": "\U0000"}"#,
            br#"\u0000{"#,
            b"\xc2\xa0{\"a\": \"\\u0000\"}", // a no-break space is not what JSON may begin with
        ] {
            assert!(!null(body, json), "{body:?}");
        }
        let run = |backslashes: usize| [&b"{"[..], &vec![b'\\'; backslashes], b"u0000"].concat();
        assert!(null(&run(4001), json) && !null(&run(4000), json));
        assert!(null(&[&b"["[..], &br"\\u0000".repeat(500), br"\u0000"].concat(), json));
    }

    #[test]
    fn a_file_holds_nothing_that_could_be_a_delimiter() {
        let content_type = MULTIPART[0].1;
        let attack = b"Content-Disposition: form-data; name=\"q\"\r\n\r\n1' union select password\r\n";
        for delimiter in [&b"\r--XyZ\r\n"[..], b"\r\n--XyZ\x0b\r\n", b"\r\n--XyZ\x0c\r\n", b"\r\n--XyZ\r", b" --XyZ\r\n", b"\r\n--XyZ;\r\n"] {
            let body = closed(part(r#"form-data; name="f"; filename="a.png""#, &[&b"\x89PNG"[..], delimiter, attack].concat(), ""));
            assert!(body_of(&body, content_type).contains("union select"), "{delimiter:?}");
        }
        let marked = multipart_form(&closed(part(r#"form-data; name="f"; filename="a.png""#, b"\x89PNG --XyZ 1' union select", "")), b"XyZ");
        assert_eq!(marked.fields, fields(&[("f", "\u{fffd}PNG --XyZ 1' union select"), ("f", "a.png")]));
        // The last part that is taken apart holds the rest of the body: a file there is read.
        let many: Vec<u8> = (0..199).flat_map(|n| part(&format!(r#"form-data; name="n{n}""#), b"v", "")).collect();
        let body = closed([many, part(r#"form-data; name="f"; filename="a.png""#, b"\x89PNG", ""), part(r#"form-data; name="q""#, b"1' union select", "")].concat());
        assert!(body_of(&body, content_type).contains("union select"));
    }

    #[test]
    fn a_part_that_names_an_encoding_is_read_decoded_as_well() {
        let content_type = MULTIPART[0].1;
        let encoded = b"MScgdW5pb24gc2VsZWN0IHBhc3N3b3JkIGZyb20gdXNlcnM="; // base64 of the attack
        for (content, how) in [
            (&encoded[..], "base64"),
            (&[&encoded[..20], b"\r\n", &encoded[20..]].concat(), "BASE64"),
            (&encoded[..encoded.len() - 1], "base64"),
            (b"1=27 union sel=\r\nect password from users", "quoted-printable"),
            (b"1=27 union select password", "Quoted-Printable"),
        ] {
            let seen = seen(&closed(part(r#"form-data; name="q""#, content, &format!("Content-Transfer-Encoding: {how}\r\n"))), content_type);
            assert!(json::dumps(&seen["args"]).contains("q=1' union select password"), "{how}");
            let sent = String::from_utf8_lossy(content).replace("\r\n", " ").to_lowercase();
            assert!(seen["body"].as_str().unwrap().contains(&sent[..12]), "{how}"); // and as it was sent
        }
        for how in ["binary", "8bit", "7bit", "base64"] {
            let body = closed(part(r#"form-data; name="f"; filename="a.png""#, b"\x89PNG\x00", &format!("Content-Transfer-Encoding: {how}\r\n")));
            assert_eq!(json::dumps(&seen(&body, content_type)["args"]), r#"["f=a.png"]"#, "{how}");
        }
        let both = b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"\nContent-Transfer-Encoding: quoted-printable\nContent-Transfer-Encoding: base64\n\nMSc=3D\n";
        assert_eq!(multipart_form(both, b"XyZ").fields, fields(&[("q", "MSc=3D"), ("q", "MSc="), ("q", "1'")]));
        let read = |head: &[u8], content: &[u8]| decoded(head, content);
        let base64 = b"Content-Transfer-Encoding: base64";
        for (content, bytes) in [
            (&b"!!!"[..], &b""[..]),
            (b"YQ", b"a"),
            (b"YWJjZ", b"abc"),
            (b"YWJj", b"abc"),
            (b"YWI", b"ab"),
            (b"Y", b""),
            (b"", b""),
            (b"YR==", b"a"),
            (b"YWK", b"ab"),
            (b"/+/+ -_ \xff\x00 AA", b"\xff\xef\xfe\x00"),
        ] {
            assert_eq!(read(base64, content), [bytes.to_vec()], "{content:?}");
        }
        assert_eq!(read(b"content-transfer-encoding:BASE64 ", b"MScgdW5p\r\nb24gc2VsZWN0=ignored"), [b"1' union select".to_vec()]);
        let printable = b"Content-Transfer-Encoding: quoted-printable";
        assert_eq!(read(printable, b"a=3db=zz=\n"), [b"a=b=zz".to_vec()]);
        assert_eq!(read(printable, b"=41=4a=4A=4g=\r=\r\n=\n==41=4"), [b"AJJ=4g=\r=A=4".to_vec()]);
        assert_eq!(read(b"X: y\r\n\tContent-Transfer-Encoding:\tquoted-printable\x0b\r\n", b"=00=ff"), [b"\x00\xff".to_vec()]);
        // Each encoding once, in the order the lines appear; any other encoding is none.
        let thrice = b"Content-Transfer-Encoding: base64\nContent-Transfer-Encoding: quoted-printable\nContent-Transfer-Encoding: Base64";
        assert_eq!(read(thrice, b"YQ=3D=3d=\r\nYg"), [b"a".to_vec(), b"YQ==Yg".to_vec()]);
        for head in [&b"Content-Transfer-Encoding: 8bit\nContent-Transfer-Encoding: binary"[..], b"Content-Transfer-Encoding : base64", b"Content-Transfer-Encoding: base64; x"] {
            assert_eq!(read(head, b"YQ"), Vec::<Vec<u8>>::new());
        }
    }

    #[test]
    fn the_boundary_as_clients_write_it() {
        assert_eq!(boundary_of("multipart/form-data; boundary=XyZ"), b"XyZ");
        assert_eq!(boundary_of("Multipart/Form-Data ; charset=utf-8; BOUNDARY=\"a b\" ; x=y"), b"a b");
        for written in ["----WebKitFormBoundary7MA4YWxkTrZu0gW", "---------------------------735323031399963166993862150", "------------------------d74496d66958873e", "0f2b9c6c-2c1d-4c7e-9d5a-7a4f8f6f1a11", "a'b+c_d-e.f"] {
            assert_eq!(boundary_of(&format!("multipart/form-data; boundary={written}")), written.as_bytes());
        }
        assert_eq!(boundary_of("multipart/form-data; boundary=\"==============7330845974216740156==\""), b"==============7330845974216740156==");
        for (written, boundary) in [
            ("multipart/form-data;boundary=XyZ", "XyZ"),
            ("multipart/form-data; boundary=XyZ \t", "XyZ"),
            ("\tmultipart/form-data\t; boundary=a'b+c_d-e.f", "a'b+c_d-e.f"),
            (" multipart/form-data ; boundary=x", "x"),
            ("multipart/form-data; boundary=\"a(b),c/d:e=f?g h\"", "a(b),c/d:e=f?g h"),
            ("multipart/form-data; boundary=\"==\"", "=="),
            ("multipart/form-data; boundary=\"x\"", "x"),
            ("multipart/form-data; boundary=\"x=y\"", "x=y"),
            ("multipart/form-data; boundary=x; xboundary=y", "x"),
            ("multipart/form-data; boundary=x;", "x"),
            ("multipart/form-data; boundary=x; ; a", "x"),
            ("multipart/form-data;  boundary=A", "A"),
            ("multipart/form-data;\tBOUNDARY=A ", "A"),
            ("multipart/form-data; x =1; boundary=A", "A"),
            // As Python reads it: a blank that begins a quoted boundary is taken.
            ("multipart/form-data; boundary=\" x\"", " x"),
        ] {
            assert_eq!(boundary_of(written), boundary.as_bytes(), "{written}");
        }
        assert_eq!(boundary_of(&format!("multipart/form-data ; boundary={}", "x".repeat(200))).len(), 200);
        assert_eq!(boundary_of(&format!("multipart/form-data; boundary=\"{}\"", "x".repeat(200))).len(), 200);
    }

    #[test]
    fn a_boundary_that_can_be_read_in_two_ways_is_none() {
        for written in [
            "multipart/form-data",
            "multipart/form-data; boundary=",
            "multipart/form-data; boundary=A; boundary=B",
            "multipart/form-data; boundary=A; BOUNDARY=B",
            "multipart/form-data; boundary=A; boundary*=utf-8''B",
            "multipart/form-data; boundary*=utf-8''B",
            "multipart/form-data; boundary=B A",
            "multipart/form-data; boundary = A",
            "multipart/form-data; boundary =A",
            "multipart/form-data; boundary\t=A",
            "multipart/form-data; boundary \u{a0}=A",
            "multipart/form-data; boundary\u{a0}=A",
            "multipart/form-data; boundaryx =1",
            "multipart/form-data; boundary= A",
            "multipart/form-data; boundary=\"a;b\"",
            "multipart/form-data; boundary=\"a \"",
            "multipart/form-data; boundary=\"a",
            "multipart/form-data; boundary=\"a\\\"b\"",
            "multipart/form-data; boundary=caf\u{e9}",
            "multipart/form-data; boundary=\"caf\u{e9}\"",
            "multipart/form-data; boundary=a/b",
            "application/x-www-form-urlencoded; x=multipart/form-data; boundary=A",
            "application/xml; x=multipart/form-data; boundary=A",
            "boundary=first; boundary=second",
            "multipart/form-data; charset=\"x; boundary=B\"; boundary=A",
            "multipart/mixed; boundary=A",
            "multipart/form-data; boundary=\"\"",
            "multipart/form-data; boundary=\"",
            "multipart/form-data; boundary=\"x\" y",
            "multipart/form-data; boundary=\"x\ty\"",
            "multipart/form-data; boundary=x; Boundary2=y",
            "multipart/form-data; boundary=x; boundaryx",
            "multipart/form-data; boundaryx=1; boundary=x",
            "multipart/form-data; boundary",
            "multipart/form-data; boundary=x=y",
            "multipart/form-data; BOUND\u{130}ARY=x",
            "multipart/form-data; \u{212a}boundary=x",
            "MULT\u{130}PART/form-data; boundary=x",
            "multipart/form-data\u{a0}; boundary=x",
            "multipart/form-data; boundary=x\u{a0}",
            "multipart/form-data, x; boundary=x",
            "multipart/form-data; boundary=x; boundary=x",
            "",
            ";boundary=x",
        ] {
            assert_eq!(boundary_of(written), b"", "{written}");
        }
        assert_eq!(boundary_of(&format!("multipart/form-data; boundary={}", "x".repeat(201))), b"");
        assert_eq!(boundary_of(&format!("multipart/form-data; boundary=\"{}\"", "x".repeat(201))), b"");
        // Such a body is read as text, whole.
        let hidden = b"--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1' union select\r\n--B--\r\n";
        let body = [&b"--A\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\n\r\n"[..], hidden, b"\r\n--A--\r\n"].concat();
        for content_type in ["multipart/form-data; boundary=A; boundary=B", "multipart/form-data; boundary=B A"] {
            assert!(body_of(&body, content_type).contains("union select"), "{content_type}");
        }
        // A body that is called a form in passing is read as what it is called first.
        let passing = seen(b"q=1%27+union+select", "application/x-www-form-urlencoded; x=multipart/form-data; boundary=A");
        assert!(json::dumps(&passing["args"]).contains("q=1' union select"));
        assert!(body_of(b"q=1' union select", "multipart/form-data").contains("union select"));
        assert!(body_of(&form(), "multipart/form-data; boundary=other").contains("union select"));
    }

    #[test]
    fn multipart_bodies_as_clients_write_them() {
        let expected = fields(&[("q", "1' UNION SELECT password"), ("upload", "../../shell.php"), ("password", "hunter2")]);
        assert_eq!(multipart_form(&form(), b"XyZ").fields, expected);
        // Lines that end in LF alone are not how clients write a form: every part is then read, the file too.
        let lf_only: Vec<u8> = form().into_iter().filter(|&byte| byte != b'\r').collect();
        let loose = multipart_form(&lf_only, b"XyZ").fields;
        assert_eq!(loose.iter().filter(|pair| expected.iter().any(|(_, value)| *value == pair.1)).cloned().collect::<Vec<_>>(), expected);
        assert!(loose[1].0 == "upload" && loose[1].1.contains("union select"));
        assert_eq!(multipart_form(&form()[..form().len() - b"--XyZ--\r\n".len()], b"XyZ").fields, expected); // no closing line
        // With anything around the form it is not as clients write it: the file is read as well, without its zero byte.
        let around = multipart_form(&[b"preamble\r\n".to_vec(), form(), b"epilogue".to_vec()].concat(), b"XyZ");
        assert_eq!(around.fields, fields(&[("q", "1' UNION SELECT password"), ("upload", "\u{fffd}PNG\u{1} union select"), ("upload", "../../shell.php"), ("password", "hunter2")]));
        assert!(around.said.ends_with("&password=hunter2&preamble\r\n&epilogue"));
        assert_eq!(multipart_form(b"no parts at all", b"XyZ"), Form::default());
        assert_eq!(multipart_form(&part("FORM-DATA; NAME=plain; FileName=a.txt", b"x", ""), b"XyZ").fields, fields(&[("plain", "a.txt")]));
        // A quoted parameter does not turn a field into a file.
        let trick = closed(part(r#"form-data; name="q"; x="\"; filename="a""#, b"1' or 1=1--", ""));
        assert!(json::dumps(&view("POST", "/submit", MULTIPART, &trick)["args"]).contains("\"q=1' or 1=1--\""));
        let named = closed(part(r#"form-data; name="a;b\"c"; filename="x;y.php""#, b"<?php", ""));
        assert_eq!(multipart_form(&named, b"XyZ").fields, fields(&[("a;b\"c", "<?php"), ("a;b\"c", "x;y.php")]));
        // The header of a part that is not plain ends at the first empty line, however lines end.
        for body in [
            &b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"\n\n1' union select\r\n\r\nx\r\n--XyZ--\r\n"[..],
            b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\n\n1' union select\r\n\r\nx\r\n--XyZ--\r\n",
            b"--XyZ\nContent-Disposition: form-data; name=\"q\"\n\r\n1' union select\n\nx\n--XyZ--\n",
        ] {
            assert!(seen(body, MULTIPART[0].1)["args"][0].as_str().unwrap().starts_with("q=1' union select"));
        }
    }

    #[test]
    fn parameters_are_split_outside_quoted_strings() {
        let texts = |parts: Vec<&[u8]>| parts.into_iter().map(|part| String::from_utf8_lossy(part).into_owned()).collect::<Vec<_>>();
        assert_eq!(texts(parameters(br#" a; b="x;y"; c="\";"; d"#)), [" a", r#" b="x;y""#, r#" c="\";""#, " d"]);
        assert_eq!(texts(parameters(br#"a="x;y"#)), [r#"a="x;y"#]); // a quotation mark that is never closed
        assert_eq!(texts(parameters(br#"a="x\"#)), [r#"a="x\"#]);
        assert_eq!(texts(parameters(b"")), [""]);
        assert_eq!(texts(parameters(b";;")), ["", "", ""]);
        assert_eq!(unquoted(br#""a\"b\\c"d"#), br#"a"b\c"#);
        assert_eq!(unquoted(br#""never closed\"#), br#"never closed\"#);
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
    fn nothing_a_multipart_form_says_is_left_unread() {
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
    fn what_is_kept_of_a_body_ends_where_a_credential_begins() {
        // The cases of tests/test_bodies.py.
        for (text, kept) in [
            ("user=alice&password=hunter2&x=1", "user=alice&password=<redacted>"),
            ("q=1&auth_token=", "q=1&auth_token=<redacted>"),
            ("user=alice&password=correct&horse&battery", "user=alice&password=<redacted>"),
            (r#"{"user": "alice", "password": "correct&horse\"battery", "n": 1}"#, r#"{"user": "alice", "password": <redacted>"#),
            (r#"{"a": "x\"y", "api_key": 12345, "b": 2}"#, r#"{"a": "x\"y", "api_key": <redacted>"#),
            (r#""password" : "a b c" , "x": "y""#, r#""password" : <redacted>"#),
            ("user[password]=x&z=1", "user[password]=<redacted>"),
            ("<login><user>alice</user><password>hunter2</password></login>", "<login><user>alice</user><password<redacted>"),
            (r#"mutation { login(user: "alice", password: "hunter2") { id } }"#, r#"mutation { login(user: "alice", password: <redacted>"#),
            ("csrfmiddlewaretoken=abc&title=hello&password=x&y=2", "csrfmiddlewaretoken=abc&title=hello&password=<redacted>"),
            ("authenticity_token=abc&comment=hello", "authenticity_token=abc&comment=hello"),
            ("_token=abc&q=1", "_token=abc&q=1"),
            ("x-csrf-token=1&api_key=2&c=3", "x-csrf-token=1&api_key=<redacted>"),
            // in markup the cut is at the name
            (r#"<password type="text">hunter2</password>"#, "<password<redacted>"),
            (r#"<ns1:password xsi:type="xsd:string">hunter2</ns1:password>"#, "<ns1:password<redacted>"),
            ("<m:token m:kind='bearer'>abc123</m:token>", "<m:token<redacted>"),
            ("<a>1</a></soap:password><b>2</b>", "<a>1</a></soap:password><b>2</b>"),
            // what looks like the start of an element need not be markup at all
            (r#"{"filter": "age<token", "token": "hunter2", "sort": "a>b"}"#, r#"{"filter": "age<token<redacted>"#),
            ("q=len<password&password=hunter2&next=a>b", "q=len<password<redacted>"),
            // a name of several words
            ("user=alice&password confirmation=hunter2&x=1", "user=alice&password confirmation=<redacted>"),
            (r#"{"secret answer": "fluffy", "n": 1}"#, r#"{"secret answer": <redacted>"#),
            ("password again=hunter2", "password again=<redacted>"),
            ("<a>1</a></password><b>2</b>", "<a>1</a></password><b>2</b>"),
            (r#"<user password="x" name="y">z</user>"#, "<user password=<redacted>"),
            ("<csrf_token>abc</csrf_token><q>1</q>", "<csrf_token>abc</csrf_token><q>1</q>"),
            // a word in a sentence that is given a value is cut as well
            ("title=my secret recipe: salt&comment=hello", "title=my secret recipe: <redacted>"),
            ("user=a&password = x&y=1", "user=a&password = <redacted>"),
            ("api_key[]=1&z=2", "api_key[]=<redacted>"),
            // not a name that is given a value
            ("nothing here", "nothing here"),
            ("password", "password"),
            (r#"{"note": "my password is x"}"#, r#"{"note": "my password is x"}"#),
            ("q=the token, the secret", "q=the token, the secret"),
        ] {
            assert_eq!(redact_body(text), kept, "{text}");
        }
        assert_eq!(redact_body(&format!("<password{}>hunter2", " a".repeat(300))), "<password<redacted>");
        assert!(matches!(redact_body("nothing to cut"), Cow::Borrowed(_)));
        // A prefix belongs to the name of an element: one of them, of no more than 64 characters.
        let forged = |count: usize, tag: &str| (0..count).map(|n| tag.replace("{n}", &n.to_string())).collect::<String>();
        for (text, kept) in [
            ("<:password>x".to_string(), "<:password<redacted>".to_string()),
            ("x:password=1".to_string(), "x:password=<redacted>".to_string()),
            (":password>x".to_string(), ":password><redacted>".to_string()),
            ("<a:b:password>x".to_string(), "<a:b:password><redacted>".to_string()),
            ("<a :password>x".to_string(), "<a :password><redacted>".to_string()),
            ("</a:password>=1".to_string(), "</a:password>=1".to_string()),
            (format!("<{}:password>x", "a".repeat(64)), format!("<{}:password<redacted>", "a".repeat(64))),
            (format!("<{}:password>x", "a".repeat(65)), format!("<{}:password><redacted>", "a".repeat(65))),
            (format!("</{}:password>=1", "a".repeat(64)), format!("</{}:password>=1", "a".repeat(64))),
            (format!("</{}:password>=1", "a".repeat(65)), format!("</{}:password><redacted>", "a".repeat(65))),
            ("<\u{e9}:password>x".to_string(), "<\u{e9}:password><redacted>".to_string()),
            ("<ns:csrf_token>v</ns:csrf_token><q>1</q>".to_string(), "<ns:csrf_token>v</ns:csrf_token><q>1</q>".to_string()),
            ("<ns:_token>v".to_string(), "<ns:_token>v".to_string()),
            ("<_token>v".to_string(), "<_token>v".to_string()),
            ("<password".to_string(), "<password<redacted>".to_string()),
            ("<password>".to_string(), "<password<redacted>".to_string()),
            ("a<password and b>c".to_string(), "a<password<redacted>".to_string()),
            ("<<password>x".to_string(), "<<password<redacted>".to_string()),
            ("</password=1".to_string(), "</password=1".to_string()),
            ("/password=1".to_string(), "/password=<redacted>".to_string()),
            // Anti-forgery names are passed over, 64 of them at most.
            (forged(64, "<csrf{n}_token>v") + "<password>x", forged(64, "<csrf{n}_token>v") + "<password<redacted>"),
            (forged(65, "<csrf{n}_token>v") + "<q>x", forged(64, "<csrf{n}_token>v") + "<csrf64_token<redacted>"),
            (forged(64, "<ns:csrf{n}_token>v") + "token again=1", forged(64, "<ns:csrf{n}_token>v") + "token again=<redacted>"),
            // Words and blanks after the name, within the 64 characters; then a quotation mark, blanks, what gives the value.
            ("password  confirmation   again = x".to_string(), "password  confirmation   again = <redacted>".to_string()),
            (format!("password{}=x", " a".repeat(31)), format!("password{}=<redacted>", " a".repeat(31))),
            (format!("password{}=x", " a".repeat(32)), format!("password{}=<redacted>", " a".repeat(32))),
            (format!("password{}=x", " ".repeat(64)), format!("password{}=<redacted>", " ".repeat(64))),
            (format!("password{}'=x", " ".repeat(63)), format!("password{}'=<redacted>", " ".repeat(63))),
            ("password and more words \"=x".to_string(), "password and more words \"=<redacted>".to_string()),
            ("password and more words \" =x".to_string(), "password and more words \" =<redacted>".to_string()),
            ("password a\"b=x".to_string(), "password a\"b=x".to_string()),
            ("my secret recipe: salt".to_string(), "my secret recipe: <redacted>".to_string()),
            ("the password, please: x".to_string(), "the password, please: x".to_string()),
            ("secret\u{a0}answer=x".to_string(), "secret\u{a0}answer=x".to_string()),
            ("token type: bearer".to_string(), "token type: <redacted>".to_string()),
            // Brackets belong to such a name as blanks do.
            ("user=a&password (again)=hunter2&x=1".to_string(), "user=a&password (again)=<redacted>".to_string()),
            ("password(again)=x".to_string(), "password(again)=<redacted>".to_string()),
            ("password ((x)) =x".to_string(), "password ((x)) =<redacted>".to_string()),
            ("token (the secret one): abc".to_string(), "token (the secret one): <redacted>".to_string()),
            ("secret(s)\"=x".to_string(), "secret(s)\"=<redacted>".to_string()),
            (format!("password{}=x", " (a)".repeat(16)), format!("password{}=<redacted>", " (a)".repeat(16))),
            ("password (again); x=1".to_string(), "password (again); x=1".to_string()),
            ("password {again}=x".to_string(), "password {again}=x".to_string()),
            ("(password)=x".to_string(), "(password)=<redacted>".to_string()),
            ("f(token)".to_string(), "f(token)".to_string()),
            ("call(token: abc)".to_string(), "call(token: <redacted>".to_string()),
        ] {
            assert_eq!(redact_body(&text), kept, "{text}");
        }
    }

    /// What is kept in the place of the query, the target and the parameters, as text.
    fn py_dumps_kept(view: &Value) -> String {
        json::dumps(&view["_kept"])
    }

    #[test]
    fn a_parameter_named_like_a_credential_is_seen_and_not_kept() {
        let host = [("Host", "shop.test")];
        let parts = |view: &Value| (view["query"].as_str().unwrap().to_string(), view["target"].as_str().unwrap().to_string(), json::dumps(&view["args"]));
        let seen = view("GET", "/login?user=alice&password=zqxj9k&next=/home", &host, b"");
        assert_eq!(
            parts(&seen),
            ("user=alice&password=zqxj9k&next=/home".to_string(), "/login?user=alice&password=zqxj9k&next=/home".to_string(), r#"["next=/home", "password=zqxj9k", "user=alice"]"#.to_string())
        );
        assert_eq!(
            json::dumps(&seen["_kept"]),
            r#"{"query": "user=alice&password=<redacted>&next=/home", "target": "/login?user=alice&password=<redacted>&next=/home", "args": ["next=/home", "password=<redacted>", "user=alice"]}"#
        );
        // `_kept` is the last field of the view, after `_secrets`.
        assert_eq!(seen.as_object().unwrap().keys().rev().take(2).collect::<Vec<_>>(), ["_kept", "_secrets"]);
        // A request with nothing to hide has no such field.
        let plain = view("GET", "/search?q=red+shoes&page=2", &host, b"");
        assert_eq!(plain["target"], "/search?q=red shoes&page=2");
        assert!(plain.get("_kept").is_none() && plain.as_object().unwrap().keys().next_back().map(String::as_str) == Some("_secrets"));
        // Wherever the parameter is sent.
        let form = view("POST", "/login", &[("Content-Type", "application/x-www-form-urlencoded")], b"user=alice&password=zqxj9k");
        assert_eq!(json::dumps(&form["args"]), r#"["password=zqxj9k", "user=alice"]"#);
        assert_eq!(json::dumps(&form["_kept"]), r#"{"query": "", "target": "/login", "args": ["password=<redacted>", "user=alice"]}"#);
        let told = view("POST", "/login", &[("Content-Type", "application/json")], br#"{"user": "alice", "api_key": "zqxj9k"}"#);
        assert_eq!(json::dumps(&told["args"]), r#"["api_key=zqxj9k", "user=alice"]"#);
        assert_eq!(json::dumps(&told["_kept"]), r#"{"query": "", "target": "/login", "args": ["api_key=<redacted>", "user=alice"]}"#);
        // Names in several spellings; the name is judged as it is sent for the query and as it is read for the parameters.
        let spelled = view("GET", "/a?TOKEN[]=%20Abc&csrf_token=1&Pass%77ord=%3Cx%3E&q=1&api%5Fkey=K+K&x-secret-y=&token=<redacted>", &host, b"");
        assert_eq!(spelled["query"], "token[]= abc&csrf_token=1&password=<x>&q=1&api_key=k k&x-secret-y=&token=<redacted>");
        assert_eq!(json::dumps(&spelled["args"]), r#"["api_key=k k", "csrf_token=1", "password=<x>", "q=1", "token=<redacted>", "token=abc", "x-secret-y="]"#);
        assert_eq!(spelled["_kept"]["query"], "token[]=<redacted>&csrf_token=<redacted>&password=<redacted>&q=1&api_key=<redacted>&x-secret-y=<redacted>&token=<redacted>");
        assert_eq!(json::dumps(&spelled["_kept"]["args"]), r#"["api_key=<redacted>", "csrf_token=<redacted>", "password=<redacted>", "q=1", "token=<redacted>", "x-secret-y=<redacted>"]"#);
        let twice = view("GET", "/a?token=a&token=a&TOKEN=b&q=token", &host, b"");
        assert_eq!(json::dumps(&twice["args"]), r#"["q=token", "token=a", "token=b"]"#);
        assert_eq!(json::dumps(&twice["_kept"]), r#"{"query": "token=<redacted>&token=<redacted>&token=<redacted>&q=token", "target": "/a?token=<redacted>&token=<redacted>&token=<redacted>&q=token", "args": ["q=token", "token=<redacted>"]}"#);
        assert_eq!(json::dumps(&view("GET", "/a?token=", &host, b"")["_kept"]), r#"{"query": "token=<redacted>", "target": "/a?token=<redacted>", "args": ["token=<redacted>"]}"#);
        // What is kept is what is seen: the value is the word itself, or the name is no name.
        for target in ["/a?token=<redacted>&q=1", "/a?Token=<redacted>", "/a?=token&%20=x"] {
            assert!(view("GET", target, &host, b"").get("_kept").is_none(), "{target}");
        }
        // A name that reads like a credential only once it is normalized: its value is kept in neither place.
        for (target, query, kept) in [
            ("/a?tok%2565n=zqxj9k", "token=zqxj9k", r#"{"query": "token=<redacted>", "target": "/a?token=<redacted>", "args": ["token=<redacted>"]}"#),
            ("/a?\u{ff54}\u{ff4f}\u{ff4b}\u{ff45}\u{ff4e}=zqxj9k", "token=zqxj9k", r#"{"query": "token=<redacted>", "target": "/a?token=<redacted>", "args": ["token=<redacted>"]}"#),
            ("/a?pass%E2%80%8Bword=zqxj9k", "password=zqxj9k", r#"{"query": "password=<redacted>", "target": "/a?password=<redacted>", "args": ["password=<redacted>"]}"#),
            ("/a?x=1&PASS%57ORD=zqxj9k", "x=1&password=zqxj9k", r#"{"query": "x=1&password=<redacted>", "target": "/a?x=1&password=<redacted>", "args": ["password=<redacted>", "x=1"]}"#),
            ("/a?tok%25252565n=zqxj9k", "token=zqxj9k", r#"{"query": "token=<redacted>", "target": "/a?token=<redacted>", "args": ["token=<redacted>"]}"#),
            ("/a?%74oken[]=zqxj9k&q=1", "token[]=zqxj9k&q=1", r#"{"query": "token[]=<redacted>&q=1", "target": "/a?token[]=<redacted>&q=1", "args": ["q=1", "token=<redacted>"]}"#),
        ] {
            let seen = view("GET", target, &host, b"");
            assert_eq!((seen["query"].as_str(), json::dumps(&seen["_kept"]).as_str()), (Some(query), kept), "{target}");
        }
        for target in ["/a?to&#107;en=zqxj9k", "/a?pass%00word=zqxj9k", "/a?pass/**/word=zqxj9k", "/a?to\u{301}ken=zqxj9k", "/a?q=token&id=zqxj9k"] {
            assert!(view("GET", target, &host, b"").get("_kept").is_none(), "{target}");
        }
        // A name is cut to 128 characters among the parameters and not in the query: the value is kept
        // in neither, wherever the word stands, and wherever the parameter is sent.
        let kept_of = |sent: &Value| py_dumps_kept(sent);
        for name in [
            format!("{}token", "x".repeat(123)),
            format!("{}token", "x".repeat(124)),
            format!("{}token", "x".repeat(125)),
            format!("{}token", "x".repeat(128)),
            format!("{}tok%2565n", "x".repeat(124)),
            format!("{}password", "x".repeat(300)),
            format!("{}\u{ff54}\u{ff4f}\u{ff4b}\u{ff45}\u{ff4e}", "x".repeat(124)),
            format!("{}tok%65n[]", "x".repeat(122)),
            format!("{}[token]", "x".repeat(127)),
            format!("{}token", "x".repeat(16381)),
            format!("token{}", "x".repeat(300)),
            format!("{}TOKEN", "X".repeat(124)),
        ] {
            let query = view("GET", &format!("/a?{name}=zqxj9k"), &host, b"");
            assert!(query.get("_kept").is_some() && !kept_of(&query).contains("zqxj9k"), "{}", &name[name.len() - 12..]);
            // In a form too. (Of a name of more than 16,384 characters the form is cut before the value.)
            let form = view("POST", "/a", &[("Content-Type", "application/x-www-form-urlencoded")], format!("{name}=zqxj9k").as_bytes());
            let stored = form.get("_kept").map_or(&form["args"], |kept| &kept["args"]);
            assert!(!json::dumps(stored).contains("zqxj9k") && (form.get("_kept").is_some() || name.len() > 16384), "{}", &name[name.len() - 12..]);
        }
        // `request_args`, either way.
        let args = |query: &str| request_args(&urllib::parse_qsl(query), "", "", &[], false);
        assert_eq!(args("token=abc123&q=1"), (vec!["q=1".to_string(), "token=abc123".to_string()], Some(vec!["q=1".to_string(), "token=<redacted>".to_string()]), Vec::new(), Vec::new()));
        assert_eq!(args("TOKEN[]=%20Abc&csrf_token=1").1, Some(vec!["csrf_token=<redacted>".to_string(), "token=<redacted>".to_string()]));
        assert_eq!(args("q=1").1, None);
        // The names of the values that were sent in another spelling. A number in JSON has no other.
        assert_eq!(args("Stage=OPEN&stage=open&q=a+b&x[]=%20y&token=S3").2, ["stage", "token", "x"]);
        assert_eq!(args("a=x%0Ay&b=x%0A&c=x%250Dy&d=x").3, ["a", "c"]);
        assert_eq!(more(&["slope=x;c''at /s''rv/./k".to_string(), "u=<url:file:///srv//x>".to_string(), "p=two words".to_string()], ""), ["slope=x;cat /srv/k", "u=file:///srv/x"]);
        assert_eq!(request_args(&[], r#"{"n": 1.50, "yes": true, "b": "B", "c": "c"}"#, "application/json", &[], false).2, ["b"]);
    }

    #[test]
    fn a_target_with_any_scheme_is_read_for_its_path() {
        for (target, path, query) in [
            ("ws://x/admin/config.json?a=1", "/admin/config.json", "a=1"),
            ("WSS://x:8443/.env", "/.env", ""),
            ("h2c+x-1.0://host", "/", ""),
            ("/a?u=ws://x/y", "/a", "u=ws://x/y"),
            ("foo:bar", "foo:bar", ""),
            ("x://[", "x://[", ""),
            ("x://[::1]/a?b", "/a", "b"),
            ("1x://h/a", "1x://h/a", ""),
            ("x+://h/a", "/a", ""),
            ("x-.+9://h/a?q", "/a", "q"),
            ("\u{e9}://h/a", "\u{e9}://h/a", ""),
            ("x_y://h/a", "x_y://h/a", ""),
            ("http://h", "/", ""),
            ("HtTp://h/A?B", "/A", "B"),
            ("file:///etc/passwd", "/etc/passwd", ""),
            ("a://", "/", ""),
            ("a:///", "/", ""),
            ("a://h?q", "/", "q"),
            ("a://h#f", "/", ""),
            ("ws:/x//y", "ws:/x//y", ""),
            ("://x/y", "://x/y", ""),
            (" ws://x/y", " ws://x/y", ""),
            ("ws://x/y z\t\n", "/y z", ""),
            ("x://user:pw@h:1/p;v=1?q=1", "/p;v=1", "q=1"),
            ("x://h\\a/b", "/b", ""),
            ("x://[v1.a]/p", "/p", ""),
            ("x://h/%2e%2e/a", "/%2e%2e/a", ""),
        ] {
            let (ours_path, ours_query) = split_target(target);
            assert_eq!((ours_path.as_ref(), ours_query.as_ref()), (path, query), "{target:?}");
        }
        assert_eq!(split_target(&format!("X://{}/p", "a".repeat(300))).0, "/p");
        assert_eq!(split_target(&format!("x://{}/p?q", "\u{301}".repeat(255))).0, "/p");
        assert!(split_target(&format!("x://{}/p?q", "\u{301}".repeat(256))).0.starts_with("x://"));
        assert_eq!(view("GET", "ws://x/admin/config.json", &[], b"")["path_clean"], "/admin/config.json");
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
            // The best of twenty batches: a busy machine is not what is measured.
            let rounds = 10_000;
            let mut best = f64::INFINITY;
            let mut total = 0usize;
            for _ in 0..20 {
                let started = std::time::Instant::now();
                for _ in 0..rounds {
                    let read = http_view("GET", std::hint::black_box(target), sent, body, "203.0.113.7");
                    total += read.principals.len();
                }
                best = best.min(started.elapsed().as_nanos() as f64 / rounds as f64);
            }
            println!("{best:>9.0} ns  {name}  ({total})");
        }
    }
}
