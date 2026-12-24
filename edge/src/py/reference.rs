//! Every function of `crate::py`, and the normalization built on them, against the reference
//! interpreter itself.
//!
//! `edge/tools/reference.py` prints what Python answers: for every code point, for every numeric
//! character reference, for every short byte sequence, and for a few million random texts made of
//! what is likely to be read differently. Each test here runs it and compares line by line.
//!
//! They need Python 3.14 with Unicode 16.0.0 (`python3.14` on the path, or the one `IMMUNITY_PYTHON`
//! names) and take a few minutes together, so they are ignored unless asked for:
//!
//! ```text
//! cargo test --release -- --ignored --nocapture reference
//! ```

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::Value;

use super::{hashlib, html, json, posixpath, text, unicodedata, urllib};
use crate::reader;

const SEED: usize = 20261212;

fn python() -> String {
    let candidates = match std::env::var("IMMUNITY_PYTHON") {
        Ok(named) => vec![named],
        Err(_) => vec!["python3.14".to_string(), "/opt/homebrew/bin/python3.14".to_string(), "/usr/local/bin/python3.14".to_string()],
    };
    let probe = "import sys, unicodedata; print(sys.version_info[0], sys.version_info[1], unicodedata.unidata_version)";
    for candidate in &candidates {
        if let Ok(output) = Command::new(candidate).args(["-c", probe]).output() {
            if String::from_utf8_lossy(&output.stdout).trim() == "3 14 16.0.0" {
                return candidate.clone();
            }
        }
    }
    panic!("the reference interpreter (Python 3.14 with Unicode 16.0.0) was not found among {candidates:?}; name it in IMMUNITY_PYTHON");
}

/// Runs `reference.py what count` and hands each line to `check`, which answers with what differs.
fn compare(what: &str, count: usize, mut check: impl FnMut(&[Value]) -> Result<(), String>) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut child = Command::new(python())
        .arg(root.join("tools").join("reference.py"))
        .args([what, &count.to_string(), &SEED.to_string()])
        .env("PYTHONPATH", root.join("..").join("src"))
        .stdout(Stdio::piped())
        .spawn()
        .expect("the reference interpreter starts");
    let mut lines = 0usize;
    let mut differences: Vec<String> = Vec::new();
    let mut different = 0usize;
    for line in BufReader::with_capacity(1 << 20, child.stdout.take().expect("a pipe")).lines() {
        let line = line.expect("a line of ASCII");
        let fields: Vec<Value> = serde_json::from_str(&line).unwrap_or_else(|error| panic!("{what}: a line that is not JSON ({error}): {line}"));
        lines += 1;
        if let Err(difference) = check(&fields) {
            different += 1;
            if differences.len() < 8 {
                differences.push(format!("{difference}\n    line: {}", &line[..line.len().min(600)]));
            }
        }
    }
    assert!(child.wait().expect("the interpreter ends").success(), "{what}: reference.py failed");
    assert!(lines > 0, "{what}: reference.py printed nothing");
    println!("reference {what}: {lines} lines compared, {different} differ");
    assert!(different == 0, "{what}: {different} of {lines} lines differ from Python:\n{}", differences.join("\n"));
}

fn string(value: &Value) -> &str {
    value.as_str().expect("a string")
}

fn same(what: &str, ours: &str, theirs: &Value) -> Result<(), String> {
    if ours == string(theirs) {
        Ok(())
    } else {
        Err(format!("{what}: Rust {ours:?}, Python {:?}", string(theirs)))
    }
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|at| u8::from_str_radix(&text[2 * at..2 * at + 2], 16).expect("hexadecimal")).collect()
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_every_code_point() {
    let mut seen = 0u32;
    compare("codepoints", 0, |fields| {
        let c = char::from_u32(fields[0].as_u64().expect("a code point") as u32).expect("a scalar value");
        seen += 1;
        let one = c.to_string();
        same("lower", &text::lower(&one), &fields[1])?;
        same("upper", &text::upper(&one), &fields[2])?;
        same("NFKC", &unicodedata::nfkc(&one), &fields[3])?;
        let bits = fields[4].as_u64().expect("bits");
        let (space, digit, decimal) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
        if (bits >> 3 & 1 != 0) != space || (bits >> 4 & 1 != 0) != space {
            return Err("Python's isspace, \\s and strip disagree".to_string());
        }
        if text::is_space(c) != space || text::isdigit(&one) != digit || text::is_decimal(c) != decimal {
            return Err(format!("isspace {} isdigit {} \\d {}", text::is_space(c), text::isdigit(&one), text::is_decimal(c)));
        }
        if u64::from(unicodedata::combining(c)) != fields[5].as_u64().expect("a class") {
            return Err(format!("combining {}", unicodedata::combining(c)));
        }
        Ok(())
    });
    assert_eq!(seen, 0x110000 - 0x800, "every code point but the surrogates");
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_character_references() {
    compare("charrefs", 0, |fields| same("unescape", &html::unescape(string(&fields[0])), &fields[1]));
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_utf8() {
    compare("utf8", 300_000, |fields| {
        let Some(first) = fields[0].as_u64() else {
            return same("decode", &text::decode_utf8(&unhex(string(&fields[0]))), &fields[1]);
        };
        // Every sequence of one, two and (after a byte that is not ASCII) three bytes that starts with this one.
        let first = first as u8;
        let mut all: Vec<u8> = Vec::with_capacity(1 << 20);
        let mut add = |data: &[u8]| {
            all.extend_from_slice(text::decode_utf8(data).as_bytes());
            all.push(b'\n');
        };
        add(&[first]);
        for second in 0..=255u8 {
            add(&[first, second]);
        }
        if first >= 0x80 {
            for second in 0..=255u8 {
                for third in 0..=255u8 {
                    add(&[first, second, third]);
                }
            }
        }
        same("digest of the sequences", &hashlib::sha256(&all), &fields[1])
    });
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_random_strings() {
    compare("strings", 1_500_000, |fields| {
        let input = string(&fields[0]);
        same("NFKC", &unicodedata::nfkc(input), &fields[1])?;
        same("lower", &text::lower(input), &fields[2])?;
        same("upper", &text::upper(input), &fields[3])
    });
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_quoting() {
    compare("quoting", 400_000, |fields| {
        let input = string(&fields[0]);
        same("unquote", &urllib::unquote(input), &fields[1])?;
        let ours: Vec<Value> = urllib::parse_qsl(input).into_iter().map(|(name, value)| Value::from(vec![name, value])).collect();
        if Value::Array(ours.clone()) == fields[2] {
            Ok(())
        } else {
            Err(format!("parse_qsl: Rust {ours:?}"))
        }
    });
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_entities() {
    compare("entities", 400_000, |fields| same("unescape", &html::unescape(string(&fields[0])), &fields[1]));
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_urls() {
    compare("urls", 600_000, |fields| {
        let ours = match urllib::urlsplit(string(&fields[0])) {
            Some((path, query)) => Value::from(vec![path, query]),
            None => Value::Null,
        };
        if ours == fields[1] {
            Ok(())
        } else {
            Err(format!("urlsplit: Rust {ours}"))
        }
    });
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_paths() {
    compare("paths", 300_000, |fields| same("normpath", &posixpath::normpath(string(&fields[0])), &fields[1]));
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_json() {
    compare("json", 400_000, |fields| {
        let ours = match json::loads_object(string(&fields[0])) {
            Some(members) => Value::Array(
                members.into_iter().map(|(name, member)| Value::Array(vec![Value::from(name), member.str().map_or(Value::Null, Value::from)])).collect(),
            ),
            None => Value::Null,
        };
        if ours == fields[1] {
            Ok(())
        } else {
            Err(format!("loads: Rust {ours}"))
        }
    });
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_floats() {
    compare("floats", 600_000, |fields| same("repr", &json::float_repr(f64::from_bits(fields[0].as_u64().expect("bits"))), &fields[1]));
}

/// The value `reference.py` meant: a float is written as `{"__float__": bits}`, because a float read
/// from JSON text by `serde_json` may be one unit in the last place off.
fn meant(value: &Value) -> Value {
    match value {
        Value::Object(members) if members.len() == 1 && members.contains_key("__float__") => {
            let float = f64::from_bits(members["__float__"].as_u64().expect("bits"));
            serde_json::Number::from_f64(float).map_or(Value::Null, Value::Number)
        }
        Value::Object(members) => Value::Object(members.iter().map(|(name, member)| (name.clone(), meant(member))).collect()),
        Value::Array(items) => Value::Array(items.iter().map(meant).collect()),
        other => other.clone(),
    }
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_dumps() {
    compare("dumps", 200_000, |fields| same("dumps", &json::dumps(&meant(&fields[0])), &fields[1]));
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_hashes() {
    compare("hashes", 3_000, |fields| {
        let data = unhex(string(&fields[0]));
        same("sha1", &hashlib::sha1(&data), &fields[1])?;
        same("sha256", &hashlib::sha256(&data), &fields[2])
    });
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_normalize() {
    compare("normalize", 600_000, |fields| {
        let input = string(&fields[0]);
        same("unescape", &reader::unescape(input), &fields[1])?;
        same("decode_layers", &reader::decode_layers(input), &fields[2])?;
        same("norm_text", &reader::norm_text(input, reader::MAX_FIELD, false), &fields[3])?;
        same("norm_text plus", &reader::norm_text(input, reader::MAX_FIELD, true), &fields[4])?;
        same("norm_text limit 5", &reader::norm_text(input, 5, false), &fields[5])?;
        if reader::has_null(input) != fields[6].as_bool().expect("a bool") {
            return Err(format!("has_null: Rust {}", reader::has_null(input)));
        }
        let (decoded, cleaned) = reader::norm_path(input);
        same("norm_path decoded", &decoded, &fields[7][0])?;
        same("norm_path cleaned", &cleaned, &fields[7][1])?;
        same("path_template", &reader::path_template(input), &fields[8])?;
        same("route_of", &reader::route_of(input), &fields[9])?;
        let (path, query) = reader::split_target(input);
        same("split_target path", &path, &fields[10][0])?;
        same("split_target query", &query, &fields[10][1])
    });
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_every_code_point_normalized() {
    let mut seen = 0u32;
    compare("everychar", 0, |fields| {
        let c = char::from_u32(fields[0].as_u64().expect("a code point") as u32).expect("a scalar value");
        seen += 1;
        same("norm_text between letters", &reader::norm_text(&format!("A{c}\u{3a3}"), reader::MAX_FIELD, false), &fields[1])?;
        // `urllib.parse.quote(c, safe="")`: every byte as %XX, but for the unreserved characters.
        let quoted: String = if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '~') {
            c.to_string()
        } else {
            c.to_string().bytes().map(|byte| format!("%{byte:02X}")).collect()
        };
        same("norm_text percent-encoded", &reader::norm_text(&quoted, reader::MAX_FIELD, false), &fields[2])?;
        let (decoded, cleaned) = reader::norm_path(&format!("{c}/{c}"));
        same("norm_path decoded", &decoded, &fields[3][0])?;
        same("norm_path cleaned", &cleaned, &fields[3][1])?;
        same("path_template", &reader::path_template(&format!("/{c}/{c}{c}")), &fields[4])?;
        let (args, _, _) = reader::request_args(&urllib::parse_qsl(&format!("a[{c}]={c}")), "", "", &[], false);
        if Value::from(args.clone()) != fields[5] {
            return Err(format!("request_args: Rust {args:?}"));
        }
        if reader::has_null(&c.to_string()) != fields[6].as_bool().expect("a bool") {
            return Err("has_null".to_string());
        }
        // In the engine's list of marks or not: thirty-one in a row lose one, or none.
        same("cap_marks", &reader::cap_marks(&format!("a{}", c.to_string().repeat(31))), &fields[7])
    });
    assert_eq!(seen, 0x110000 - 0x800, "every code point but the surrogates");
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_marks() {
    compare("marks", 400_000, |fields| {
        let input = string(&fields[0]);
        same("cap_marks", &reader::cap_marks(input), &fields[1])?;
        same("norm_text", &reader::norm_text(input, reader::MAX_FIELD, false), &fields[2])?;
        let (decoded, cleaned) = reader::norm_path(input);
        same("norm_path decoded", &decoded, &fields[3][0])?;
        same("norm_path cleaned", &cleaned, &fields[3][1])
    });
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A form as `reference.py` prints it: the fields, and what the form says.
fn form(read: reader::Form) -> Value {
    let fields: Vec<Value> = read.fields.into_iter().map(|(name, value)| Value::from(vec![name, value])).collect();
    Value::Array(vec![Value::Array(fields), Value::from(read.said)])
}

fn hexes(pieces: &[&[u8]]) -> Value {
    Value::Array(pieces.iter().map(|piece| Value::from(hex(piece))).collect())
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_bodies() {
    compare("bodies", 400_000, |fields| {
        let named = reader::boundary_of(string(&fields[0]));
        same("boundary_of", &hex(&named), &fields[1])?;
        let body = unhex(string(&fields[2]));
        let used = unhex(string(&fields[3]));
        let ours = if used.is_empty() { Value::Null } else { hexes(&reader::multipart_parts(&body, &used)) };
        if ours != fields[4] {
            return Err(format!("multipart_parts: Rust {ours}"));
        }
        let ours = if used.is_empty() { Value::Null } else { form(reader::multipart_form(&body, &used)) };
        if ours != fields[5] {
            return Err(format!("multipart_form with the boundary of the body: Rust {ours}"));
        }
        let ours = if named.is_empty() { Value::Null } else { form(reader::multipart_form(&body[..body.len().min(65536)], &named)) };
        if ours != fields[6] {
            return Err(format!("multipart_form with the boundary of the content type: Rust {ours}"));
        }
        Ok(())
    });
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_boundaries() {
    compare("boundaries", 400_000, |fields| same("boundary_of", &hex(&reader::boundary_of(string(&fields[0]))), &fields[1]));
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_parts() {
    compare("parts", 400_000, |fields| {
        let part = unhex(string(&fields[0]));
        let plain = reader::plain(&part);
        let shown = |value: Option<&[u8]>| value.map_or(Value::Null, |value| Value::from(hex(value)));
        let ours = plain.as_ref().map_or(Value::Null, |plain| {
            Value::Array(vec![Value::from(hex(plain.name)), shown(plain.filename), shown(plain.extended), Value::from(hex(plain.head)), Value::from(hex(plain.content))])
        });
        if ours != fields[1] {
            return Err(format!("_plain: Rust {ours}"));
        }
        let ours = plain.as_ref().map_or(Value::Null, |plain| Value::Bool(reader::is_a_file(plain.filename, plain.extended)));
        if ours != fields[2] {
            return Err(format!("_is_a_file: Rust {ours}"));
        }
        // The part between the lines the reference put around it, which end the way it says.
        let eol = unhex(string(&fields[4]));
        let ours = form(reader::multipart_form(&[b"--XyZ", &eol[..], &part[..], b"--XyZ--", &eol[..]].concat(), b"XyZ"));
        if ours != fields[3] {
            return Err(format!("multipart_form: Rust {ours}"));
        }
        Ok(())
    });
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_encodings() {
    compare("encodings", 400_000, |fields| {
        let ours = Value::Array(reader::decoded(&unhex(string(&fields[0])), &unhex(string(&fields[1]))).iter().map(|bytes| Value::from(hex(bytes))).collect());
        if ours != fields[2] {
            return Err(format!("_decoded: Rust {ours}"));
        }
        Ok(())
    });
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_nulls() {
    compare("nulls", 400_000, |fields| {
        let mut headers: Vec<(String, String)> = fields[0].as_str().map(|kind| ("Content-Type".to_string(), kind.to_string())).into_iter().collect();
        headers.extend(fields[1].as_str().map(|encoding| ("Content-Encoding".to_string(), encoding.to_string())));
        let ours = reader::http_view("POST", "/x", &headers, &unhex(string(&fields[2])), "203.0.113.7").view["has_null"].clone();
        if ours != fields[3] {
            return Err(format!("has_null: Rust {ours}"));
        }
        Ok(())
    });
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_dispositions() {
    compare("dispositions", 300_000, |fields| {
        let head = unhex(string(&fields[0]));
        let (name, filenames) = reader::disposition(&head);
        let ours = (name.map_or(Value::Null, |name| Value::from(hex(&name))), Value::Array(filenames.iter().map(|filename| Value::from(hex(filename))).collect()));
        if ours != (fields[1].clone(), fields[2].clone()) {
            return Err(format!("_disposition: Rust {} and {}", ours.0, ours.1));
        }
        let ours = hexes(&reader::parameters(&head));
        if ours != fields[3] {
            return Err(format!("_parameters: Rust {ours}"));
        }
        same("_unquoted", &hex(&reader::unquoted(&[b"\"", &head[..]].concat())), &fields[4])
    });
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_kept() {
    compare("kept", 400_000, |fields| {
        let headers: Vec<(String, String)> = fields[1].as_str().map(|kind| ("Content-Type".to_string(), kind.to_string())).into_iter().collect();
        let read = reader::http_view("POST", string(&fields[0]), &headers, &unhex(string(&fields[2])), "203.0.113.7");
        same("query", string(&read.view["query"]), &fields[3])?;
        same("target", string(&read.view["target"]), &fields[4])?;
        if read.view["args"] != fields[5] {
            return Err(format!("args: Rust {}", read.view["args"]));
        }
        let kept = read.view.get("_kept").cloned().unwrap_or(Value::Null);
        if kept != fields[6] {
            return Err(format!("_kept: Rust {kept}"));
        }
        same("stored_view", &json::dumps(&crate::front::stored_view(&read.view)), &fields[7])?;
        same("the text an event is stored as", &crate::engine::payload(&crate::engine::Event::new("e".to_string(), read.principals, read.view)), &fields[8])
    });
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_targets() {
    compare("targets", 300_000, |fields| {
        let (path, query) = reader::split_target(string(&fields[0]));
        same("split_target path", &path, &fields[1][0])?;
        same("split_target query", &query, &fields[1][1])
    });
}

#[test]
#[ignore = "needs the reference interpreter (Python 3.14): cargo test --release -- --ignored"]
fn reference_redact() {
    compare("redact", 600_000, |fields| same("redact_body", &reader::redact_body(string(&fields[0])), &fields[1]));
}
