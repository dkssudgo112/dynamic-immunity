//! `json.dumps(obj, ensure_ascii=False)`, `repr` of a float, and `json.loads` as far as the reader
//! uses it: a document that is an object, of which only the members at the top are looked at.

use std::collections::HashMap;
use std::fmt::Write as _;

use serde_json::Value;

/// `json.dumps(value, ensure_ascii=False)`: `, ` and `: ` between things, Python's escapes in strings
/// (only `"`, `\` and the controls below U+0020), and `repr` for a float.
pub fn dumps(value: &Value) -> String {
    let mut out = String::with_capacity(256);
    write_value(value, &mut out);
    out
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                let _ = write!(out, "{integer}");
            } else if let Some(integer) = number.as_u64() {
                let _ = write!(out, "{integer}");
            } else {
                // Python writes these three as JavaScript does, and everything else as `repr` does.
                match number.as_f64() {
                    Some(float) if float.is_nan() => out.push_str("NaN"),
                    Some(float) if float.is_infinite() => out.push_str(if float > 0.0 { "Infinity" } else { "-Infinity" }),
                    Some(float) => out.push_str(&float_repr(float)),
                    None => out.push_str("null"),
                }
            }
        }
        Value::String(text) => write_string(text, out),
        Value::Array(items) => {
            out.push('[');
            for (at, item) in items.iter().enumerate() {
                if at > 0 {
                    out.push_str(", ");
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(members) => {
            out.push('{');
            for (at, (name, member)) in members.iter().enumerate() {
                if at > 0 {
                    out.push_str(", ");
                }
                write_string(name, out);
                out.push_str(": ");
                write_value(member, out);
            }
            out.push('}');
        }
    }
}

fn write_string(text: &str, out: &mut String) {
    out.push('"');
    let mut copied = 0;
    for (at, byte) in text.bytes().enumerate() {
        let escape = match byte {
            b'"' => "\\\"",
            b'\\' => "\\\\",
            b'\n' => "\\n",
            b'\r' => "\\r",
            b'\t' => "\\t",
            0x08 => "\\b",
            0x0c => "\\f",
            0..=0x1f => "",
            _ => continue,
        };
        out.push_str(&text[copied..at]);
        if escape.is_empty() {
            let _ = write!(out, "\\u{byte:04x}");
        } else {
            out.push_str(escape);
        }
        copied = at + 1;
    }
    out.push_str(&text[copied..]);
    out.push('"');
}

/// `repr(x)` of a Python float: the shortest digits that read back as the same number, written out
/// in full between 1e-4 and 1e16 and with an exponent of at least two digits outside.
pub fn float_repr(x: f64) -> String {
    if x.is_nan() {
        return "nan".to_string();
    }
    if x.is_infinite() {
        return if x > 0.0 { "inf" } else { "-inf" }.to_string();
    }
    let mut out = String::with_capacity(24);
    if x.is_sign_negative() {
        out.push('-');
    }
    if x == 0.0 {
        out.push_str("0.0");
        return out;
    }
    let (digits, exponent) = shortest(x.abs());
    let point = exponent + 1; // where the decimal point stands among the digits
    let count = digits.len() as i32;
    if point <= -4 || point > 16 {
        out.push_str(&digits[..1]);
        if count > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        let _ = write!(out, "e{}{:02}", if exponent < 0 { '-' } else { '+' }, exponent.abs());
    } else if point <= 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat_n('0', (-point) as usize));
        out.push_str(&digits);
    } else if point >= count {
        out.push_str(&digits);
        out.extend(std::iter::repeat_n('0', (point - count) as usize));
        out.push_str(".0");
    } else {
        out.push_str(&digits[..point as usize]);
        out.push('.');
        out.push_str(&digits[point as usize..]);
    }
    out
}

/// The digits and the decimal exponent of `d.ddd × 10^exponent`: the fewest digits that read back
/// as `x`, and of those the nearest to it. `x` is positive and finite.
///
/// Rust's `{:e}` gives exactly that, with one difference from CPython's `repr` (David Gay's `dtoa`,
/// mode 0): when `x` lies exactly half-way between two candidates of the same length, Rust takes the
/// upper one and `dtoa` the one whose last digit is even. 686161044580915.25 is `...915.2` in Python.
fn shortest(x: f64) -> (String, i32) {
    let split = |text: &str| -> (String, i32) {
        let (mantissa, exponent) = text.split_once('e').unwrap_or((text, "0"));
        (mantissa.chars().filter(char::is_ascii_digit).collect(), exponent.parse().unwrap_or(0))
    };
    let (digits, exponent) = split(&format!("{x:e}"));
    let count = digits.len();
    let Ok(value) = digits.parse::<u64>() else { return (digits, exponent) };
    if count > 17 || value % 2 == 0 {
        return (digits, exponent); // the last digit is even already
    }
    // With one digit more, written exactly: a tie shows as the digits of a neighbour followed by a 5 and nothing else.
    let (longer, longer_exponent) = split(&format!("{x:.count$e}"));
    if longer_exponent != exponent || !longer.ends_with('5') {
        return (digits, exponent);
    }
    let Ok(below) = longer[..count].parse::<u64>() else { return (digits, exponent) };
    let neighbour = if below + 1 == value {
        below // Rust rounded up
    } else if below == value {
        value + 1 // Rust rounded down
    } else {
        return (digits, exponent);
    };
    let (exact, _) = split(&format!("{x:.800e}")); // every digit a double can have
    if exact[count + 1..].bytes().any(|digit| digit != b'0') {
        return (digits, exponent); // not exactly half-way
    }
    let mut even = neighbour.to_string();
    let mut even_exponent = exponent;
    if even.len() > count {
        even_exponent += 1; // 99..9 went up to 100..0
    } else if even.len() < count {
        return (digits, exponent);
    }
    let trimmed = even.trim_end_matches('0').len().max(1);
    even.truncate(trimmed);
    // The even one is only a candidate if it reads back as `x` too (below a power of two the lower half is narrower).
    let reads_back = format!("{even}e{}", even_exponent - (even.len() as i32 - 1)).parse::<f64>() == Ok(x);
    if reads_back {
        (even, even_exponent)
    } else {
        (digits, exponent)
    }
}

/// A member at the top of a JSON object, as far as the reader tells them apart.
#[derive(Debug, Clone, PartialEq)]
pub enum Member {
    /// A string. Where Python has half a surrogate pair (`"\ud800"`), this has `?`, which is what the
    /// engine makes of it before use.
    Text(String),
    /// An integer, as `str()` writes it.
    Integer(String),
    /// A float, `NaN` and the infinities included.
    Float(f64),
    Bool(bool),
    /// `null`, an array or an object.
    Other,
}

impl Member {
    /// `str(value)`, for the members Python's `str`, `int`, `float` and `bool` stand for.
    pub fn str(&self) -> Option<String> {
        match self {
            Member::Text(text) | Member::Integer(text) => Some(text.clone()),
            Member::Float(float) => Some(float_repr(*float)),
            Member::Bool(true) => Some("True".to_string()),
            Member::Bool(false) => Some("False".to_string()),
            Member::Other => None,
        }
    }
}

/// A JSON value with everything in it.
#[derive(Debug, Clone, PartialEq)]
pub enum Tree {
    Text(String),
    Integer(String),
    Float(f64),
    Bool(bool),
    Null,
    List(Vec<Tree>),
    /// In the order of the `dict`: a name that comes twice keeps its first place and its last value.
    Object(Vec<(String, Tree)>),
    /// A list or an object below the levels that were asked for. It was only checked.
    Deep,
}

impl Tree {
    /// `str(value)`, for the values Python's `str`, `int`, `float` and `bool` stand for.
    pub fn str(&self) -> Option<String> {
        match self {
            Tree::Text(text) | Tree::Integer(text) => Some(text.clone()),
            Tree::Float(float) => Some(float_repr(*float)),
            Tree::Bool(true) => Some("True".to_string()),
            Tree::Bool(false) => Some("False".to_string()),
            _ => None,
        }
    }
}

/// `json.loads(text)`, with lists and objects read `levels` deep. `None` where Python raises `ValueError`.
pub fn loads(text: &str, levels: usize) -> Option<Tree> {
    let mut parser = Parser { text, bytes: text.as_bytes(), at: 0 };
    parser.blank();
    let tree = parser.tree(levels)?;
    parser.blank();
    (parser.at == parser.bytes.len()).then_some(tree)
}

/// The most digits Python turns into an `int` (`sys.get_int_max_str_digits()`); one more is `ValueError`.
const MAX_INT_DIGITS: usize = 4300;

/// A string as Python holds it: the text with `?` for each lone surrogate, and which surrogate
/// stood where, so that `"\ud800"` and `"?"` are still two different names.
type Name = (String, Vec<(usize, u16)>);

/// `json.loads(text)` for a text whose value is an object: its members in the order of the `dict`
/// (a name that comes twice keeps its first place and its last value). `None` where `json.loads`
/// raises `ValueError` or gives something that is not an object.
///
/// This is Python's JSON, not the standard's: `NaN`, `Infinity` and `-Infinity` are numbers, an
/// integer may have any number of digits up to 4,300, a string may hold half a surrogate pair but no
/// raw control character, and only space, tab, line feed and carriage return are white space.
/// Nesting is followed without recursion, to any depth. (CPython 3.14 gives up with `RecursionError`
/// only far beyond the 16,384 characters the reader hands over; older versions earlier.)
pub fn loads_object(text: &str) -> Option<Vec<(String, Member)>> {
    let mut parser = Parser { text, bytes: text.as_bytes(), at: 0 };
    parser.blank();
    if parser.peek() != Some(b'{') {
        // Something else may be valid JSON; it is not an object. Whether it is valid does not matter here.
        return None;
    }
    parser.at += 1;
    let mut members: Vec<(String, Member)> = Vec::new();
    let mut places: HashMap<Name, usize> = HashMap::new();
    parser.blank();
    if parser.peek() == Some(b'}') {
        parser.at += 1;
    } else {
        loop {
            if parser.peek() != Some(b'"') {
                return None;
            }
            let name = parser.string()?;
            parser.colon()?;
            let member = parser.member()?;
            match places.get(&name) {
                Some(&place) => members[place].1 = member,
                None => {
                    members.push((name.0.clone(), member));
                    places.insert(name, members.len() - 1);
                }
            }
            parser.blank();
            match parser.peek()? {
                b'}' => {
                    parser.at += 1;
                    break;
                }
                b',' => {
                    parser.at += 1;
                    parser.blank();
                }
                _ => return None,
            }
        }
    }
    parser.blank();
    (parser.at == parser.bytes.len()).then_some(members)
}

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn blank(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn word(&mut self, word: &str) -> Option<()> {
        self.bytes[self.at..].starts_with(word.as_bytes()).then(|| self.at += word.len())
    }

    /// The `:` after a name, with the white space around it.
    fn colon(&mut self) -> Option<()> {
        self.blank();
        if self.peek()? != b':' {
            return None;
        }
        self.at += 1;
        self.blank();
        Some(())
    }

    /// Any value. An array or an object is only checked.
    fn member(&mut self) -> Option<Member> {
        match self.peek()? {
            b'"' => self.string().map(|(text, _)| Member::Text(text)),
            b'{' | b'[' => self.nested().map(|()| Member::Other),
            b'n' => self.word("null").map(|()| Member::Other),
            b't' => self.word("true").map(|()| Member::Bool(true)),
            b'f' => self.word("false").map(|()| Member::Bool(false)),
            b'N' => self.word("NaN").map(|()| Member::Float(f64::NAN)),
            b'I' => self.word("Infinity").map(|()| Member::Float(f64::INFINITY)),
            b'-' if self.bytes[self.at..].starts_with(b"-Infinity") => self.word("-Infinity").map(|()| Member::Float(f64::NEG_INFINITY)),
            _ => self.number(),
        }
    }

    /// Any value with what is in it, `levels` lists and objects deep.
    fn tree(&mut self, levels: usize) -> Option<Tree> {
        let open = self.peek()?;
        if !matches!(open, b'{' | b'[') {
            return Some(match self.member()? {
                Member::Text(text) => Tree::Text(text),
                Member::Integer(text) => Tree::Integer(text),
                Member::Float(float) => Tree::Float(float),
                Member::Bool(is) => Tree::Bool(is),
                Member::Other => Tree::Null,
            });
        }
        if levels == 0 {
            return self.nested().map(|()| Tree::Deep);
        }
        self.at += 1;
        self.blank();
        let mut items: Vec<Tree> = Vec::new();
        let mut members: Vec<(String, Tree)> = Vec::new();
        let mut places: HashMap<Name, usize> = HashMap::new();
        let end = if open == b'{' { b'}' } else { b']' };
        if self.peek()? == end {
            self.at += 1;
        } else {
            loop {
                if open == b'[' {
                    items.push(self.tree(levels - 1)?);
                } else {
                    if self.peek()? != b'"' {
                        return None;
                    }
                    let name = self.string()?;
                    self.colon()?;
                    let value = self.tree(levels - 1)?;
                    match places.get(&name) {
                        Some(&place) => members[place].1 = value,
                        None => {
                            members.push((name.0.clone(), value));
                            places.insert(name, members.len() - 1);
                        }
                    }
                }
                self.blank();
                match self.peek()? {
                    b',' => {
                        self.at += 1;
                        self.blank();
                    }
                    byte if byte == end => {
                        self.at += 1;
                        break;
                    }
                    _ => return None,
                }
            }
        }
        Some(if open == b'{' { Tree::Object(members) } else { Tree::List(items) })
    }

    /// An array or an object and everything in it, with a list of what is open instead of recursion.
    fn nested(&mut self) -> Option<()> {
        let mut open: Vec<u8> = Vec::new();
        loop {
            // A value starts here.
            match self.peek()? {
                b'{' => {
                    self.at += 1;
                    self.blank();
                    if self.peek()? == b'}' {
                        self.at += 1;
                    } else {
                        open.push(b'{');
                        self.name()?;
                        continue;
                    }
                }
                b'[' => {
                    self.at += 1;
                    self.blank();
                    if self.peek()? == b']' {
                        self.at += 1;
                    } else {
                        open.push(b'[');
                        continue;
                    }
                }
                _ => {
                    self.member()?;
                }
            }
            // A value has ended: close what it ends, or go on to the next one.
            loop {
                let Some(&container) = open.last() else { return Some(()) };
                self.blank();
                match (container, self.peek()?) {
                    (b'{', b'}') | (b'[', b']') => {
                        self.at += 1;
                        open.pop();
                    }
                    (b'{', b',') => {
                        self.at += 1;
                        self.blank();
                        self.name()?;
                        break;
                    }
                    (b'[', b',') => {
                        self.at += 1;
                        self.blank();
                        break;
                    }
                    _ => return None,
                }
            }
        }
    }

    /// A name in a nested object and the `:` after it.
    fn name(&mut self) -> Option<()> {
        if self.peek()? != b'"' {
            return None;
        }
        self.string()?;
        self.colon()
    }

    fn digits(&mut self) -> usize {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        self.at - start
    }

    fn number(&mut self) -> Option<Member> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        let integer_digits = match self.peek()? {
            b'0' => {
                self.at += 1;
                1
            }
            b'1'..=b'9' => self.digits(),
            _ => return None,
        };
        let mut float = false;
        if self.peek() == Some(b'.') && matches!(self.bytes.get(self.at + 1), Some(b'0'..=b'9')) {
            self.at += 1;
            self.digits();
            float = true;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            let mark = self.at;
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if self.digits() > 0 {
                float = true;
            } else {
                self.at = mark; // not an exponent: the number ended before the "e"
            }
        }
        let literal = &self.text[start..self.at];
        if float {
            return literal.parse::<f64>().ok().map(Member::Float);
        }
        if integer_digits > MAX_INT_DIGITS {
            return None;
        }
        Some(Member::Integer(if literal == "-0" { "0".to_string() } else { literal.to_string() }))
    }

    fn hex4(&mut self) -> Option<u16> {
        let mut unit = 0u16;
        for _ in 0..4 {
            let digit = (self.peek()? as char).to_digit(16)?;
            unit = unit << 4 | digit as u16;
            self.at += 1;
        }
        Some(unit)
    }

    /// The string whose opening quote is here.
    fn string(&mut self) -> Option<Name> {
        self.at += 1;
        let mut out = String::new();
        let mut lone = Vec::new();
        loop {
            let start = self.at;
            let stop = loop {
                match self.peek()? {
                    byte @ (b'"' | b'\\') => break byte,
                    0..=0x1f => return None, // a control character has to be escaped
                    _ => self.at += 1,
                }
            };
            out.push_str(&self.text[start..self.at]);
            self.at += 1;
            if stop == b'"' {
                return Some((out, lone));
            }
            let escape = self.peek()?;
            self.at += 1;
            match escape {
                b'"' | b'\\' | b'/' => out.push(escape as char),
                b'b' => out.push('\x08'),
                b'f' => out.push('\x0c'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let unit = self.hex4()?;
                    if (0xD800..0xDC00).contains(&unit) && self.bytes[self.at..].starts_with(b"\\u") {
                        // Followed by another escape: with a low surrogate the two are one character.
                        // If it is something else, it is read again as an escape of its own.
                        let mark = self.at;
                        self.at += 2;
                        let second = self.hex4()?;
                        if (0xDC00..0xE000).contains(&second) {
                            let code = 0x10000 + ((unit as u32 - 0xD800) << 10) + (second as u32 - 0xDC00);
                            out.push(char::from_u32(code)?);
                            continue;
                        }
                        self.at = mark;
                    }
                    match char::from_u32(unit as u32) {
                        Some(c) => out.push(c),
                        None => {
                            lone.push((out.len(), unit));
                            out.push('?');
                        }
                    }
                }
                _ => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dumps_is_pythons() {
        let value = json!({"b": [1, 2.5, -3, true, false, null, "x"], "a": {"n": {}, "e": []}, "s": "é \"q\" \\ / \u{7f} \u{2028}"});
        assert_eq!(
            dumps(&value),
            "{\"b\": [1, 2.5, -3, true, false, null, \"x\"], \"a\": {\"n\": {}, \"e\": []}, \"s\": \"é \\\"q\\\" \\\\ / \u{7f} \u{2028}\"}"
        );
        assert_eq!(dumps(&json!("\0\x01\x08\t\n\x0b\x0c\r\x1f ")), r#""\u0000\u0001\b\t\n\u000b\f\r\u001f ""#);
        assert_eq!(dumps(&json!(18446744073709551615u64)), "18446744073709551615");
        assert_eq!(dumps(&json!(-9223372036854775808i64)), "-9223372036854775808");
        assert_eq!(dumps(&json!([1e16, 1.5e-7, 100.0, 0.1])), "[1e+16, 1.5e-07, 100.0, 0.1]");
        assert_eq!(dumps(&json!([])), "[]");
        assert_eq!(dumps(&json!({})), "{}");
    }

    #[test]
    fn float_repr_is_pythons() {
        for (float, expected) in [
            ("0.0", "0.0"), ("-0.0", "-0.0"), ("1", "1.0"), ("-1.5", "-1.5"), ("0.1", "0.1"), ("100", "100.0"), ("1e15", "1000000000000000.0"),
            ("1e16", "1e+16"), ("1.5e16", "1.5e+16"), ("123456789012345680", "1.2345678901234568e+17"), ("0.0001", "0.0001"),
            ("0.00001", "1e-05"), ("0.000123", "0.000123"), ("1.5e-7", "1.5e-07"), ("1e100", "1e+100"),
            ("1.7976931348623157e308", "1.7976931348623157e+308"), ("5e-324", "5e-324"), ("2.2250738585072014e-308", "2.2250738585072014e-308"),
            ("9007199254740993", "9007199254740992.0"), ("1234.5678", "1234.5678"), ("0.30000000000000004", "0.30000000000000004"),
            ("9999999999999998", "9999999999999998.0"), ("0.5", "0.5"), ("2.5", "2.5"), ("2251799813685248.5", "2251799813685248.5"),
            // Exactly half-way between two shortest candidates: Python takes the even digit, Rust's `{:e}` the upper one.
            ("686161044580915.25", "686161044580915.2"), ("270527014091200.125", "270527014091200.12"), ("686161044580915.75", "686161044580915.8"),
            ("9007199254740992", "9007199254740992.0"), ("inf", "inf"), ("-inf", "-inf"), ("NaN", "nan"),
        ] {
            assert_eq!(float_repr(float.parse().unwrap()), expected, "{float}");
        }
    }

    fn loaded(text: &str) -> Option<Vec<(String, String)>> {
        let members = loads_object(text)?;
        Some(members.into_iter().map(|(name, member)| (name, member.str().unwrap_or_else(|| "-".to_string()))).collect())
    }

    fn pairs(pairs: &[(&str, &str)]) -> Option<Vec<(String, String)>> {
        Some(pairs.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect())
    }

    #[test]
    fn loads_reads_pythons_json() {
        assert_eq!(loaded("{}"), pairs(&[]));
        assert_eq!(loaded("{ \t\r\n} \n"), pairs(&[]));
        assert_eq!(
            loaded(r#"{"s": "x", "i": -12, "f": 1.50, "t": true, "n": null, "a": [1, {"b": [ ]}], "o": {"k": "v"}}"#),
            pairs(&[("s", "x"), ("i", "-12"), ("f", "1.5"), ("t", "True"), ("n", "-"), ("a", "-"), ("o", "-")])
        );
        assert_eq!(
            loaded(r#"{"a": NaN, "b": Infinity, "c": -Infinity, "d": -0, "e": 1E400, "f": -1e-400, "g": 1e2, "h": 0.1e1, "i": false}"#),
            pairs(&[("a", "nan"), ("b", "inf"), ("c", "-inf"), ("d", "0"), ("e", "inf"), ("f", "-0.0"), ("g", "100.0"), ("h", "1.0"), ("i", "False")])
        );
        assert_eq!(loaded(r#"{"a": 1, "b": 2, "a": [3], "b": "4"}"#), pairs(&[("a", "-"), ("b", "4")])); // first place, last value
        assert_eq!(loaded(r#"{"\"\\\/\b\f\n\r\t\u00e9\u0000": "\ud83d\ude00"}"#), pairs(&[("\"\\/\x08\x0c\n\r\t\u{e9}\0", "\u{1f600}")]));
        let long = "9".repeat(4300);
        assert_eq!(loaded(&format!(r#"{{"a": {long}, "b": -{long}}}"#)), pairs(&[("a", &long), ("b", &format!("-{long}"))]));
        assert_eq!(loaded(&format!(r#"{{"a": 1.{long}{long}e{long}}}"#)), pairs(&[("a", "inf")]));
        assert_eq!(loaded("{\"a\u{7f}\u{85}é\": \"\u{2028}\"}"), pairs(&[("a\u{7f}\u{85}é", "\u{2028}")]));
    }

    #[test]
    fn half_a_surrogate_pair_is_read_and_becomes_a_question_mark() {
        assert_eq!(loaded(r#"{"a": "x\ud800y", "b\udfff": 1}"#), pairs(&[("a", "x?y"), ("b?", "1")]));
        assert_eq!(loaded(r#"{"a": "\ud800\ud800\udc00\udc00\ud800A\ud800\n"}"#), pairs(&[("a", "?\u{10000}??A?\n")]));
        // Three different names in Python, though all three end as "?".
        assert_eq!(loaded(r#"{"\ud800": 1, "?": 2, "\udc00": 3, "\ud800": 4}"#), pairs(&[("?", "4"), ("?", "2"), ("?", "3")]));
        assert_eq!(loaded(r#"{"a": "\ud800\uZZZZ"}"#), None);
    }

    #[test]
    fn loads_refuses_what_python_refuses() {
        let long = "9".repeat(4301);
        for text in [
            "", " ", "{", "}", "{]", "[]", "5", "\"a\"", "null", "{\"a\"}", "{\"a\":}", "{\"a\": 1,}", "{,}", "{\"a\": 1 \"b\": 2}", "{a: 1}",
            "{'a': 1}", "{\"a\": 1}}", "{\"a\": 1} x", "{\"a\": 01}", "{\"a\": -}", "{\"a\": +1}", "{\"a\": .5}", "{\"a\": 1.}", "{\"a\": 1e}",
            "{\"a\": 1e+}", "{\"a\": 0x10}", "{\"a\": 1_0}", "{\"a\": nul}", "{\"a\": True}", "{\"a\": nan}", "{\"a\": -infinity}",
            "{\"a\": -NaN}", "{\"a\": \"\t\"}", "{\"a\": \"\n\"}", "{\"a\": \"\\x\"}", "{\"a\": \"\\u12\"}", "{\"a\": \"\\u12g4\"}",
            "{\"a\": \"abc}", "{\"a\": \"\\\"}", "{\"a\": [1,]}", "{\"a\": [1 2]}", "{\"a\": [}", "{\"a\": {\"b\"}}", "{\"a\": [[]}",
            "{\"a\": {\"b\": 1,}}", "{\"a\": [,1]}", "{\"a\": 1}\u{a0}", "{\u{a0}\"a\": 1}", "{\"a\":\x0c1}", "\u{feff}{}", "{\"a\": 1}\0",
            &format!("{{\"a\": {long}}}"), &format!("{{\"a\": [[-{long}]]}}"), &format!("{{\"a\": {{\"b\": {long}}}}}"),
        ] {
            assert_eq!(loaded(text), None, "{text:?}");
        }
    }

    #[test]
    fn nesting_of_any_depth_is_followed() {
        let deep = format!("{{\"b\": 1, \"a\": {}{}}}", "[".repeat(8000), "]".repeat(8000));
        assert_eq!(loaded(&deep), pairs(&[("b", "1"), ("a", "-")]));
        let deep = format!("{{\"b\": 1, \"a\": {}1{}}}", "{\"a\":".repeat(3000), "}".repeat(3000));
        assert_eq!(loaded(&deep), pairs(&[("b", "1"), ("a", "-")]));
        let open = format!("{{\"b\": 1, \"a\": {}}}", "[".repeat(8000));
        assert_eq!(loaded(&open), None);
    }
}
