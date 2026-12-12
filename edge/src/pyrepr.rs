//! What Python's `str()`, `repr()`, `float()` and `bool()` make of a JSON value.
//!
//! A rule compares everything as text: `str(actual) == str(expected)`. For a string that is the
//! string; for the rest it is what Python prints, and a dict or a list prints the `repr` of what
//! is inside it, quotes, escapes and all.
//!
//! Two things a `serde_json::Value` does not say, and what is done about them:
//!
//! * **The order of a dict's keys.** Python prints a dict in the order its keys were added.
//!   Without serde_json's `preserve_order` feature a `Value` keeps the keys sorted. This module
//!   finds out which it is (`keeps_order`) and, when the order is lost, renders a dict of two or
//!   more keys as a [`Text::Unordered`]: the text in one order, with the places marked where
//!   another order could differ. `exact.rs` answers from that only what is true in every order.
//! * **Whether a number was written as an integer.** `1e22` and `10000000000000000000000` are
//!   the same `Value`, and Python prints them differently. So is `-0` and `-0.0`. Such a number
//!   has no text here ([`Opaque`]).

use std::borrow::Cow;
use std::sync::OnceLock;

use serde_json::{Map, Number, Value};

use crate::pyre_set::contains;
use crate::rule_tables as tables;

/// Why a value has no text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opaque(pub &'static str);

const BIG: Opaque = Opaque("a number beyond 64 bits: a JSON value does not say whether Python read an int or a float");
/// Python prints a list in a list by calling itself, and stops at its recursion limit.
const MAX_DEPTH: usize = 200;
const DEEP: Opaque = Opaque("lists or dicts nested more than 200 deep: Python may reach its recursion limit");
const NEGATIVE_ZERO: Opaque = Opaque("negative zero: JSON's -0 is an int to Python and a float to serde_json");

/// Whether this build of serde_json keeps the keys of an object in the order they were given.
pub fn keeps_order() -> bool {
    static CELL: OnceLock<bool> = OnceLock::new();
    *CELL.get_or_init(|| {
        let mut map = Map::new();
        map.insert("b".to_string(), Value::Null);
        map.insert("a".to_string(), Value::Null);
        map.keys().next().is_some_and(|first| first == "b")
    })
}

/// `str()` of a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Text<'a> {
    Exact(Cow<'a, str>),
    Unordered(Unordered),
}

/// The text of a value that has a dict of two or more keys in it, in the order serde_json
/// gives, which need not be Python's.
///
/// The text is cut into *runs*: stretches that are the same and contiguous whatever the order.
/// A dict `{'a': 1, 'b': 2}` is the runs `{`, `'a': 1`, `, `, `'b': 2`, `}`: its items can
/// change places, and so the text between two runs can change, but never the text of a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unordered {
    pub text: String,
    /// Where each run ends in `text`, ascending; the last is the length of the text.
    pub ends: Vec<usize>,
    /// For each run, whether what comes before it, and after it, depends on the order.
    pub loose: Vec<(bool, bool)>,
}

impl Unordered {
    pub fn runs(&self) -> impl Iterator<Item = (&str, bool, bool)> + '_ {
        let mut start = 0;
        self.ends.iter().zip(&self.loose).map(move |(&end, &(before, after))| {
            let run = &self.text[start..end];
            start = end;
            (run, before, after)
        })
    }

    /// Whether `needle` lies inside one run: then it is there in every order.
    pub fn has_in_a_run(&self, needle: &str) -> bool {
        if needle.is_empty() {
            return true;
        }
        self.text.match_indices(needle).any(|(at, _)| {
            let run = self.ends.partition_point(|&end| end <= at);
            self.ends.get(run).is_some_and(|&end| at + needle.len() <= end)
        })
    }

    /// Whether some order could have `needle` across the border of two runs. May say yes when
    /// there is none; never says no when there is one.
    pub fn could_span(&self, needle: &str) -> bool {
        let needle_bytes = needle.as_bytes();
        // One side of a border is the end of a run that something else can follow; the other is
        // the start of a run that something else can come before.
        for cut in 1..needle_bytes.len() {
            if !needle.is_char_boundary(cut) {
                continue;
            }
            let (left, right) = (&needle_bytes[..cut], &needle_bytes[cut..]);
            let fits_left = self.runs().any(|(run, _, after)| after && (run.as_bytes().ends_with(left) || left.ends_with(run.as_bytes())));
            if fits_left
                && self.runs().any(|(run, before, _)| before && (run.as_bytes().starts_with(right) || right.starts_with(run.as_bytes())))
            {
                return true;
            }
        }
        false
    }
}

struct Writer {
    text: String,
    ends: Vec<usize>,
    loose: Vec<(bool, bool)>,
    /// Whether what comes before the run being written depends on the order.
    loose_start: bool,
    ordered: bool,
}

impl Writer {
    /// End the run being written. `after`: what follows it depends on the order; so does what
    /// comes before the next run.
    fn cut(&mut self, after: bool) {
        self.ends.push(self.text.len());
        self.loose.push((self.loose_start, after));
        self.loose_start = after;
    }

    fn value(&mut self, value: &Value, depth: usize) -> Result<(), Opaque> {
        if depth > MAX_DEPTH {
            return Err(DEEP);
        }
        match value {
            Value::Null => self.text.push_str("None"),
            Value::Bool(true) => self.text.push_str("True"),
            Value::Bool(false) => self.text.push_str("False"),
            Value::Number(number) => number_text(number, &mut self.text)?,
            Value::String(text) => repr_str(text, &mut self.text),
            Value::Array(items) => {
                self.text.push('[');
                for (at, item) in items.iter().enumerate() {
                    if at > 0 {
                        self.text.push_str(", ");
                    }
                    self.value(item, depth + 1)?;
                }
                self.text.push(']');
            }
            Value::Object(members) => {
                let shuffled = !self.ordered && members.len() > 1;
                self.text.push('{');
                for (at, (key, item)) in members.iter().enumerate() {
                    if shuffled {
                        // `{` and each `, ` are runs of their own, and so is each item.
                        if at > 0 {
                            self.cut(true);
                            self.text.push_str(", ");
                        }
                        self.cut(true);
                    } else if at > 0 {
                        self.text.push_str(", ");
                    }
                    repr_str(key, &mut self.text);
                    self.text.push_str(": ");
                    self.value(item, depth + 1)?;
                }
                if shuffled {
                    self.cut(true);
                }
                self.text.push('}');
            }
        }
        Ok(())
    }
}

/// `str(value)`.
pub fn str_of(value: &Value) -> Result<Text<'_>, Opaque> {
    match value {
        Value::String(text) => Ok(Text::Exact(Cow::Borrowed(text))),
        Value::Null => Ok(Text::Exact(Cow::Borrowed("None"))),
        Value::Bool(true) => Ok(Text::Exact(Cow::Borrowed("True"))),
        Value::Bool(false) => Ok(Text::Exact(Cow::Borrowed("False"))),
        _ => {
            let mut writer = Writer { text: String::new(), ends: Vec::new(), loose: Vec::new(), loose_start: false, ordered: keeps_order() };
            writer.value(value, 0)?;
            if writer.ends.is_empty() {
                return Ok(Text::Exact(Cow::Owned(writer.text)));
            }
            writer.cut(false);
            Ok(Text::Unordered(Unordered { text: writer.text, ends: writer.ends, loose: writer.loose }))
        }
    }
}

/// `str(value)` where it is one text whatever the order of keys, else why not.
pub fn exact_str(value: &Value) -> Result<Cow<'_, str>, Opaque> {
    match str_of(value)? {
        Text::Exact(text) => Ok(text),
        Text::Unordered(_) => Err(UNORDERED),
    }
}

pub const UNORDERED: Opaque = Opaque(
    "the text of a dict depends on the order of its keys, which this build of serde_json does not keep (enable its preserve_order feature)",
);

fn number_text(number: &Number, out: &mut String) -> Result<(), Opaque> {
    use std::fmt::Write;
    if let Some(value) = number.as_u64() {
        let _ = write!(out, "{value}");
    } else if let Some(value) = number.as_i64() {
        let _ = write!(out, "{value}");
    } else {
        let value = number.as_f64().ok_or(BIG)?;
        check_float(value)?;
        repr_float(value, out);
    }
    Ok(())
}

/// A float that a JSON integer could have turned into has no certain text.
fn check_float(value: f64) -> Result<(), Opaque> {
    if value == 0.0 && value.is_sign_negative() {
        return Err(NEGATIVE_ZERO);
    }
    // serde_json reads an integer that fits 64 bits as one; a larger one becomes the nearest
    // float, which for one just below -2^63 is -2^63 itself.
    if value >= 18446744073709551616.0 || value <= -9223372036854775808.0 {
        return Err(BIG);
    }
    Ok(())
}

/// `repr()` of a float: the shortest digits that read back as the same number, in the notation
/// Python chooses.
pub fn repr_float(value: f64, out: &mut String) {
    if value.is_nan() {
        out.push_str("nan");
        return;
    }
    if value.is_infinite() {
        out.push_str(if value > 0.0 { "inf" } else { "-inf" });
        return;
    }
    // Rust's `{:e}` gives the shortest digits and the exponent of the first of them.
    let scientific = format!("{value:e}");
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let (sign, mantissa) = match mantissa.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", mantissa),
    };
    let mut digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    round_half_even(value.abs(), &mut digits, exponent);
    out.push_str(sign);
    // Python: the decimal point is after `point` digits; exponent notation outside -4 < point <= 16.
    let point = exponent + 1;
    if point <= -4 || point > 16 {
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if exponent < 0 { '-' } else { '+' });
        let magnitude = exponent.unsigned_abs();
        if magnitude < 10 {
            out.push('0');
        }
        out.push_str(&magnitude.to_string());
    } else if point <= 0 {
        out.push_str("0.");
        for _ in point..0 {
            out.push('0');
        }
        out.push_str(&digits);
    } else if digits.len() as i32 <= point {
        out.push_str(&digits);
        for _ in digits.len() as i32..point {
            out.push('0');
        }
        out.push_str(".0");
    } else {
        out.push_str(&digits[..point as usize]);
        out.push('.');
        out.push_str(&digits[point as usize..]);
    }
}

/// Make Rust's shortest digits Python's where the two differ.
///
/// Both give the fewest digits that read back as the same float. When the float lies exactly
/// half-way between two such candidates, Rust takes the upper one and Python (David Gay's
/// `dtoa`) the one whose last digit is even: `1125899906842624.25` is `...4.3` to Rust and
/// `...4.2` to Python. `digits` are Rust's, for a positive float whose first digit stands for
/// `10^exponent`.
fn round_half_even(value: f64, digits: &mut String, exponent: i32) {
    let count = digits.len() as i32;
    let Some(&last) = digits.as_bytes().last() else { return };
    // An even last digit is what Python takes too; an odd one may have been rounded up from a tie.
    if (last - b'0').is_multiple_of(2) || count > 17 {
        return;
    }
    let Ok(upper) = digits.parse::<u128>() else { return };
    // The point half-way to the candidate below: (upper * 10 - 5) * 10^power.
    let half = upper * 10 - 5;
    let power = exponent - count;
    // The float as odd * 2^twos.
    let bits = value.to_bits();
    let raw = ((bits >> 52) & 0x7FF) as i32;
    let fraction = bits & ((1 << 52) - 1);
    let (mut odd, mut twos) = if raw == 0 { (fraction, -1074) } else { (fraction | (1 << 52), raw - 1075) };
    if odd == 0 {
        return;
    }
    twos += odd.trailing_zeros() as i32;
    odd >>= odd.trailing_zeros();
    // `half` is odd, so half * 10^power is half * 5^power * 2^power.
    let fives = |power: u32| 5u128.checked_pow(power);
    let tie = twos == power
        && if power >= 0 {
            fives(power as u32).and_then(|scale| half.checked_mul(scale)) == Some(u128::from(odd))
        } else {
            fives(power.unsigned_abs()).and_then(|scale| u128::from(odd).checked_mul(scale)) == Some(half)
        };
    if !tie {
        return;
    }
    // The candidate below must be one: it reads back as the same float.
    let lower = format!("{}e{}", upper - 1, exponent - count + 1);
    if lower.parse::<f64>() == Ok(value) {
        digits.pop();
        digits.push((last - 1) as char);
    }
}

fn is_printable(c: char) -> bool {
    if c.is_ascii() {
        (' '..='~').contains(&c)
    } else {
        contains(tables::PRINTABLE, c as u32)
    }
}

/// `repr()` of a str.
pub fn repr_str(text: &str, out: &mut String) {
    use std::fmt::Write;
    let quote = if text.contains('\'') && !text.contains('"') { '"' } else { '\'' };
    out.push(quote);
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if is_printable(c) => out.push(c),
            c => {
                let code = c as u32;
                let _ = if code < 0x100 {
                    write!(out, "\\x{code:02x}")
                } else if code < 0x10000 {
                    write!(out, "\\u{code:04x}")
                } else {
                    write!(out, "\\U{code:08x}")
                };
            }
        }
    }
    out.push(quote);
}

/// `bool()` of a value.
pub fn truth(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(number) => number.as_f64().is_none_or(|value| value != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(members) => !members.is_empty(),
    }
}

/// `float(value)`: `None` where Python raises TypeError or ValueError.
pub fn float_of(value: &Value) -> Option<f64> {
    match value {
        Value::Null | Value::Array(_) | Value::Object(_) => None,
        Value::Bool(value) => Some(if *value { 1.0 } else { 0.0 }),
        Value::Number(number) => number.as_f64(),
        Value::String(text) => float_of_str(text),
    }
}

/// The decimal value of a digit of any script.
fn decimal(c: char) -> Option<u32> {
    let code = c as u32;
    let at = tables::DECIMAL.partition_point(|&(_, last, _)| last < code);
    let &(first, _, value) = tables::DECIMAL.get(at)?;
    (first <= code).then(|| value + (code - first))
}

/// `float(text)`.
///
/// Python first makes the text ASCII: a space of any script becomes a space, a digit of any
/// script its ASCII digit, and anything else outside ASCII ends the number. Then it takes
/// underscores out (each must stand between two digits), strips ASCII white space, and reads a
/// decimal number, `inf`, `infinity` or `nan`.
pub fn float_of_str(text: &str) -> Option<f64> {
    let mut ascii = String::with_capacity(text.len());
    for c in text.chars() {
        if (c as u32) < 127 {
            ascii.push(c);
        } else if contains(tables::SPACE, c as u32) {
            ascii.push(' ');
        } else {
            ascii.push(char::from_digit(decimal(c)?, 10)?);
        }
    }
    let mut cleaned = String::with_capacity(ascii.len());
    let mut previous = '\0';
    for c in ascii.chars() {
        if c == '\0' {
            return None;
        }
        if c == '_' {
            if !previous.is_ascii_digit() {
                return None;
            }
        } else {
            if previous == '_' && !c.is_ascii_digit() {
                return None;
            }
            cleaned.push(c);
        }
        previous = c;
    }
    if previous == '_' {
        return None;
    }
    let number = cleaned.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'));
    let (negative, unsigned) = match number.as_bytes().first()? {
        b'-' => (true, &number[1..]),
        b'+' => (false, &number[1..]),
        _ => (false, number),
    };
    let magnitude = if unsigned.eq_ignore_ascii_case("inf") || unsigned.eq_ignore_ascii_case("infinity") {
        f64::INFINITY
    } else if unsigned.eq_ignore_ascii_case("nan") {
        f64::NAN
    } else {
        // digits [. digits] [e [sign] digits], with a digit on at least one side of the point.
        let bytes = unsigned.as_bytes();
        let digits = |from: usize| bytes[from..].iter().take_while(|b| b.is_ascii_digit()).count();
        let whole = digits(0);
        let mut at = whole;
        let mut fraction = 0;
        if bytes.get(at) == Some(&b'.') {
            fraction = digits(at + 1);
            at += 1 + fraction;
        }
        if whole + fraction == 0 {
            return None;
        }
        if matches!(bytes.get(at), Some(b'e' | b'E')) {
            let sign = usize::from(matches!(bytes.get(at + 1), Some(b'+' | b'-')));
            let exponent = digits(at + 1 + sign);
            if exponent == 0 {
                return None;
            }
            at += 1 + sign + exponent;
        }
        if at != bytes.len() {
            return None;
        }
        unsigned.parse::<f64>().ok()?
    };
    Some(if negative { -magnitude } else { magnitude })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn text(value: Value) -> String {
        match str_of(&value) {
            Ok(Text::Exact(text)) => text.into_owned(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn scalars() {
        assert_eq!(text(json!(null)), "None");
        assert_eq!(text(json!(true)), "True");
        assert_eq!(text(json!(false)), "False");
        assert_eq!(text(json!("a'b")), "a'b");
        assert_eq!(text(json!(0)), "0");
        assert_eq!(text(json!(-7)), "-7");
        assert_eq!(text(json!(18446744073709551615u64)), "18446744073709551615");
        assert_eq!(text(json!(i64::MIN)), "-9223372036854775808");
    }

    #[test]
    fn floats() {
        for (value, expected) in [
            (1.5, "1.5"), (0.0, "0.0"), (100.0, "100.0"), (1e15, "1000000000000000.0"), (1e16, "1e+16"), (1.5e16, "1.5e+16"),
            (123456789012345678.0, "1.2345678901234568e+17"), (0.0001, "0.0001"), (0.00001, "1e-05"), (1.5e-7, "1.5e-07"),
            (5e-324, "5e-324"), (1.7976931348623157e308, "1.7976931348623157e+308"), (0.1, "0.1"), (-2.5, "-2.5"),
            (1234.5678, "1234.5678"), (9007199254740993.0, "9007199254740992.0"), (1e100, "1e+100"), (0.3, "0.3"),
            (2.0f64.powi(63), "9.223372036854776e+18"),
            // Half-way between two shortest candidates: Python takes the even one.
            // (...295.25, ...295.75, ...431.25 and 2^49 + 0.125, written so that they are exact.)
            (6741220533205181.0 / 4.0, "1685305133301295.2"), (6741220533205183.0 / 4.0, "1685305133301295.8"),
            (2.0f64.powi(-25), "2.9802322387695312e-08"), (-6677624753925725.0 / 4.0, "-1669406188481431.2"),
            (4503599627370497.0 / 8.0, "562949953421312.1"), (9007199254740991.0, "9007199254740991.0"), (0.5, "0.5"), (0.125, "0.125"),
        ] {
            let mut out = String::new();
            repr_float(value, &mut out);
            assert_eq!(out, expected);
        }
        assert_eq!(text(json!(1.5)), "1.5");
        assert_eq!(str_of(&json!(-0.0)), Err(NEGATIVE_ZERO));
        assert_eq!(str_of(&json!(1e22)), Err(BIG));
        assert_eq!(str_of(&json!(-1e19)), Err(BIG));
        assert_eq!(text(json!(1e19)), "1e+19");
        assert_eq!(str_of(&json!([1, -0.0])), Err(NEGATIVE_ZERO));
        let deep = (0..300).fold(json!(1), |inner, _| json!([inner]));
        assert_eq!(str_of(&deep), Err(DEEP));
        let shallow = (0..100).fold(json!(1), |inner, _| json!([inner]));
        assert_eq!(text(shallow), "[".repeat(100) + "1" + &"]".repeat(100));
    }

    #[test]
    fn strings_inside() {
        assert_eq!(text(json!(["a", "it's", "say \"hi\"", "both ' and \""])), r#"['a', "it's", 'say "hi"', 'both \' and "']"#);
        assert_eq!(text(json!(["\n\t\r\\", "\u{0}\u{7f}\u{80}\u{a0}\u{ad}", "\u{300}\u{200d}\u{2028}", "😀힣é", "\u{e000}\u{10ffff}"])),
            "['\\n\\t\\r\\\\', '\\x00\\x7f\\x80\\xa0\\xad', '\u{300}\\u200d\\u2028', '😀힣é', '\\ue000\\U0010ffff']");
        assert_eq!(text(json!([])), "[]");
        assert_eq!(text(json!({})), "{}");
        assert_eq!(text(json!([null, true, 1, 1.5, [], {}, [[1]], {"k": ["v", {"x": null}]}])),
            "[None, True, 1, 1.5, [], {}, [[1]], {'k': ['v', {'x': None}]}]");
        assert_eq!(text(json!({"it's": "x"})), r#"{"it's": 'x'}"#);
    }

    #[test]
    fn dicts_of_several_keys() {
        let value = json!({"b": "x", "a": [1, {"d": 1, "c": 2}], "e": {}});
        match str_of(&value).unwrap() {
            Text::Exact(text) => {
                assert!(keeps_order());
                assert_eq!(text, "{'b': 'x', 'a': [1, {'d': 1, 'c': 2}], 'e': {}}");
            }
            Text::Unordered(unordered) => {
                assert!(!keeps_order());
                assert_eq!(unordered.text, "{'a': [1, {'c': 2, 'd': 1}], 'b': 'x', 'e': {}}");
                let runs: Vec<(&str, bool, bool)> = unordered.runs().collect();
                assert_eq!(runs, vec![
                    ("{", false, true), ("'a': [1, {", true, true), ("'c': 2", true, true), (", ", true, true), ("'d': 1", true, true),
                    ("}]", true, true), (", ", true, true), ("'b': 'x'", true, true), (", ", true, true), ("'e': {}", true, true),
                    ("}", true, false),
                ]);
                assert!(unordered.has_in_a_run("'b': 'x'") && unordered.has_in_a_run("[1, {") && unordered.has_in_a_run(", "));
                assert!(!unordered.has_in_a_run("{'a'") && !unordered.has_in_a_run("'x', 'e'") && !unordered.has_in_a_run("zz"));
                assert!(unordered.could_span("'x', 'e'") && unordered.could_span("{'b'") && unordered.could_span("1}"));
                assert!(!unordered.could_span("zz") && !unordered.could_span("x'b") && !unordered.could_span("sqlmap"));
            }
        }
        assert_eq!(exact_str(&json!({"only": {"one": 1}})).unwrap(), "{'only': {'one': 1}}");
    }

    #[test]
    fn truth_and_numbers() {
        for (value, expected) in [
            (json!(null), false), (json!(false), false), (json!(0), false), (json!(0.0), false), (json!(-0.0), false), (json!(""), false),
            (json!([]), false), (json!({}), false), (json!(true), true), (json!(1), true), (json!(0.5), true), (json!("0"), true),
            (json!([0]), true), (json!({"a": 0}), true), (json!(1e300), true),
        ] {
            assert_eq!(truth(&value), expected, "{value}");
        }
        assert_eq!(float_of(&json!(true)), Some(1.0));
        assert_eq!(float_of(&json!(7)), Some(7.0));
        assert_eq!(float_of(&json!(u64::MAX)), Some(18446744073709551615.0));
        assert_eq!(float_of(&json!(null)), None);
        assert_eq!(float_of(&json!([1])), None);
        assert_eq!(float_of(&json!({})), None);
    }

    #[test]
    fn float_from_text() {
        for (text, expected) in [
            (" 1.5 ", Some(1.5)), ("1_0", Some(10.0)), ("١٢٣", Some(123.0)), ("1\u{2003}", Some(1.0)), ("\u{2003}1", Some(1.0)),
            ("1e999", Some(f64::INFINITY)), ("\u{85}1", Some(1.0)), ("٣.٥", Some(3.5)), ("1.", Some(1.0)), (".5", Some(0.5)),
            ("1E5", Some(1e5)), ("1.5\n", Some(1.5)), ("\n\t 1.5 \r\x0b\x0c", Some(1.5)), ("1_000.5e1_0", Some(10005000000000.0)),
            ("+1", Some(1.0)), ("-1e-400", Some(-0.0)), ("infinity", Some(f64::INFINITY)), ("-InF", Some(f64::NEG_INFINITY)),
            ("Infinity", Some(f64::INFINITY)), ("0e5", Some(0.0)), ("00012", Some(12.0)), ("1e+5", Some(1e5)), ("1e-5", Some(1e-5)),
            ("\x1c1.5", None), ("1e", None), ("0x10", None), ("1__0", None), ("_1", None), ("1_", None), ("１．５", None), (".", None),
            ("1\x1f", None), ("1\x00", None), ("", None), ("  ", None), ("+ 1", None), ("--1", None), ("1e+", None), ("in f", None),
            ("nan(1)", None), ("1 2", None), ("1\u{2003}2", None), ("1_.5", None), ("1._5", None), ("1e_5", None), ("1_e5", None),
            ("infin", None), ("+", None), ("e5", None), ("1.5é", None), ("1\x7f", None), ("i_nf", None), ("١_٢", Some(12.0)),
            ("1,5", None), ("1.5.2", None), ("1ee5", None), ("+-1", None), ("\u{a0}-1.5e3\u{3000}", Some(-1500.0)),
        ] {
            let got = float_of_str(text);
            match (got, expected) {
                (Some(a), Some(b)) => assert!(a == b && a.is_sign_negative() == b.is_sign_negative(), "{text:?}: {a} {b}"),
                (None, None) => {}
                _ => panic!("{text:?}: {got:?} {expected:?}"),
            }
        }
        assert!(float_of_str("nan").is_some_and(f64::is_nan));
        assert!(float_of_str("+NaN").is_some_and(f64::is_nan));
        assert!(float_of_str("-nan").is_some_and(f64::is_nan));
    }
}
