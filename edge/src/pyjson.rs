//! JSON as Python reads and writes it.
//!
//! The store is shared with the Python engine, and its JSON columns hold the text `json.dumps`
//! writes: keys in the order they were added, `", "` and `": "` between items, a float as Python's
//! `repr` spells it, an integer that stays an integer. `serde_json` keeps the keys of an object
//! sorted and writes numbers its own way, so the values that are read, changed and written back
//! (a client's labels, an antibody's rule, the key/value entries) go through this module instead.
//! Also here: the few pieces of Python arithmetic whose result is not the obvious one.

use std::fmt::Write as _;

use serde_json::Value;

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    /// An integer beyond 64 bits, as its digits. It is kept and written back; nothing is computed with it.
    Big(String),
    Float(f64),
    Str(String),
    /// Text with a lone surrogate, as code points. JSON can spell one and Python keeps it; a Rust
    /// string cannot hold it. Kept so that a value that is only passed through is written as it was.
    Wide(Vec<u32>),
    List(Vec<Json>),
    Dict(Vec<(String, Json)>),
}

const MAX_DEPTH: usize = 256;

impl Json {
    pub fn text(value: &str) -> Json {
        Json::Str(value.to_string())
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&[Json]> {
        match self {
            Json::List(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&[(String, Json)]> {
        match self {
            Json::Dict(members) => Some(members),
            _ => None,
        }
    }

    /// `dict.get(key)`.
    pub fn get(&self, key: &str) -> Option<&Json> {
        self.as_dict().and_then(|members| members.iter().find(|(name, _)| name == key).map(|(_, value)| value))
    }

    /// A number as Python computes with it: an integer, a float or a boolean.
    pub fn number(&self) -> Option<f64> {
        match self {
            Json::Int(value) => Some(*value as f64),
            Json::Float(value) => Some(*value),
            Json::Bool(value) => Some(f64::from(u8::from(*value))),
            Json::Big(digits) => digits.parse().ok(),
            _ => None,
        }
    }

    /// Python's `int(value)` for a number: towards zero.
    pub fn int(&self) -> Option<i64> {
        match self {
            Json::Int(value) => Some(*value),
            Json::Bool(value) => Some(i64::from(*value)),
            Json::Float(value) if value.is_finite() => Some(value.trunc() as i64),
            Json::Str(text) => text.trim().parse().ok(),
            _ => None,
        }
    }

    /// Python's `float(value)`.
    pub fn float(&self) -> Option<f64> {
        match self {
            Json::Str(text) => text.trim().parse().ok(),
            other => other.number(),
        }
    }

    /// Python's `bool(value)`.
    pub fn truthy(&self) -> bool {
        match self {
            Json::Null => false,
            Json::Bool(value) => *value,
            Json::Int(value) => *value != 0,
            Json::Big(_) => true,
            Json::Float(value) => *value != 0.0,
            Json::Str(text) => !text.is_empty(),
            Json::Wide(points) => !points.is_empty(),
            Json::List(items) => !items.is_empty(),
            Json::Dict(members) => !members.is_empty(),
        }
    }

    /// Python's `==` between two values read from JSON: numbers by value (`0 == 0.0`, `True == 1`),
    /// objects whatever the order of their keys.
    pub fn same(&self, other: &Json) -> bool {
        match (self, other) {
            (Json::Null, Json::Null) => true,
            (Json::Str(a), Json::Str(b)) => a == b,
            (Json::Wide(a), Json::Wide(b)) => a == b,
            (Json::Big(a), Json::Big(b)) => a == b,
            (Json::List(a), Json::List(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.same(y)),
            (Json::Dict(a), Json::Dict(b)) => {
                a.len() == b.len() && a.iter().all(|(key, x)| b.iter().any(|(name, y)| name == key && x.same(y)))
            }
            (a, b) => match (a.number(), b.number()) {
                (Some(x), Some(y)) => !matches!(a, Json::Big(_)) && !matches!(b, Json::Big(_)) && x == y,
                _ => false,
            },
        }
    }

    pub fn to_serde(&self) -> Value {
        match self {
            Json::Null => Value::Null,
            Json::Bool(value) => Value::Bool(*value),
            Json::Int(value) => Value::from(*value),
            Json::Big(digits) => serde_json::from_str(digits).unwrap_or(Value::Null),
            Json::Float(value) => serde_json::Number::from_f64(*value).map_or(Value::Null, Value::Number),
            Json::Str(text) => Value::String(text.clone()),
            Json::Wide(points) => Value::String(points.iter().map(|point| char::from_u32(*point).unwrap_or('\u{fffd}')).collect()),
            Json::List(items) => Value::Array(items.iter().map(Json::to_serde).collect()),
            Json::Dict(members) => Value::Object(members.iter().map(|(key, value)| (key.clone(), value.to_serde())).collect()),
        }
    }
}

/// An object under construction or change, with Python's `dict` behaviour: a key that is set again
/// keeps its place, a new one goes to the end.
pub fn set(members: &mut Vec<(String, Json)>, key: &str, value: Json) {
    match members.iter_mut().find(|(name, _)| name == key) {
        Some(member) => member.1 = value,
        None => members.push((key.to_string(), value)),
    }
}

pub fn find<'a>(members: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    members.iter().find(|(name, _)| name == key).map(|(_, value)| value)
}

pub fn remove(members: &mut Vec<(String, Json)>, key: &str) {
    members.retain(|(name, _)| name != key);
}

// ── reading ───────────────────────────────────────────────

/// `json.loads(text)`.
pub fn loads(text: &str) -> Result<Json, String> {
    let mut reader = Reader { bytes: text.as_bytes(), at: 0 };
    reader.space();
    let value = reader.value(0)?;
    reader.space();
    if reader.at != reader.bytes.len() {
        return Err(format!("extra data at byte {}", reader.at));
    }
    Ok(value)
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn space(&mut self) {
        while matches!(self.bytes.get(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn fail<T>(&self, what: &str) -> Result<T, String> {
        Err(format!("{what} at byte {}", self.at))
    }

    fn word(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.at..].starts_with(word.as_bytes()) {
            self.at += word.len();
            Ok(value)
        } else {
            self.fail("unexpected text")
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_DEPTH {
            return self.fail("nested too deeply");
        }
        match self.bytes.get(self.at) {
            Some(b'"') => self.string(),
            Some(b'{') => {
                self.at += 1;
                let mut members: Vec<(String, Json)> = Vec::new();
                self.space();
                if self.bytes.get(self.at) == Some(&b'}') {
                    self.at += 1;
                    return Ok(Json::Dict(members));
                }
                loop {
                    self.space();
                    let key = match self.string()? {
                        Json::Str(key) => key,
                        _ => return self.fail("a key with a lone surrogate"),
                    };
                    self.space();
                    if self.bytes.get(self.at) != Some(&b':') {
                        return self.fail("expected ':'");
                    }
                    self.at += 1;
                    self.space();
                    let value = self.value(depth + 1)?;
                    set(&mut members, &key, value);
                    self.space();
                    match self.bytes.get(self.at) {
                        Some(b',') => self.at += 1,
                        Some(b'}') => {
                            self.at += 1;
                            return Ok(Json::Dict(members));
                        }
                        _ => return self.fail("expected ',' or '}'"),
                    }
                }
            }
            Some(b'[') => {
                self.at += 1;
                let mut items = Vec::new();
                self.space();
                if self.bytes.get(self.at) == Some(&b']') {
                    self.at += 1;
                    return Ok(Json::List(items));
                }
                loop {
                    self.space();
                    items.push(self.value(depth + 1)?);
                    self.space();
                    match self.bytes.get(self.at) {
                        Some(b',') => self.at += 1,
                        Some(b']') => {
                            self.at += 1;
                            return Ok(Json::List(items));
                        }
                        _ => return self.fail("expected ',' or ']'"),
                    }
                }
            }
            Some(b't') => self.word("true", Json::Bool(true)),
            Some(b'f') => self.word("false", Json::Bool(false)),
            Some(b'n') => self.word("null", Json::Null),
            Some(b'N') => self.word("NaN", Json::Float(f64::NAN)),
            Some(b'I') => self.word("Infinity", Json::Float(f64::INFINITY)),
            Some(b'-') if self.bytes[self.at..].starts_with(b"-Infinity") => self.word("-Infinity", Json::Float(f64::NEG_INFINITY)),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => self.fail("expected a value"),
        }
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.at;
        let digits = |reader: &mut Reader| {
            let from = reader.at;
            while matches!(reader.bytes.get(reader.at), Some(b'0'..=b'9')) {
                reader.at += 1;
            }
            reader.at - from
        };
        if self.bytes.get(self.at) == Some(&b'-') {
            self.at += 1;
        }
        if self.bytes.get(self.at) == Some(&b'0') {
            self.at += 1;
        } else if digits(self) == 0 {
            return self.fail("expected a digit");
        }
        let mut whole = true;
        if self.bytes.get(self.at) == Some(&b'.') && matches!(self.bytes.get(self.at + 1), Some(b'0'..=b'9')) {
            self.at += 1;
            digits(self);
            whole = false;
        }
        if matches!(self.bytes.get(self.at), Some(b'e' | b'E')) {
            let mark = self.at;
            self.at += 1;
            if matches!(self.bytes.get(self.at), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if digits(self) == 0 {
                self.at = mark;
            } else {
                whole = false;
            }
        }
        // The slice is ASCII digits, signs, a point and an exponent.
        let text = std::str::from_utf8(&self.bytes[start..self.at]).unwrap_or("0");
        if whole {
            return Ok(match text.parse::<i64>() {
                Ok(value) => Json::Int(value),
                Err(_) => Json::Big(text.to_string()),
            });
        }
        text.parse::<f64>().map(Json::Float).or_else(|_| self.fail("not a number"))
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let Some(digits) = self.bytes.get(self.at..self.at + 4) else { return self.fail("short \\u escape") };
        let mut value = 0u32;
        for digit in digits {
            let Some(nibble) = (*digit as char).to_digit(16) else { return self.fail("bad \\u escape") };
            value = value * 16 + nibble;
        }
        self.at += 4;
        Ok(value)
    }

    fn string(&mut self) -> Result<Json, String> {
        if self.bytes.get(self.at) != Some(&b'"') {
            return self.fail("expected a string");
        }
        self.at += 1;
        let mut text = String::new();
        // Used from the first lone surrogate on.
        let mut wide: Option<Vec<u32>> = None;
        let push = |text: &mut String, wide: &mut Option<Vec<u32>>, point: u32| match char::from_u32(point) {
            Some(letter) if wide.is_none() => text.push(letter),
            _ => wide.get_or_insert_with(|| text.chars().map(u32::from).collect()).push(point),
        };
        loop {
            let from = self.at;
            while !matches!(self.bytes.get(self.at), None | Some(b'"' | b'\\' | 0..=0x1f)) {
                self.at += 1;
            }
            // Whole characters: the text is UTF-8 and the stops are ASCII.
            let run = std::str::from_utf8(&self.bytes[from..self.at]).map_err(|_| "not UTF-8".to_string())?;
            match &mut wide {
                Some(points) => points.extend(run.chars().map(u32::from)),
                None => text.push_str(run),
            }
            match self.bytes.get(self.at) {
                Some(b'"') => {
                    self.at += 1;
                    return Ok(wide.map_or(Json::Str(text), Json::Wide));
                }
                Some(b'\\') => {
                    self.at += 1;
                    let escape = self.bytes.get(self.at).copied();
                    self.at += 1;
                    let point = match escape {
                        Some(b'"') => 0x22,
                        Some(b'\\') => 0x5c,
                        Some(b'/') => 0x2f,
                        Some(b'b') => 0x08,
                        Some(b'f') => 0x0c,
                        Some(b'n') => 0x0a,
                        Some(b'r') => 0x0d,
                        Some(b't') => 0x09,
                        Some(b'u') => {
                            let first = self.hex4()?;
                            if (0xd800..0xdc00).contains(&first) && self.bytes[self.at..].starts_with(b"\\u") {
                                let mark = self.at;
                                self.at += 2;
                                let second = self.hex4()?;
                                if (0xdc00..0xe000).contains(&second) {
                                    0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
                                } else {
                                    self.at = mark;
                                    first
                                }
                            } else {
                                first
                            }
                        }
                        _ => return self.fail("bad escape"),
                    };
                    push(&mut text, &mut wide, point);
                }
                Some(_) => return self.fail("a control character in a string"),
                None => return self.fail("a string that does not end"),
            }
        }
    }
}

// ── writing ───────────────────────────────────────────────

/// `json.dumps(value)`; with `ascii` false, `json.dumps(value, ensure_ascii=False)`.
pub fn dumps(value: &Json, ascii: bool) -> String {
    let mut out = String::new();
    write(&mut out, value, ascii);
    out
}

pub fn write(out: &mut String, value: &Json, ascii: bool) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Int(value) => {
            let _ = write!(out, "{value}");
        }
        Json::Big(digits) => out.push_str(digits),
        Json::Float(value) => write_float(out, *value),
        Json::Str(text) => write_str(out, text, ascii),
        Json::Wide(points) => {
            out.push('"');
            for point in points {
                write_point(out, *point, ascii);
            }
            out.push('"');
        }
        Json::List(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                write(out, item, ascii);
            }
            out.push(']');
        }
        Json::Dict(members) => {
            out.push('{');
            for (index, (key, item)) in members.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                write_str(out, key, ascii);
                out.push_str(": ");
                write(out, item, ascii);
            }
            out.push('}');
        }
    }
}

/// A `serde_json` value the way `json.dumps` writes it. Objects come in the order of their map.
pub fn write_serde(out: &mut String, value: &Value, ascii: bool) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => write_number(out, number),
        Value::String(text) => write_str(out, text, ascii),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                write_serde(out, item, ascii);
            }
            out.push(']');
        }
        Value::Object(members) => {
            out.push('{');
            for (index, (key, item)) in members.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                write_str(out, key, ascii);
                out.push_str(": ");
                write_serde(out, item, ascii);
            }
            out.push('}');
        }
    }
}

pub fn write_number(out: &mut String, number: &serde_json::Number) {
    if let Some(value) = number.as_i64() {
        let _ = write!(out, "{value}");
    } else if let Some(value) = number.as_u64() {
        let _ = write!(out, "{value}");
    } else {
        write_float(out, number.as_f64().unwrap_or(0.0));
    }
}

fn write_float(out: &mut String, value: f64) {
    if value.is_nan() {
        out.push_str("NaN");
    } else if value.is_infinite() {
        out.push_str(if value > 0.0 { "Infinity" } else { "-Infinity" });
    } else {
        out.push_str(&float_repr(value));
    }
}

pub fn write_str(out: &mut String, text: &str, ascii: bool) {
    out.push('"');
    let bytes = text.as_bytes();
    let mut from = 0;
    for (at, byte) in bytes.iter().enumerate() {
        // What is copied as it is: printable ASCII but for the quote and the backslash, and with
        // `ascii` false everything from 0x7f up.
        let plain = match byte {
            b'"' | b'\\' | 0..=0x1f => false,
            0x7f..=0xff => !ascii,
            _ => true,
        };
        if plain || (*byte >= 0x80 && !text.is_char_boundary(at)) {
            continue;
        }
        out.push_str(&text[from..at]);
        let letter = text[at..].chars().next().unwrap_or('\u{fffd}');
        write_point(out, u32::from(letter), ascii);
        from = at + letter.len_utf8();
    }
    out.push_str(&text[from..]);
    out.push('"');
}

fn write_point(out: &mut String, point: u32, ascii: bool) {
    match point {
        0x22 => out.push_str("\\\""),
        0x5c => out.push_str("\\\\"),
        0x0a => out.push_str("\\n"),
        0x0d => out.push_str("\\r"),
        0x09 => out.push_str("\\t"),
        0x08 => out.push_str("\\b"),
        0x0c => out.push_str("\\f"),
        0x20..=0x7e => out.push(point as u8 as char),
        0..=0x1f => {
            let _ = write!(out, "\\u{point:04x}");
        }
        _ if ascii || char::from_u32(point).is_none() => {
            if point >= 0x10000 {
                let rest = point - 0x10000;
                let _ = write!(out, "\\u{:04x}\\u{:04x}", 0xd800 + (rest >> 10), 0xdc00 + (rest & 0x3ff));
            } else {
                let _ = write!(out, "\\u{point:04x}");
            }
        }
        _ => out.push(char::from_u32(point).unwrap_or('\u{fffd}')),
    }
}

/// Python's `repr` of a float: the shortest digits that read back as the same number, in positional
/// notation while the decimal point is within 16 digits to the right and 4 to the left of the first
/// digit, otherwise with an exponent of at least two digits.
pub fn float_repr(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_string();
    }
    if value.is_infinite() {
        return if value > 0.0 { "inf" } else { "-inf" }.to_string();
    }
    // `{:e}` gives the fewest digits that read back as the same number, as `d.ddde±x`. Where two
    // numbers of that many digits do, Python takes the one nearest to the float, and of two equally
    // near the one that ends in an even digit; `{:e}` does not always. `{:.Ne}` rounds that way, so
    // it is the answer whenever it reads back as the same number.
    let magnitude = value.abs();
    let mut shortest = format!("{magnitude:e}");
    let count = shortest.bytes().take_while(|byte| *byte != b'e').filter(u8::is_ascii_digit).count();
    let nearest = format!("{:.*e}", count.saturating_sub(1), magnitude);
    if nearest.parse::<f64>() == Ok(magnitude) {
        shortest = nearest;
    }
    let (mantissa, exponent) = shortest.split_once('e').unwrap_or((&shortest, "0"));
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let point = exponent.parse::<i32>().unwrap_or(0) + 1;
    let count = digits.len() as i32;
    let mut out = String::with_capacity(digits.len() + 8);
    if value.is_sign_negative() {
        out.push('-');
    }
    if point <= -4 || point > 16 {
        out.push_str(&digits[..1]);
        if count > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        let power = point - 1;
        let _ = write!(out, "e{}{:02}", if power < 0 { '-' } else { '+' }, power.abs());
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

// ── Python arithmetic and text ────────────────────────────

/// `sum(values)` over floats. Since Python 3.12 that is a compensated sum (Neumaier), which is
/// not what adding them one after the other gives. None for no values, where Python returns the
/// integer 0.
pub fn sum(values: impl IntoIterator<Item = f64>) -> Option<f64> {
    let mut values = values.into_iter();
    // 0 + x: the same number, and a positive zero for a negative one.
    let mut total = values.next()? + 0.0;
    let mut carry = 0.0f64;
    for value in values {
        let next = total + value;
        if total.abs() >= value.abs() {
            carry += (total - next) + value;
        } else {
            carry += (value - next) + total;
        }
        total = next;
    }
    if carry != 0.0 && carry.is_finite() {
        total += carry;
    }
    Some(total)
}

/// `a // b` for floats, as `float_floor_div` computes it. `b` is not zero.
pub fn floor_div(a: f64, b: f64) -> f64 {
    let mut remainder = a % b;
    let mut quotient = (a - remainder) / b;
    if remainder != 0.0 && ((b < 0.0) != (remainder < 0.0)) {
        remainder += b;
        quotient -= 1.0;
    }
    let _ = remainder;
    if quotient != 0.0 {
        let floor = quotient.floor();
        if quotient - floor > 0.5 {
            floor + 1.0
        } else {
            floor
        }
    } else {
        (0.0f64).copysign(a / b)
    }
}

/// Python's `bool(value)` for a value of a view.
pub fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64() != Some(0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(members)) => !members.is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_are_spelled_as_python_spells_them() {
        for (value, text) in [
            (1e16, "1e+16"),
            (1e15, "1000000000000000.0"),
            (123456789012345680.0, "1.2345678901234568e+17"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1.5e-7, "1.5e-07"),
            (1e22, "1e+22"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (-0.0, "-0.0"),
            (0.0, "0.0"),
            (100.0, "100.0"),
            (59.99999999999999, "59.99999999999999"),
            (1.0 / 3.0, "0.3333333333333333"),
            (1e100, "1e+100"),
            (123456789.0, "123456789.0"),
            (-2.5, "-2.5"),
            (1000000.25, "1000000.25"),
            // Exactly halfway between two numbers of 17 digits: the even one.
            (1797001001.0 + 245.0 / 256.0, "1797001001.9570312"),
            (1797000101.0 + 245.0 / 256.0, "1797000101.9570312"),
            (2f64.powi(-25), "2.9802322387695312e-08"),
            (9007199254740993.0, "9007199254740992.0"),
            (1e23, "1e+23"),
            (1.1805916207174113e21, "1.1805916207174113e+21"),
            (0.1 + 0.2, "0.30000000000000004"),
            (123456789.12345679, "123456789.12345679"),
            (1152921504606846976.0, "1.152921504606847e+18"),
            (2.2250738585072014e-308, "2.2250738585072014e-308"),
        ] {
            assert_eq!(float_repr(value), text);
        }
    }

    #[test]
    fn text_is_written_as_json_dumps_writes_it() {
        let value = loads(r#"{"a": [1, 2.0, "é\u007f\u001f\"\\", null, true], "b": {}, "c": [], "n": -0, "big": 123456789012345678901234567890}"#).unwrap();
        assert_eq!(
            dumps(&value, true),
            r#"{"a": [1, 2.0, "\u00e9\u007f\u001f\"\\", null, true], "b": {}, "c": [], "n": 0, "big": 123456789012345678901234567890}"#
        );
        assert_eq!(dumps(&Json::text("é\u{7f}😀\n"), false), "\"é\u{7f}😀\\n\"");
        assert_eq!(dumps(&Json::text("é\u{7f}😀\n"), true), r#""\u00e9\u007f\ud83d\ude00\n""#);
        // A lone surrogate is kept and written back; a pair is one character.
        let odd = loads(r#"["a\ud800b", "\ud83d\ude00", "\ud83dx"]"#).unwrap();
        assert_eq!(dumps(&odd, true), r#"["a\ud800b", "\ud83d\ude00", "\ud83dx"]"#);
        assert!(matches!(odd.as_list().unwrap()[1], Json::Str(_)));
    }

    #[test]
    fn an_object_keeps_the_order_of_its_keys() {
        let Json::Dict(mut members) = loads(r#"{"z": 1, "a": 2, "z": 3}"#).unwrap() else { panic!() };
        assert_eq!(dumps(&Json::Dict(members.clone()), true), r#"{"z": 3, "a": 2}"#);
        set(&mut members, "m", Json::Float(1.5));
        set(&mut members, "a", Json::Int(7));
        remove(&mut members, "z");
        assert_eq!(dumps(&Json::Dict(members), true), r#"{"a": 7, "m": 1.5}"#);
    }

    #[test]
    fn what_is_not_json_is_refused() {
        for text in ["", "{", "[1,]", "{\"a\":}", "01", "\"a\nb\"", "nul", "[1] 2", "\"\\x\"", "{1: 2}"] {
            assert!(loads(text).is_err(), "{text}");
        }
        assert_eq!(loads(" [1e2, -1.5E-3, NaN, -Infinity] ").map(|value| dumps(&value, true)).unwrap(), "[100.0, -0.0015, NaN, -Infinity]");
    }

    #[test]
    fn numbers_compare_by_value() {
        assert!(Json::Int(0).same(&Json::Float(0.0)));
        assert!(Json::Bool(true).same(&Json::Int(1)));
        assert!(!Json::Int(0).same(&Json::Null));
        assert!(!Json::text("0").same(&Json::Int(0)));
        assert!(loads(r#"{"a": 1, "b": [2]}"#).unwrap().same(&loads(r#"{"b": [2.0], "a": 1}"#).unwrap()));
    }

    #[test]
    fn python_arithmetic() {
        assert_eq!(sum([]), None);
        assert_eq!(sum([40.0, 60.0]), Some(100.0));
        // Added one after the other this is 0.6000000000000001.
        assert_eq!(sum([0.1, 0.2, 0.3]), Some(0.6));
        assert_eq!(sum([1e100, 1.0, -1e100]), Some(1.0));
        assert_eq!(floor_div(1_000_000.0, 7200.0), 138.0);
        assert_eq!(floor_div(7200.0, 7200.0), 1.0);
        assert_eq!(floor_div(-1.0, 7200.0), -1.0);
        assert_eq!(floor_div(0.0, 7200.0), 0.0);
    }
}
