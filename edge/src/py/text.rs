//! Methods of Python's `str` and `bytes`: `lower`, `upper`, `isspace` (which is also what `strip` and
//! `\s` go by), `isdigit`, slicing by code point, and `bytes.decode("utf-8", "replace")`.
//!
//! A Rust `&str` cannot hold a lone surrogate and a Python `str` can. The reader never meets one where
//! these functions are used (`json` is the only place Python lets one in, and it is dealt with there).

use std::borrow::Cow;

use super::tables::{
    CASED, CASE_IGNORABLE, DECIMAL, DIGIT, FLAG_BLOCKS, FLAG_INDEX, LOWERS, LOWER_MANY, LOWER_ONE, SPACE, UPPER_MANY, UPPER_ONE,
};

/// The property bits of `tables.rs` for a character.
#[inline]
pub fn flags(c: char) -> u8 {
    let code = c as usize;
    let block = FLAG_INDEX.get(code >> 8).copied().unwrap_or(0) as usize;
    FLAG_BLOCKS.get(block << 8 | code & 0xFF).copied().unwrap_or(0)
}

/// `c.isspace()`, which is also what `\s` matches in `re` and what `str.strip()` removes.
/// Besides the ASCII blanks this is U+001C..U+001F, U+0085, U+00A0 and the Unicode spaces.
#[inline]
pub fn is_space(c: char) -> bool {
    if c.is_ascii() {
        matches!(c, '\t'..='\r' | '\x1c'..='\x1f' | ' ')
    } else {
        flags(c) & SPACE != 0
    }
}

/// `is_space` for a byte of ASCII text.
#[inline]
pub fn is_ascii_space(byte: u8) -> bool {
    matches!(byte, b'\t'..=b'\r' | 0x1c..=0x1f | b' ')
}

/// `\d` in `re`: a decimal digit of any script.
#[inline]
pub fn is_decimal(c: char) -> bool {
    if c.is_ascii() {
        c.is_ascii_digit()
    } else {
        flags(c) & DECIMAL != 0
    }
}

/// `text.isdigit()`: not empty, and every character a digit (superscripts and the like included).
pub fn isdigit(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| if c.is_ascii() { c.is_ascii_digit() } else { flags(c) & DIGIT != 0 })
}

/// `text.strip()`: without the white space at either end.
pub fn strip(text: &str) -> &str {
    text.trim_matches(is_space)
}

/// `data.strip()` of `bytes`: without the white space at either end, which for bytes is the ASCII
/// kind only: space, tab, line feed, vertical tab, form feed and carriage return.
pub fn bytes_strip(data: &[u8]) -> &[u8] {
    let blank = |byte: &u8| matches!(byte, b' ' | b'\t'..=b'\r');
    let start = data.iter().position(|byte| !blank(byte)).unwrap_or(data.len());
    let end = data.iter().rposition(|byte| !blank(byte)).map_or(start, |last| last + 1);
    &data[start..end]
}

/// `data.find(separator)` of `bytes`, for a separator that is not empty.
fn bytes_find(data: &[u8], separator: &[u8]) -> Option<usize> {
    let first = *separator.first()?;
    let last = data.len().checked_sub(separator.len())?;
    let mut at = 0;
    while at <= last {
        at += data[at..=last].iter().position(|&byte| byte == first)?;
        if data[at..at + separator.len()] == *separator {
            return Some(at);
        }
        at += 1;
    }
    None
}

/// `data.partition(separator)` of `bytes`: what stands before the first `separator` and what after
/// it. `None` where Python's middle element is empty: the separator is not there.
pub fn bytes_partition<'a>(data: &'a [u8], separator: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let at = bytes_find(data, separator)?;
    Some((&data[..at], &data[at + separator.len()..]))
}

/// `data.split(separator)` of `bytes`.
pub fn bytes_split<'a>(data: &'a [u8], separator: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    let mut rest = Some(data);
    std::iter::from_fn(move || {
        let data = rest?;
        match bytes_partition(data, separator) {
            Some((before, after)) => {
                rest = Some(after);
                Some(before)
            }
            None => {
                rest = None;
                Some(data)
            }
        }
    })
}

/// `text.encode("latin-1", "replace")`: a `?` for what Latin-1 does not have.
pub fn encode_latin1(text: &str) -> Vec<u8> {
    text.chars().map(|c| u8::try_from(c as u32).unwrap_or(b'?')).collect()
}

/// `text[:limit]`: the first `limit` code points.
pub fn prefix(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text; // no more bytes than that, so no more code points
    }
    match text.char_indices().nth(limit) {
        Some((at, _)) => &text[..at],
        None => text,
    }
}

/// `len(text)`: the number of code points.
pub fn len(text: &str) -> usize {
    if text.is_ascii() {
        text.len()
    } else {
        text.chars().count()
    }
}

/// `data.decode("utf-8", "replace")`.
///
/// CPython puts one U+FFFD for each byte that cannot start a sequence and one for each sequence that
/// starts well and is cut short, which is what `from_utf8_lossy` does; `reference.rs` compares the two
/// on every sequence of up to three bytes and on the four-byte ones that matter.
pub fn decode_utf8(data: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(data)
}

fn mapped(out: &mut String, c: char, one: &[(u32, u32)], many: &[(u32, &str)]) {
    let code = c as u32;
    if let Ok(at) = one.binary_search_by_key(&code, |&(from, _)| from) {
        out.push(char::from_u32(one[at].1).unwrap_or(c));
    } else if let Ok(at) = many.binary_search_by_key(&code, |&(from, _)| from) {
        out.push_str(many[at].1);
    } else {
        out.push(c);
    }
}

/// `text.lower()`: Unicode's full lower-casing as CPython does it, which is one code point at a time
/// except for the capital sigma, which becomes a final sigma at the end of a word.
pub fn lower(text: &str) -> Cow<'_, str> {
    if text.is_ascii() {
        return if text.bytes().any(|byte| byte.is_ascii_uppercase()) {
            Cow::Owned(text.to_ascii_lowercase())
        } else {
            Cow::Borrowed(text)
        };
    }
    if !text.chars().any(|c| if c.is_ascii() { c.is_ascii_uppercase() } else { flags(c) & LOWERS != 0 }) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for (at, c) in text.char_indices() {
        if c.is_ascii() {
            out.push(c.to_ascii_lowercase());
        } else if c == '\u{3a3}' {
            out.push(if final_sigma(text, at) { '\u{3c2}' } else { '\u{3c3}' });
        } else if flags(c) & LOWERS == 0 {
            out.push(c);
        } else {
            mapped(&mut out, c, &LOWER_ONE, &LOWER_MANY);
        }
    }
    Cow::Owned(out)
}

/// CPython's `handle_capital_sigma`: the sigma at byte `at` is final when a cased character stands
/// before it and none after it, case-ignorable characters on either side not counting.
fn final_sigma(text: &str, at: usize) -> bool {
    let weighs = |c: &char| flags(*c) & CASE_IGNORABLE == 0;
    let cased = |c: Option<char>| c.is_some_and(|c| flags(c) & CASED != 0);
    let before = text.get(..at).unwrap_or("").chars().rev().find(weighs);
    if !cased(before) {
        return false;
    }
    let after = text.get(at + '\u{3a3}'.len_utf8()..).unwrap_or("").chars().find(weighs);
    !cased(after)
}

/// `text.upper()`: one code point at a time, some of them to several (`ß` to `SS`).
pub fn upper(text: &str) -> Cow<'_, str> {
    if text.is_ascii() {
        return if text.bytes().any(|byte| byte.is_ascii_lowercase()) {
            Cow::Owned(text.to_ascii_uppercase())
        } else {
            Cow::Borrowed(text)
        };
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if c.is_ascii() {
            out.push(c.to_ascii_uppercase());
        } else {
            mapped(&mut out, c, &UPPER_ONE, &UPPER_MANY);
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_is_pythons() {
        assert_eq!(lower("Hello, World"), "hello, world");
        assert!(matches!(lower("already"), Cow::Borrowed(_)));
        assert!(matches!(lower("한국어 text"), Cow::Borrowed(_)));
        assert_eq!(lower("ÀÉÎ ǅ ẞ"), "àéî ǆ ß");
        assert_eq!(lower("İstanbul"), "i\u{307}stanbul"); // one code point to two
        assert_eq!(lower("\u{212a}elvin"), "kelvin"); // the Kelvin sign becomes an ASCII k
    }

    #[test]
    fn the_sigma_at_the_end_of_a_word_is_final() {
        assert_eq!(lower("ΟΔΟΣ"), "οδος");
        assert_eq!(lower("ΟΔΟΣ ΟΔΟΣ."), "οδος οδος.");
        assert_eq!(lower("Σ"), "σ"); // nothing cased before it
        assert_eq!(lower("ΣΑΣ"), "σας");
        assert_eq!(lower("AΣ'"), "aς'"); // an apostrophe is skipped
        assert_eq!(lower("AΣ'B"), "aσ'b");
        assert_eq!(lower("A.Σ"), "a.ς"); // and so is a full stop before it
        assert_eq!(lower("1Σ"), "1σ");
        assert_eq!(lower("aΣ\u{301}"), "aς\u{301}");
        assert_eq!(lower("aΣ\u{301}a"), "aσ\u{301}a");
    }

    #[test]
    fn upper_is_pythons() {
        assert_eq!(upper("get"), "GET");
        assert!(matches!(upper("GET"), Cow::Borrowed(_)));
        assert_eq!(upper("straße"), "STRASSE");
        assert_eq!(upper("ﬁx ŉ ǆ"), "FIX ʼN Ǆ");
        assert_eq!(upper("ΐ"), "Ι\u{308}\u{301}");
    }

    #[test]
    fn spaces_are_pythons() {
        for c in ['\t', '\n', '\x0b', '\x0c', '\r', '\x1c', '\x1d', '\x1e', '\x1f', ' ', '\u{85}', '\u{a0}', '\u{1680}', '\u{2000}',
            '\u{200a}', '\u{2028}', '\u{2029}', '\u{202f}', '\u{205f}', '\u{3000}'] {
            assert!(is_space(c), "{c:?}");
        }
        for c in ['\x00', '\x08', '\x0e', '\x1b', '\x7f', '\u{200b}', '\u{feff}', '\u{180e}', 'a'] {
            assert!(!is_space(c), "{c:?}");
        }
        for byte in 0..128u8 {
            assert_eq!(is_ascii_space(byte), is_space(byte as char));
        }
    }

    #[test]
    fn digits_are_pythons() {
        assert!(isdigit("0123456789") && isdigit("٣") && isdigit("²") && isdigit("①"));
        assert!(!isdigit("") && !isdigit("1a") && !isdigit("½") && !isdigit("一") && !isdigit("-1"));
        assert!(is_decimal('7') && is_decimal('٣') && !is_decimal('²') && !is_decimal('①'));
    }

    #[test]
    fn bytes_are_stripped_and_split_as_python_does() {
        assert_eq!(bytes_strip(b" \t\n\x0b\x0c\r a b \r\n"), b"a b");
        assert_eq!(bytes_strip(b"\x1c a\x85\xa0"), b"\x1c a\x85\xa0"); // white space for bytes is the ASCII kind
        assert_eq!(bytes_strip(b" \t "), b"");
        assert_eq!(bytes_strip(b""), b"");
        assert_eq!(strip("\u{85}\x1c a b \u{3000}\n"), "a b");
        let pieces = |data: &'static [u8], separator: &'static [u8]| bytes_split(data, separator).collect::<Vec<_>>();
        assert_eq!(pieces(b"a--b----c", b"--"), [&b"a"[..], b"b", b"", b"c"]);
        assert_eq!(pieces(b"--a--", b"--"), [&b""[..], b"a", b""]);
        assert_eq!(pieces(b"abc", b"--"), [&b"abc"[..]]);
        assert_eq!(pieces(b"", b"--"), [&b""[..]]);
        assert_eq!(pieces(b"aaa", b"aa"), [&b""[..], b"a"]); // the next piece starts after the separator
        assert_eq!(pieces(b"-", b"--x"), [&b"-"[..]]);
        assert_eq!(bytes_partition(b"k=v=w", b"="), Some((&b"k"[..], &b"v=w"[..])));
        assert_eq!(bytes_partition(b"kv", b"="), None);
        assert_eq!(bytes_partition(b"a\r\n\r\nb", b"\r\n\r\n"), Some((&b"a"[..], &b"b"[..])));
        assert_eq!(encode_latin1("caf\u{e9}\u{20ac}\u{ff}\u{100}\u{1f600}"), b"caf\xe9?\xff??");
    }

    #[test]
    fn prefixes_count_code_points() {
        assert_eq!(prefix("abcdef", 3), "abc");
        assert_eq!(prefix("abc", 3), "abc");
        assert_eq!(prefix("가나다라", 2), "가나");
        assert_eq!(prefix("a가b나", 3), "a가b");
        assert_eq!(prefix("가나", 5), "가나");
        assert_eq!(prefix("", 0), "");
        assert_eq!((len("가나다"), len("abc")), (3, 3));
    }

    #[test]
    fn broken_utf8_becomes_replacement_characters_as_in_cpython() {
        let read = |data: &[u8]| decode_utf8(data).into_owned();
        assert_eq!(read(b"a\xffb"), "a\u{fffd}b");
        assert_eq!(read(b"\xc0\xaf"), "\u{fffd}\u{fffd}");
        assert_eq!(read(b"\xf0\x9f"), "\u{fffd}"); // cut short: one for the whole start
        assert_eq!(read(b"\xf0\x9f\x98a"), "\u{fffd}a");
        assert_eq!(read(b"\xe0\x80\x80"), "\u{fffd}\u{fffd}\u{fffd}");
        assert_eq!(read(b"\xed\xa0\x80"), "\u{fffd}\u{fffd}\u{fffd}"); // a surrogate
        assert_eq!(read(b"\xf4\x90\x80\x80"), "\u{fffd}\u{fffd}\u{fffd}\u{fffd}");
    }

    #[test]
    fn the_flag_tables_hold_together() {
        assert!(FLAG_INDEX.iter().all(|&block| (block as usize + 1) * 256 <= FLAG_BLOCKS.len()));
        assert!(LOWER_ONE.windows(2).all(|pair| pair[0].0 < pair[1].0) && UPPER_ONE.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert!(LOWER_MANY.windows(2).all(|pair| pair[0].0 < pair[1].0) && UPPER_MANY.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert!(LOWER_ONE.iter().chain(UPPER_ONE.iter()).all(|&(_, to)| char::from_u32(to).is_some()));
    }
}
