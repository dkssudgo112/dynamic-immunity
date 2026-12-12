//! `html.unescape`.
//!
//! A reference is what the regular expression of `html/__init__.py` matches after an `&`:
//!
//! ```text
//! #[0-9]+;?  |  #[xX][0-9a-fA-F]+;?  |  [^\t\n\f <&#;]{1,32};?
//! ```
//!
//! A numeric one stands for its code point, with the exceptions HTML5 lists. A named one is looked up
//! whole in `html.entities.html5`; failing that, the longest beginning of it that is a name stands for
//! its character and the rest is kept (`&notit;` is `¬it;`); failing that, it is left as it is.

use std::borrow::Cow;

use super::tables::{HTML5, HTML5_BARE, HTML5_BARE_MAX, INVALID_CHARREFS, INVALID_CODEPOINTS};

/// `html.unescape(text)`.
///
/// Python turns the digits of a numeric reference into an `int` and refuses more than 4,300 decimal
/// digits with `ValueError`. Here a number of any length is read: one beyond U+10FFFF is U+FFFD
/// whatever its length, which is what Python answers for every number it does convert. The engine
/// never hands `html.unescape` such a number (`normalize.unescape` settles them first).
pub fn unescape(text: &str) -> Cow<'_, str> {
    let bytes = text.as_bytes();
    let Some(first) = bytes.iter().position(|&byte| byte == b'&') else { return Cow::Borrowed(text) };
    let mut out: Option<String> = None; // nothing is copied until something changes
    let mut copied = 0;
    let mut at = first;
    while at < bytes.len() {
        if bytes[at] != b'&' {
            match bytes[at..].iter().position(|&byte| byte == b'&') {
                Some(next) => at += next,
                None => break,
            }
        }
        match reference(text, at) {
            None => at += 1,
            Some((end, Stands::Itself)) => at = end,
            Some((end, stands)) => {
                let out = out.get_or_insert_with(|| String::with_capacity(text.len()));
                out.push_str(&text[copied..at]);
                match stands {
                    Stands::Character(c) => out.push(c),
                    Stands::Name(character, rest) => {
                        out.push_str(character);
                        out.push_str(rest);
                    }
                    Stands::Nothing | Stands::Itself => {}
                }
                copied = end;
                at = end;
            }
        }
    }
    match out {
        Some(mut out) => {
            out.push_str(&text[copied..]);
            Cow::Owned(out)
        }
        None => Cow::Borrowed(text),
    }
}

/// What a reference stands for.
enum Stands<'a> {
    /// A name nobody knows: the text stays as it is.
    Itself,
    /// A numeric reference to a code point that is not a character.
    Nothing,
    Character(char),
    /// A named character, and what followed the name inside the reference.
    Name(&'static str, &'a str),
}

/// Where the reference that starts with the `&` at `amp` ends, and what it stands for. `None` when
/// no reference starts there.
fn reference(text: &str, amp: usize) -> Option<(usize, Stands<'_>)> {
    let rest = &text.as_bytes()[amp + 1..];
    if rest.first() == Some(&b'#') {
        let (start, radix) = match rest.get(1) {
            Some(b'x' | b'X') => (2, 16),
            _ => (1, 10),
        };
        let mut end = start;
        let mut number = 0u32;
        while let Some(digit) = rest.get(end).and_then(|&byte| (byte as char).to_digit(radix)) {
            number = (number * radix + digit).min(0x11_0000); // anything past the last code point is alike
            end += 1;
        }
        if end == start {
            return None;
        }
        if rest.get(end) == Some(&b';') {
            end += 1;
        }
        return Some((amp + 1 + end, numeric(number)));
    }

    let body = &text[amp + 1..];
    let mut end = body.len();
    let mut count = 0;
    for (at, c) in body.char_indices() {
        if count == 32 || matches!(c, '\t' | '\n' | '\x0c' | ' ' | '<' | '&' | '#' | ';') {
            end = at;
            break;
        }
        count += 1;
    }
    if count == 0 {
        return None;
    }
    let closed = body.as_bytes().get(end) == Some(&b';');
    let group = &body[..end + usize::from(closed)];
    let after = amp + 1 + group.len();
    let whole = if closed { HTML5.binary_search_by(|&(known, _)| known.cmp(group)).ok().map(|at| HTML5[at].1) } else { bare(group) };
    if let Some(character) = whole {
        return Some((after, Stands::Name(character, "")));
    }
    // The longest beginning that is a name, of two characters or more and shorter than the whole.
    // Such a beginning has no `;` in it, and the names without one are short, ASCII letters and digits.
    let letters = group.bytes().take_while(u8::is_ascii_alphanumeric).count();
    let longest = letters.min(HTML5_BARE_MAX).min(if closed { count } else { count - 1 });
    for length in (2..=longest).rev() {
        if let Some(character) = bare(&group[..length]) {
            return Some((after, Stands::Name(character, &group[length..])));
        }
    }
    Some((after, Stands::Itself))
}

fn numeric(number: u32) -> Stands<'static> {
    if let Ok(at) = INVALID_CHARREFS.binary_search_by_key(&number, |&(from, _)| from) {
        Stands::Character(INVALID_CHARREFS[at].1)
    } else if (0xD800..=0xDFFF).contains(&number) || number > 0x10_FFFF {
        Stands::Character('\u{fffd}')
    } else if INVALID_CODEPOINTS.binary_search(&number).is_ok() {
        Stands::Nothing
    } else {
        char::from_u32(number).map_or(Stands::Nothing, Stands::Character)
    }
}

/// The character a name without `;` stands for.
fn bare(name: &str) -> Option<&'static str> {
    if name.len() > HTML5_BARE_MAX || !name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    HTML5_BARE.binary_search_by(|&(known, _)| known.cmp(name)).ok().map(|at| HTML5_BARE[at].1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_references() {
        assert_eq!(unescape("a &amp; b &lt;c&gt; &quot;d&quot;"), "a & b <c> \"d\"");
        assert_eq!(unescape("&amp"), "&"); // some names stand without the semicolon
        assert_eq!(unescape("&ampx &ltx &copy1"), "&x <x ©1");
        assert_eq!(unescape("&notit; &notin; &not"), "¬it; ∉ ¬"); // the longest name that begins it
        assert_eq!(unescape("&percnt;00 &sol;etc"), "%00 /etc");
        assert_eq!(unescape("&NotEqualTilde; &CounterClockwiseContourIntegral;"), "\u{2242}\u{338} ∳");
        assert_eq!(unescape("&nosuch; &; &&amp;& &a &ab; x&"), "&nosuch; &; &&& &a &ab; x&");
        assert_eq!(unescape("&Amp; &AMP; &aMp;"), "&Amp; & &aMp;"); // names are case-sensitive
        assert_eq!(unescape("&ampé &é; &amp\u{fffd}"), "&é &é; &\u{fffd}");
        assert_eq!(unescape(&("&".to_string() + &"a".repeat(40) + ";")), "&".to_string() + &"a".repeat(40) + ";");
        assert_eq!(unescape(&("&amp".to_string() + &"a".repeat(40) + "&lt;")), "&".to_string() + &"a".repeat(40) + "<");
        assert!(matches!(unescape("no reference here"), Cow::Borrowed(_)));
        assert!(matches!(unescape("a=1&b=2&page=3&amx;&"), Cow::Borrowed(_))); // nothing is copied when nothing changes
        assert!(HTML5.windows(2).all(|pair| pair[0].0 < pair[1].0) && HTML5_BARE.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert!(HTML5_BARE.iter().all(|(name, character)| HTML5.contains(&(name, character)) && name.len() <= HTML5_BARE_MAX));
        assert_eq!(HTML5_BARE.len(), HTML5.iter().filter(|(name, _)| !name.ends_with(';')).count());
    }

    #[test]
    fn numeric_references() {
        assert_eq!(unescape("&#65;&#x41;&#X41;&#065&#x041 &#97"), "AAAAA a");
        assert_eq!(unescape("&#0;&#x0;"), "\u{fffd}\u{fffd}");
        assert_eq!(unescape("&#128;&#x80;&#150;&#13;&#x81;"), "€€–\r\u{81}"); // read as Windows-1252
        assert_eq!(unescape("a&#1;b&#11;c&#127;d&#xfffe;e&#x10ffff;f"), "abcdef"); // these stand for nothing
        assert_eq!(unescape("&#9;&#10;&#12;&#32;"), "\t\n\x0c ");
        assert_eq!(unescape("&#xD800;&#57343;&#x110000;&#1114112;&#99999999999999999999;"), "\u{fffd}".repeat(5));
        assert_eq!(unescape("&#x10FFFE;&#x10FFFD;&#1114109;"), "\u{10fffd}\u{10fffd}");
        assert_eq!(unescape(&format!("&#x{};&#x{}41;", "f".repeat(5000), "0".repeat(5000))), "\u{fffd}A");
        assert_eq!(unescape(&format!("&#{}65;&#{};", "0".repeat(5000), "9".repeat(5000))), "A\u{fffd}");
        assert_eq!(unescape("&#;&#x;&#xg;&# 1;&#a;&#-1;"), "&#;&#x;&#xg;&# 1;&#a;&#-1;");
        assert_eq!(unescape("&#38;amp; &#x26;#38;"), "&amp; &#38;"); // one layer at a time
    }
}
