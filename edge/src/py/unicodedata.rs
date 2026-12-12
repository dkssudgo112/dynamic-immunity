//! `unicodedata.normalize("NFKC", text)` with the data of Unicode 16.0.0.
//!
//! The steps are those of the standard and of CPython's `unicodedata.c`: decompose every character
//! fully (compatibility mappings included, Hangul syllables by arithmetic), put combining marks in
//! canonical order, then compose each starter with the marks that are not blocked from it.

use std::borrow::Cow;

use super::tables::{
    COMBINING_BLOCKS, COMBINING_INDEX, COMPOSE, DECOMPOSES, DECOMPOSITION_ENDS, DECOMPOSITION_KEYS, DECOMPOSITION_POOL, NFKC_ACTIVE,
};
use super::text::flags;

const S_BASE: u32 = 0xAC00;
const L_BASE: u32 = 0x1100;
const V_BASE: u32 = 0x1161;
const T_BASE: u32 = 0x11A7;
const L_COUNT: u32 = 19;
const V_COUNT: u32 = 21;
const T_COUNT: u32 = 28;
const S_COUNT: u32 = L_COUNT * V_COUNT * T_COUNT;

/// `unicodedata.combining(c)`: the canonical combining class.
#[inline]
pub fn combining(c: char) -> u8 {
    let code = c as usize;
    let block = COMBINING_INDEX.get(code >> 8).copied().unwrap_or(0) as usize;
    COMBINING_BLOCKS.get(block << 8 | code & 0xFF).copied().unwrap_or(0)
}

/// `unicodedata.normalize("NFKC", text)`.
pub fn nfkc(text: &str) -> Cow<'_, str> {
    // Text without an "active" character is already normalized (`gen_tables.py` says why): all ASCII,
    // accented letters in their composed form, Hangul syllables, and most of everything else.
    if text.is_ascii() || !text.chars().any(|c| !c.is_ascii() && flags(c) & NFKC_ACTIVE != 0) {
        return Cow::Borrowed(text);
    }
    let mut chars: Vec<char> = Vec::with_capacity(text.len());
    for c in text.chars() {
        decompose(c, &mut chars);
    }
    order(&mut chars);
    Cow::Owned(compose(&chars))
}

fn decompose(c: char, out: &mut Vec<char>) {
    let code = c as u32;
    if c.is_ascii() || flags(c) & DECOMPOSES == 0 {
        out.push(c);
    } else if (S_BASE..S_BASE + S_COUNT).contains(&code) {
        let index = code - S_BASE;
        out.extend(char::from_u32(L_BASE + index / (V_COUNT * T_COUNT)));
        out.extend(char::from_u32(V_BASE + index % (V_COUNT * T_COUNT) / T_COUNT));
        let last = index % T_COUNT;
        if last > 0 {
            out.extend(char::from_u32(T_BASE + last));
        }
    } else if let Ok(at) = DECOMPOSITION_KEYS.binary_search(&code) {
        let start = if at == 0 { 0 } else { DECOMPOSITION_ENDS[at - 1] as usize };
        match DECOMPOSITION_POOL.get(start..DECOMPOSITION_ENDS[at] as usize) {
            Some(decomposition) => out.extend(decomposition.chars()),
            None => out.push(c),
        }
    } else {
        out.push(c);
    }
}

/// Canonical ordering: each run of combining marks sorted by class, marks of one class keeping their order.
fn order(chars: &mut [char]) {
    let mut at = 0;
    while at < chars.len() {
        if combining(chars[at]) == 0 {
            at += 1;
            continue;
        }
        let start = at;
        while at < chars.len() && combining(chars[at]) != 0 {
            at += 1;
        }
        if at - start > 1 {
            chars[start..at].sort_by_key(|&c| combining(c)); // a stable sort
        }
    }
}

fn compose(chars: &[char]) -> String {
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut starter: Option<usize> = None; // where the last starter is in `out`
    let mut last = 0u8; // the class of the last mark kept after it
    for &c in chars {
        let class = combining(c);
        if let Some(at) = starter {
            // Blocked: something stands between the two that is a starter or of the same class or a higher one.
            if out.len() == at + 1 || last < class {
                if let Some(joined) = pair(out[at], c) {
                    out[at] = joined;
                    continue;
                }
            }
        }
        if class == 0 {
            starter = Some(out.len());
            last = 0;
        } else {
            last = class;
        }
        out.push(c);
    }
    out.into_iter().collect()
}

/// The character two characters compose to, if they do.
fn pair(first: char, second: char) -> Option<char> {
    let (a, b) = (first as u32, second as u32);
    if (L_BASE..L_BASE + L_COUNT).contains(&a) && (V_BASE..V_BASE + V_COUNT).contains(&b) {
        return char::from_u32(S_BASE + ((a - L_BASE) * V_COUNT + (b - V_BASE)) * T_COUNT);
    }
    if (S_BASE..S_BASE + S_COUNT).contains(&a) && (a - S_BASE).is_multiple_of(T_COUNT) && (T_BASE + 1..T_BASE + T_COUNT).contains(&b) {
        return char::from_u32(a + (b - T_BASE));
    }
    if flags(second) & NFKC_ACTIVE == 0 {
        return None;
    }
    let at = COMPOSE.binary_search_by(|&(x, y, _)| (x, y).cmp(&(a, b))).ok()?;
    char::from_u32(COMPOSE[at].2)
}

#[cfg(test)]
mod tests {
    use super::super::tables::UNICODE_VERSION;
    use super::*;

    #[test]
    fn the_data_is_unicode_16() {
        assert_eq!(UNICODE_VERSION, "16.0.0");
        // Assigned in 16.0.0 and not before: a letter with a lower case, a combining mark, two that compose.
        assert_eq!(super::super::text::lower("\u{1c89}\u{a7cb}"), "\u{1c8a}\u{264}");
        assert_eq!(combining('\u{897}'), 230);
        assert_eq!(nfkc("\u{113c2}\u{113c2}"), "\u{113c5}");
        assert_eq!(nfkc("\u{105d2}\u{307}"), "\u{105c9}");
        assert!(super::super::text::isdigit("\u{10d40}"));
    }

    #[test]
    fn nfkc_folds_what_looks_alike() {
        assert_eq!(nfkc("ｓｅｌｅｃｔ\u{3000}＊"), "select *");
        assert_eq!(nfkc("\u{2100}\u{ff0f}\u{2025}\u{ff05}"), "a/c/..%");
        assert_eq!(nfkc("ﬁ ① ㍿ ½ ª"), "fi 1 株式会社 1⁄2 a");
        assert_eq!(nfkc("e\u{301}"), "é");
        assert_eq!(nfkc("\u{1e9b}\u{323}"), "\u{1e69}");
        assert_eq!(nfkc("a\u{315}\u{300}\u{5ae}\u{300}b"), "\u{e0}\u{5ae}\u{300}\u{315}b"); // reordered, then composed
        assert_eq!(nfkc("\u{1100}\u{1161}\u{11a8}"), "각");
        assert_eq!(nfkc("가\u{11a8}"), "각");
        assert_eq!(nfkc("\u{1100}\u{1161}\u{301}\u{11a8}"), "가\u{301}\u{11a8}"); // the mark blocks the final consonant
        assert_eq!(nfkc("\u{9c7}\u{9be}"), "\u{9cb}"); // two starters compose
        assert_eq!(nfkc("\u{344}"), "\u{308}\u{301}"); // and some never compose again
        assert_eq!(nfkc("\u{fdfa}").chars().count(), 18);
    }

    #[test]
    fn untouched_text_is_not_copied() {
        assert!(matches!(nfkc("plain ascii"), Cow::Borrowed(_)));
        assert!(matches!(nfkc("한국어 日本語 ελληνικά"), Cow::Borrowed(_)));
        assert!(matches!(nfkc("é ά ǖ 각"), Cow::Borrowed(_)));
        assert!(matches!(nfkc("e\u{301}"), Cow::Owned(_)));
        assert!((0..128u8).all(|byte| flags(byte as char) & NFKC_ACTIVE == 0));
    }

    #[test]
    fn the_tables_hold_together() {
        assert!(COMBINING_INDEX.iter().all(|&block| (block as usize + 1) * 256 <= COMBINING_BLOCKS.len()));
        assert_eq!(DECOMPOSITION_KEYS.len(), DECOMPOSITION_ENDS.len());
        assert!(DECOMPOSITION_KEYS.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(DECOMPOSITION_ENDS.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(DECOMPOSITION_ENDS.last().copied(), Some(DECOMPOSITION_POOL.len() as u32));
        assert!(DECOMPOSITION_ENDS.iter().all(|&end| DECOMPOSITION_POOL.is_char_boundary(end as usize)));
        assert!(COMPOSE.windows(2).all(|pair| (pair[0].0, pair[0].1) < (pair[1].0, pair[1].1)));
        assert!(COMPOSE.iter().all(|&(first, second, joined)| {
            let chars = [first, second, joined].map(char::from_u32);
            chars.iter().all(Option::is_some) && combining(chars[0].unwrap()) == 0 && flags(chars[1].unwrap()) & NFKC_ACTIVE != 0
        }));
    }
}
