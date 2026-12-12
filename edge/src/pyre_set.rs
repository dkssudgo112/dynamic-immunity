//! Sets of code points, as sorted inclusive ranges, and the sets Python defines.
//!
//! Everything a pattern can ask about a character is answered from `rule_tables.rs`, which is read
//! from the Python interpreter the engine is compared with. No Unicode table of Rust or of a crate
//! is consulted.

use std::sync::OnceLock;

use crate::rule_tables as tables;

pub const MAX: u32 = 0x10FFFF;

/// Sorted, non-overlapping, non-adjacent inclusive ranges of code points (surrogates included:
/// a Python pattern can name them, a Rust text never contains them).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CharSet {
    ranges: Vec<(u32, u32)>,
}

impl CharSet {
    pub fn new() -> CharSet {
        CharSet { ranges: Vec::new() }
    }

    pub fn all() -> CharSet {
        CharSet { ranges: vec![(0, MAX)] }
    }

    pub fn single(c: u32) -> CharSet {
        CharSet::range(c, c)
    }

    pub fn range(low: u32, high: u32) -> CharSet {
        if low > high || low > MAX {
            return CharSet::new();
        }
        CharSet { ranges: vec![(low, high.min(MAX))] }
    }

    /// From ranges in any order, overlapping or not.
    pub fn from_ranges(mut ranges: Vec<(u32, u32)>) -> CharSet {
        ranges.retain(|(low, high)| low <= high && *low <= MAX);
        ranges.sort_unstable();
        let mut out: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
        for (low, high) in ranges {
            let high = high.min(MAX);
            match out.last_mut() {
                Some(last) if low <= last.1.saturating_add(1) => last.1 = last.1.max(high),
                _ => out.push((low, high)),
            }
        }
        CharSet { ranges: out }
    }

    pub fn from_table(table: &[(u32, u32)]) -> CharSet {
        CharSet::from_ranges(table.to_vec())
    }

    pub fn ranges(&self) -> &[(u32, u32)] {
        &self.ranges
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn contains(&self, c: u32) -> bool {
        contains(&self.ranges, c)
    }

    pub fn intersects(&self, low: u32, high: u32) -> bool {
        let at = self.ranges.partition_point(|(_, end)| *end < low);
        self.ranges.get(at).is_some_and(|(start, _)| *start <= high)
    }

    pub fn union(&self, other: &CharSet) -> CharSet {
        if other.is_empty() {
            return self.clone();
        }
        if self.is_empty() {
            return other.clone();
        }
        let mut all = self.ranges.clone();
        all.extend_from_slice(&other.ranges);
        CharSet::from_ranges(all)
    }

    pub fn complement(&self) -> CharSet {
        let mut out = Vec::with_capacity(self.ranges.len() + 1);
        let mut next = 0u32;
        for &(low, high) in &self.ranges {
            if low > next {
                out.push((next, low - 1));
            }
            next = high.saturating_add(1);
        }
        if next <= MAX {
            out.push((next, MAX));
        }
        CharSet { ranges: out }
    }

    pub fn intersect(&self, other: &CharSet) -> CharSet {
        let (mut i, mut j) = (0, 0);
        let mut out = Vec::new();
        while i < self.ranges.len() && j < other.ranges.len() {
            let (a, b) = (self.ranges[i], other.ranges[j]);
            let (low, high) = (a.0.max(b.0), a.1.min(b.1));
            if low <= high {
                out.push((low, high));
            }
            if a.1 < b.1 {
                i += 1;
            } else {
                j += 1;
            }
        }
        CharSet { ranges: out }
    }

    pub fn minus(&self, other: &CharSet) -> CharSet {
        self.intersect(&other.complement())
    }

    /// The only member, if there is exactly one.
    pub fn only(&self) -> Option<u32> {
        match self.ranges.as_slice() {
            [(low, high)] if low == high => Some(*low),
            _ => None,
        }
    }

    /// The members that a Rust text can contain.
    pub fn scalar_ranges(&self) -> Vec<(char, char)> {
        let mut out = Vec::with_capacity(self.ranges.len());
        for &(low, high) in &self.ranges {
            for (low, high) in [(low, high.min(0xD7FF)), (low.max(0xE000), high)] {
                if low <= high {
                    if let (Some(low), Some(high)) = (char::from_u32(low), char::from_u32(high)) {
                        out.push((low, high));
                    }
                }
            }
        }
        out
    }
}

pub fn contains(ranges: &[(u32, u32)], c: u32) -> bool {
    let at = ranges.partition_point(|(_, end)| *end < c);
    ranges.get(at).is_some_and(|(start, _)| *start <= c)
}

/// A set prepared for many tests: the ASCII part as a bitmap.
#[derive(Clone, Debug)]
pub struct Fast {
    ascii: [u64; 2],
    rest: Vec<(u32, u32)>,
}

impl Fast {
    pub fn new(set: &CharSet) -> Fast {
        let mut ascii = [0u64; 2];
        for &(low, high) in set.ranges() {
            for c in low..=high.min(127) {
                ascii[(c >> 6) as usize] |= 1 << (c & 63);
            }
        }
        let rest = set.ranges().iter().filter(|(_, high)| *high >= 128).map(|&(low, high)| (low.max(128), high)).collect();
        Fast { ascii, rest }
    }

    #[inline]
    pub fn contains(&self, c: u32) -> bool {
        if c < 128 {
            self.ascii[(c >> 6) as usize] & (1 << (c & 63)) != 0
        } else {
            contains(&self.rest, c)
        }
    }
}

// ── what Python says ──────────────────────────────────────────────────────────────────────────

fn cached(cell: &'static OnceLock<CharSet>, table: &'static [(u32, u32)]) -> &'static CharSet {
    cell.get_or_init(|| CharSet::from_table(table))
}

/// `\w` of a str pattern.
pub fn word() -> &'static CharSet {
    static CELL: OnceLock<CharSet> = OnceLock::new();
    cached(&CELL, tables::WORD)
}

/// `\d` of a str pattern.
pub fn digit() -> &'static CharSet {
    static CELL: OnceLock<CharSet> = OnceLock::new();
    cached(&CELL, tables::DIGIT)
}

/// `\s` of a str pattern.
pub fn space() -> &'static CharSet {
    static CELL: OnceLock<CharSet> = OnceLock::new();
    cached(&CELL, tables::SPACE)
}

pub fn cased() -> &'static CharSet {
    static CELL: OnceLock<CharSet> = OnceLock::new();
    cached(&CELL, tables::CASED)
}

/// The characters whose lower case is another character.
pub fn lowered() -> &'static CharSet {
    static CELL: OnceLock<CharSet> = OnceLock::new();
    CELL.get_or_init(|| CharSet::from_ranges(tables::LOWER.iter().map(|&(c, _)| (c, c)).collect()))
}

/// `[0-9A-Za-z_]`, `[0-9]` and ` \t\n\r\x0b\x0c`: the classes under the ASCII flag.
pub fn ascii_word() -> CharSet {
    CharSet::from_ranges(vec![(0x30, 0x39), (0x41, 0x5A), (0x5F, 0x5F), (0x61, 0x7A)])
}

pub fn ascii_digit() -> CharSet {
    CharSet::range(0x30, 0x39)
}

pub fn ascii_space() -> CharSet {
    CharSet::from_ranges(vec![(0x09, 0x0D), (0x20, 0x20)])
}

#[inline]
pub fn is_word(c: u32) -> bool {
    if c < 128 {
        matches!(c as u8, b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'_')
    } else {
        contains(tables::WORD, c)
    }
}

#[inline]
pub fn is_ascii_word(c: u32) -> bool {
    c < 128 && matches!(c as u8, b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'_')
}

fn mapped(table: &[(u32, u32)], c: u32) -> u32 {
    match table.binary_search_by_key(&c, |&(from, _)| from) {
        Ok(at) => table[at].1,
        Err(_) => c,
    }
}

/// sre's lower case of a character of a str.
pub fn lower(c: u32) -> u32 {
    mapped(tables::LOWER, c)
}

pub fn is_cased(c: u32) -> bool {
    contains(tables::CASED, c)
}

/// The other lower-case characters with the same upper case.
pub fn fixes(c: u32) -> &'static [u32] {
    match tables::FIXES.binary_search_by_key(&c, |&(from, _)| from) {
        Ok(at) => tables::FIXES[at].1,
        Err(_) => &[],
    }
}

pub fn ascii_lower(c: u32) -> u32 {
    if (0x41..=0x5A).contains(&c) {
        c + 32
    } else {
        c
    }
}

pub fn ascii_is_cased(c: u32) -> bool {
    (0x41..=0x5A).contains(&c) || (0x61..=0x7A).contains(&c)
}

/// The characters whose lower case is in `targets`.
pub fn lowers_into(targets: &CharSet) -> CharSet {
    let mut ranges: Vec<(u32, u32)> = targets.minus(lowered()).ranges().to_vec();
    for &(c, low) in tables::LOWER {
        if targets.contains(low) {
            ranges.push((c, c));
        }
    }
    CharSet::from_ranges(ranges)
}

/// The characters whose ASCII lower case is in `targets`.
pub fn ascii_lowers_into(targets: &CharSet) -> CharSet {
    let capitals = CharSet::range(0x41, 0x5A);
    let mut ranges: Vec<(u32, u32)> = targets.minus(&capitals).ranges().to_vec();
    for c in 0x41..=0x5Au32 {
        if targets.contains(c + 32) {
            ranges.push((c, c));
        }
    }
    CharSet::from_ranges(ranges)
}

/// The lower cases of the characters of a range, as `_optimize_charset` collects them.
pub fn lower_image(low: u32, high: u32) -> CharSet {
    let span = CharSet::range(low, high);
    let mut ranges: Vec<(u32, u32)> = span.minus(lowered()).ranges().to_vec();
    let from = tables::LOWER.partition_point(|&(c, _)| c < low);
    for &(c, lowered) in &tables::LOWER[from..] {
        if c > high {
            break;
        }
        ranges.push((lowered, lowered));
    }
    CharSet::from_ranges(ranges)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_algebra() {
        let a = CharSet::from_ranges(vec![(10, 20), (5, 9), (30, 40), (21, 21)]);
        assert_eq!(a.ranges(), &[(5, 21), (30, 40)]);
        assert!(a.contains(5) && a.contains(21) && a.contains(35) && !a.contains(22) && !a.contains(4) && !a.contains(41));
        assert_eq!(a.complement().ranges(), &[(0, 4), (22, 29), (41, MAX)]);
        assert_eq!(a.complement().complement(), a);
        assert_eq!(CharSet::new().complement(), CharSet::all());
        assert!(CharSet::all().complement().is_empty());
        let b = CharSet::from_ranges(vec![(0, 6), (20, 31), (100, 200)]);
        assert_eq!(a.intersect(&b).ranges(), &[(5, 6), (20, 21), (30, 31)]);
        assert_eq!(a.minus(&b).ranges(), &[(7, 19), (32, 40)]);
        assert_eq!(a.union(&b).ranges(), &[(0, 40), (100, 200)]);
        assert!(a.intersects(21, 29) && !a.intersects(22, 29) && a.intersects(0, 5) && !a.intersects(41, 99));
        assert_eq!(CharSet::single(7).only(), Some(7));
        assert_eq!(a.only(), None);
        assert_eq!(CharSet::range(0xD000, 0xE100).scalar_ranges(), vec![('\u{D000}', '\u{D7FF}'), ('\u{E000}', '\u{E100}')]);
        assert_eq!(CharSet::range(0xD800, 0xDFFF).scalar_ranges(), vec![]);
    }

    #[test]
    fn fast_sets_agree() {
        let set = CharSet::from_ranges(vec![(0x30, 0x39), (0x7F, 0x90), (0x3000, 0x3010)]);
        let fast = Fast::new(&set);
        for c in (0..0x400).chain(0x2FF0..0x3020) {
            assert_eq!(fast.contains(c), set.contains(c), "{c:x}");
        }
    }

    #[test]
    fn python_classes() {
        for (c, w, d, s) in [
            ('a', true, false, false), ('_', true, false, false), ('7', true, true, false), (' ', false, false, true),
            ('\u{1c}', false, false, true), ('\u{85}', false, false, true), ('\u{a0}', false, false, true),
            ('é', true, false, false), ('한', true, false, false), ('٣', true, true, false), ('²', true, false, false),
            ('Ⅷ', true, false, false), ('\u{301}', false, false, false), ('\u{200d}', false, false, false),
            ('‿', false, false, false), ('-', false, false, false), ('\u{200b}', false, false, false),
        ] {
            let c = c as u32;
            assert_eq!((word().contains(c), digit().contains(c), space().contains(c)), (w, d, s), "{c:x}");
            assert_eq!(is_word(c), w);
        }
        assert_eq!(lower('A' as u32), 'a' as u32);
        assert_eq!(lower(0x130), 'i' as u32);
        assert_eq!(lower(0x212A), 'k' as u32);
        assert_eq!(mapped(tables::UPPER, 0xDF), 'S' as u32);
        assert_eq!(fixes('i' as u32), &[0x131]);
        assert_eq!(fixes('s' as u32), &[0x17F]);
        assert_eq!(fixes('a' as u32), &[] as &[u32]);
        assert!(is_cased('a' as u32) && !is_cased('1' as u32) && is_cased(0xDF));
        let k = lowers_into(&CharSet::from_ranges(vec![(0x6B, 0x6B), (0x212A, 0x212A)]));
        assert_eq!(k.ranges(), &[(0x4B, 0x4B), (0x6B, 0x6B), (0x212A, 0x212A)]);
        assert_eq!(ascii_lowers_into(&CharSet::range(0x61, 0x63)).ranges(), &[(0x41, 0x43), (0x61, 0x63)]);
        assert_eq!(lower_image(0x41, 0x5A).ranges(), &[(0x61, 0x7A)]);
        assert_eq!(lower_image(0x3A, 0x42).ranges(), &[(0x3A, 0x40), (0x61, 0x62)]);
    }
}
