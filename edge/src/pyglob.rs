//! `fnmatch.fnmatchcase(text, pattern)` of Python 3.14.
//!
//! Python translates a shell pattern into a regular expression and matches the whole text with
//! it. The translation is ported here step by step (`fnmatch._translate`), because its odd cases
//! are decided there: a `[` without a `]` is a bracket, `[!...]` negates, a range whose ends are
//! in the wrong order is dropped, and a class that is left empty matches nothing. A class is
//! then read by the port of Python's `re` parser, as the text Python would hand to `re`.
//!
//! The pieces are matched directly: `*` is any run of characters, line feeds included, and each
//! other piece is one character.

use crate::pyre_parse::{parse_pattern, Node};
use crate::pyre_set::CharSet;

enum Piece {
    /// `*`, or several of them.
    Star,
    /// One character out of a set; `?` is the set of all.
    One(CharSet),
    Literal(char),
    /// A class with nothing in it.
    Never,
}

pub struct Glob {
    pieces: Vec<Piece>,
}

impl Glob {
    /// `Err`: a class that Python's `re` would not take as one, which is not expected to happen.
    pub fn new(pattern: &str) -> Result<Glob, String> {
        let pat: Vec<char> = pattern.chars().collect();
        let n = pat.len();
        let mut pieces = Vec::new();
        let mut i = 0;
        while i < n {
            let c = pat[i];
            i += 1;
            match c {
                '*' => {
                    pieces.push(Piece::Star);
                    while i < n && pat[i] == '*' {
                        i += 1;
                    }
                }
                '?' => pieces.push(Piece::One(CharSet::all())),
                '[' => {
                    let mut j = i;
                    if j < n && pat[j] == '!' {
                        j += 1;
                    }
                    if j < n && pat[j] == ']' {
                        j += 1;
                    }
                    while j < n && pat[j] != ']' {
                        j += 1;
                    }
                    if j >= n {
                        pieces.push(Piece::Literal('['));
                        continue;
                    }
                    let escape = |chunk: &[char], hyphens: bool| {
                        let mut out = String::new();
                        for &c in chunk {
                            match c {
                                '\\' => out.push_str("\\\\"),
                                '-' if hyphens => out.push_str("\\-"),
                                c => out.push(c),
                            }
                        }
                        out
                    };
                    let stuff: String;
                    if !pat[i..j].contains(&'-') {
                        stuff = escape(&pat[i..j], false);
                    } else {
                        // The class is cut at each hyphen that can be the middle of a range.
                        let mut chunks: Vec<Vec<char>> = Vec::new();
                        let mut k = if pat[i] == '!' { i + 2 } else { i + 1 };
                        loop {
                            let found = (k..j).find(|&at| pat[at] == '-');
                            let Some(at) = found else { break };
                            chunks.push(pat[i..at].to_vec());
                            i = at + 1;
                            k = at + 3;
                        }
                        if i < j {
                            chunks.push(pat[i..j].to_vec());
                        } else if let Some(last) = chunks.last_mut() {
                            last.push('-');
                        }
                        // A range from a higher character to a lower one is taken out.
                        let mut k = chunks.len();
                        while k > 1 {
                            k -= 1;
                            let (Some(&end), Some(&start)) = (chunks[k - 1].last(), chunks[k].first()) else { continue };
                            if end > start {
                                let rest: Vec<char> = chunks[k][1..].to_vec();
                                chunks[k - 1].pop();
                                chunks[k - 1].extend(rest);
                                chunks.remove(k);
                            }
                        }
                        stuff = chunks.iter().map(|chunk| escape(chunk, true)).collect::<Vec<_>>().join("-");
                    }
                    i = j + 1;
                    if stuff.is_empty() {
                        pieces.push(Piece::Never);
                    } else if stuff == "!" {
                        pieces.push(Piece::One(CharSet::all()));
                    } else {
                        let mut class = String::from("[");
                        let mut chars = stuff.chars();
                        match chars.next() {
                            Some('!') => class.push('^'),
                            Some(first @ ('^' | '[')) => {
                                class.push('\\');
                                class.push(first);
                            }
                            Some(first) => push_escaped(&mut class, first),
                            None => {}
                        }
                        for c in chars {
                            push_escaped(&mut class, c);
                        }
                        class.push(']');
                        match parse_pattern(&class) {
                            Ok(Node::Set(set)) => pieces.push(Piece::One(set)),
                            Ok(Node::Fail) => pieces.push(Piece::Never),
                            other => return Err(format!("the class {class} of a glob is not a class to re: {other:?}")),
                        }
                    }
                }
                c => pieces.push(Piece::Literal(c)),
            }
        }
        Ok(Glob { pieces })
    }

    /// Whether the whole of `text` matches.
    pub fn is_match(&self, text: &str) -> bool {
        if self.pieces.iter().any(|piece| matches!(piece, Piece::Never)) {
            return false;
        }
        let pieces = &self.pieces;
        let (mut p, mut t) = (0usize, 0usize);
        // Where to go back to: the piece after the last star, and the place in the text that
        // star has been stretched to.
        let mut back: Option<(usize, usize)> = None;
        loop {
            let c = text[t..].chars().next();
            let step = match (pieces.get(p), c) {
                (Some(Piece::Star), _) => {
                    p += 1;
                    back = Some((p, t));
                    continue;
                }
                (Some(Piece::One(set)), Some(c)) if set.contains(c as u32) => Some(c),
                (Some(Piece::Literal(literal)), Some(c)) if *literal == c => Some(c),
                (None, None) => return true,
                _ => None,
            };
            match (step, back) {
                (Some(c), _) => {
                    p += 1;
                    t += c.len_utf8();
                }
                (None, Some((piece, from))) => {
                    // Let the star take one more character.
                    let Some(skipped) = text[from..].chars().next() else { return false };
                    let from = from + skipped.len_utf8();
                    back = Some((piece, from));
                    p = piece;
                    t = from;
                }
                (None, None) => return false,
            }
        }
    }
}

/// `&`, `~` and `|` are written with a backslash, so that two of them are no set operation.
fn push_escaped(class: &mut String, c: char) {
    if matches!(c, '&' | '~' | '|') {
        class.push('\\');
    }
    class.push(c);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn glob(pattern: &str, text: &str) -> bool {
        Glob::new(pattern).unwrap().is_match(text)
    }

    #[test]
    fn matches_as_fnmatchcase() {
        for (pattern, text, expected) in [
            ("", "", true), ("", "a", false), ("*", "", true), ("*", "a\nb", true), ("?", "a", true), ("?", "", false), ("?", "\n", true),
            ("a*c", "abc", true), ("a*c", "ac", true), ("a*c", "abd", false), ("*.js", "app.js", true), ("*.js", "app.jsx", false),
            ("a**b", "ab", true), ("*a*b*", "xxaxxbxx", true), ("*a*b*", "xxbxxaxx", false), ("a?c*e", "abcde", true),
            ("[abc]", "b", true), ("[abc]", "d", false), ("[!abc]", "d", true), ("[!abc]", "a", false), ("[a-c]x", "bx", true),
            ("[a-c]", "-", false), ("[a-]", "-", true), ("[-a]", "-", true), ("[]]", "]", true), ("[!]]", "]", false), ("[!]]", "a", true),
            ("[", "[", true), ("[a", "[a", true), ("[]", "[]", true), ("[!]", "[!]", true), ("[b-a]", "a", false), ("[b-a]", "b", false),
            ("[!b-a]", "x", true), ("[!b-a]", "", false), ("[z-a-c]", "-", true), ("[z-a-c]", "c", true), ("[z-a-c]", "b", false),
            ("[a-b-c]", "-", true), ("[a-b-c]", "c", true), ("[^a]", "^", true), ("[^a]", "a", true), ("[^a]", "b", false),
            ("[[]", "[", true), ("[\\]", "\\", true), ("[a&&b]", "&", true), ("[a~~b]", "~", true), ("[a||b]", "|", true),
            ("[--a]", "-", true), ("[--a]", "5", true), ("[--a]", "b", false), ("x[b-a]*", "x", false), ("*[b-a]", "", false),
            ("[가-힣]*", "한글", true), ("é?", "é😀", true), ("*한", "대한", true), ("[c-a-z]", "z", true), ("[c-a-z]", "b", false),
            ("a[", "a[", true), ("*[", "x[", true), ("[!-]", "a", true), ("[!-]", "-", false), ("[\\d]", "d", true), ("[\\d]", "5", false),
            ("[a-c-e]", "d", false), ("[a-c-e]", "e", true), ("[a-c-e]", "-", true), ("[]-a]", "^", true), ("[]-a]", "b", false),
        ] {
            assert_eq!(glob(pattern, text), expected, "{pattern:?} on {text:?}");
        }
    }

    #[test]
    fn long_runs_of_stars_end() {
        let pattern = "*a".repeat(40) + "b";
        assert!(!glob(&pattern, &"a".repeat(200)));
        assert!(glob(&pattern, &("a".repeat(200) + "b")));
    }
}
