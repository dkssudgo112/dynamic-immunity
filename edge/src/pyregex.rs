//! `re.compile(pattern).search(text) is not None`, for str patterns of Python 3.14.
//!
//! A pattern is read by `pyre_parse` into a tree in which every character class is a set of
//! code points taken from Python's own tables. The tree is then evaluated in one of two ways,
//! and both give Python's answer or none:
//!
//! * **fast**: the tree is handed to the automata of the `regex` crate (`regex-automata`), as a
//!   syntax tree and not as pattern text, so that nothing is read by another dialect's parser
//!   and no Unicode table of the crate is involved. The crate has no look-around and its only
//!   word boundary that can be given another definition of a word is the ASCII one, so:
//!   - `\b` and `\B` are the ASCII boundary. That is Python's boundary as long as the text has no
//!     word character outside ASCII. When it has one, the text is rewritten first: such a
//!     character is put between the ASCII letters `Q` and `Z` (and so are a real `Q` and `Z`),
//!     and the pattern is built to expect that. A framed character then begins and ends with an
//!     ASCII word byte, an unframed one never does, and the ASCII boundary sees what Python sees.
//!   - `$` (without MULTILINE) is "end of text, or before a line feed that ends the text". As
//!     the last thing a pattern does it is `\n?` and the end. Elsewhere it is the end when the
//!     text does not end in a line feed, and the multi-line `$` when the final line feed is the
//!     only one.
//! * **slow** (`pyre_vm`): for patterns with look-arounds (after a fast test without them, which
//!   can only say "no"), and for the texts the fast way has no exact form for.
//!
//! What is refused, at compile time: backreferences, conditional groups, `\N{name}`, and the
//! atomic groups and possessive quantifiers whose result depends on the order in which Python
//! tries alternatives. A pattern Python itself refuses is reported as that.

use std::cell::RefCell;
use std::sync::OnceLock;

use regex_automata::meta;
use regex_syntax::hir::{Class, ClassUnicode, ClassUnicodeRange, Hir, Look, Repetition};

pub use crate::pyre_parse::Problem;
use crate::pyre_parse::{parse_pattern, Assertion, Node, MAXREPEAT};
use crate::pyre_set::{self as sets, CharSet};
use crate::pyre_vm::Program;

/// Steps the slow evaluator may take for one text: some tens of milliseconds at the worst.
const SLOW_STEPS: u64 = 4_000_000;
/// The automaton of one pattern may take this much memory; larger ones are left to the slow way.
const NFA_LIMIT: usize = 48 << 20;
/// The letters a framed character stands between. Any two ASCII letters would do; these are
/// rare in what the engine lower-cases.
const FRAME_OPEN: char = 'Q';
const FRAME_CLOSE: char = 'Z';

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    /// The automata, on the text as it is.
    Fast,
    /// The automata, on the text with its word characters outside ASCII framed.
    Framed,
    /// The slow evaluator.
    Slow,
}

impl Tier {
    pub fn name(self) -> &'static str {
        match self {
            Tier::Fast => "fast",
            Tier::Framed => "framed",
            Tier::Slow => "slow",
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Traits {
    look: bool,
    /// `\b` or `\B` with Python's Unicode definition of a word.
    word: bool,
    /// `\b` or `\B` under the ASCII flag.
    ascii_word: bool,
    /// `\B`, either kind: true between two bytes of one character, where no position is.
    not_word: bool,
    /// A `$` that is not the last thing the pattern does.
    inner_dollar: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dollar {
    End,
    /// Before a line feed as well: right when the only line feed is the last character.
    Line,
}

#[derive(Clone, Copy)]
struct Shape {
    framed: bool,
    dollar: Dollar,
    /// Without look-arounds and boundaries: matches whenever the pattern does, and more.
    relaxed: bool,
}

type Built = OnceLock<Option<meta::Regex>>;

pub struct Regex {
    node: Node,
    traits: Traits,
    nullable: bool,
    /// plain/end, plain/line, framed/end, framed/line.
    exact: [Built; 4],
    relaxed: Built,
    program: OnceLock<Option<Program>>,
}

impl Regex {
    pub fn new(pattern: &str) -> Result<Regex, Problem> {
        let node = parse_pattern(pattern)?;
        let mut traits = Traits::default();
        survey(&node, true, &mut traits);
        let regex = Regex {
            nullable: node.nullable(),
            node,
            traits,
            exact: Default::default(),
            relaxed: OnceLock::new(),
            program: OnceLock::new(),
        };
        // Known now rather than at the first request: whether it can be evaluated at all.
        let usable = if regex.traits.look {
            regex.slow().is_some()
        } else {
            regex.automaton(Shape { framed: false, dollar: Dollar::End, relaxed: false }).is_some() || regex.slow().is_some()
        };
        if !usable {
            return Err(Problem::Unsupported("more repetitions or alternatives than this evaluator lays out".to_string()));
        }
        Ok(regex)
    }

    /// `re.compile(pattern).search(text) is not None`, or why it was not evaluated.
    pub fn is_match(&self, text: &str) -> Result<bool, String> {
        self.search(text).0
    }

    /// As `search`, and the slow evaluator is asked as well whenever the automata answered: the
    /// two must agree. For tests and fuzzers.
    pub fn search_both(&self, text: &str) -> (Result<bool, String>, Tier) {
        let (answer, tier) = self.search(text);
        if let (Ok(fast), true, Some(program)) = (&answer, tier != Tier::Slow, self.slow()) {
            let chars: Vec<u32> = text.chars().map(|c| c as u32).collect();
            if let Some(slow) = program.search(&chars, SLOW_STEPS) {
                if slow != *fast {
                    return (Err(format!("the two evaluators disagree: {} says {fast}, slow says {slow}", tier.name())), tier);
                }
            }
        }
        (answer, tier)
    }

    /// The text the pattern stands for, if it is nothing but characters: then it matches where
    /// the text occurs.
    pub fn literal(&self) -> Option<String> {
        let one = |node: &Node| match node {
            Node::Set(set) => set.only().and_then(char::from_u32),
            _ => None,
        };
        match &self.node {
            Node::Empty => Some(String::new()),
            Node::Cat(nodes) => nodes.iter().map(one).collect(),
            node => one(node).map(String::from),
        }
    }

    /// The answer and the way it was reached.
    pub fn search(&self, text: &str) -> (Result<bool, String>, Tier) {
        if !self.traits.look {
            if let Some(answer) = self.search_fast(text) {
                return answer;
            }
        }
        // The slow way, if a looser pattern does not rule a match out first.
        if let Some(relaxed) = self.automaton(Shape { framed: false, dollar: Dollar::Line, relaxed: true }) {
            if !relaxed.is_match(text) {
                return (Ok(false), Tier::Slow);
            }
        }
        let Some(program) = self.slow() else {
            return (Err("the pattern is too large for the slow evaluator".to_string()), Tier::Slow);
        };
        let answer = CHARS.with(|chars| {
            let mut chars = chars.borrow_mut();
            chars.clear();
            chars.extend(text.chars().map(|c| c as u32));
            let answer = program.search(&chars, SLOW_STEPS);
            if chars.capacity() > KEEP {
                *chars = Vec::new();
            }
            answer
        });
        let answer = answer.ok_or_else(|| {
            format!("the slow evaluator stopped at its step limit on a text of {} characters", text.chars().count())
        });
        (answer, Tier::Slow)
    }

    /// The answer of the automata, if they have an exact form for this text.
    fn search_fast(&self, text: &str) -> Option<(Result<bool, String>, Tier)> {
        let traits = &self.traits;
        let dollar = if !traits.inner_dollar || !text.ends_with('\n') {
            Dollar::End
        } else if text[..text.len() - 1].contains('\n') {
            return None;
        } else {
            Dollar::Line
        };
        let ascii = text.is_ascii();
        if ascii || !traits.word {
            // Every position the automaton can stop at is between two characters, unless it
            // matched nothing: then `\B` could hold inside a character.
            if !ascii && self.nullable && traits.not_word {
                return None;
            }
            let regex = self.automaton(Shape { framed: false, dollar, relaxed: false })?;
            return Some((Ok(regex.is_match(text)), Tier::Fast));
        }
        with_framed(text, |framed| match framed {
            None => {
                if self.nullable && traits.not_word {
                    return None;
                }
                let regex = self.automaton(Shape { framed: false, dollar, relaxed: false })?;
                Some((Ok(regex.is_match(text)), Tier::Fast))
            }
            Some(framed) => {
                // A frame is a word byte to the ASCII boundary, which is wrong for a boundary
                // that was ASCII to begin with; and a match of nothing could lie inside a frame.
                if traits.ascii_word || self.nullable {
                    return None;
                }
                let regex = self.automaton(Shape { framed: true, dollar, relaxed: false })?;
                Some((Ok(regex.is_match(framed)), Tier::Framed))
            }
        })
    }

    fn automaton(&self, shape: Shape) -> Option<&meta::Regex> {
        let cell = if shape.relaxed {
            &self.relaxed
        } else {
            &self.exact[usize::from(shape.framed) * 2 + usize::from(shape.dollar == Dollar::Line)]
        };
        cell.get_or_init(|| {
            let hir = hir(&self.node, shape, true);
            let config = meta::Regex::config().utf8_empty(true).nfa_size_limit(Some(NFA_LIMIT));
            meta::Regex::builder().configure(config).build_from_hir(&hir).ok()
        })
        .as_ref()
    }

    fn slow(&self) -> Option<&Program> {
        self.program.get_or_init(|| Program::new(&self.node).ok()).as_ref()
    }
}

/// What the pattern uses. `last`: nothing of the pattern comes after this node.
fn survey(node: &Node, last: bool, traits: &mut Traits) {
    match node {
        Node::Empty | Node::Fail | Node::Set(_) => {}
        Node::Cat(nodes) => {
            for (at, node) in nodes.iter().enumerate() {
                survey(node, last && at + 1 == nodes.len(), traits);
            }
        }
        Node::Alt(nodes) => nodes.iter().for_each(|node| survey(node, last, traits)),
        Node::Repeat { max, sub, .. } => survey(sub, last && *max <= 1, traits),
        Node::Assert(assertion) => match assertion {
            Assertion::Word => traits.word = true,
            Assertion::NotWord => {
                traits.word = true;
                traits.not_word = true;
            }
            Assertion::AsciiWord => traits.ascii_word = true,
            Assertion::NotAsciiWord => {
                traits.ascii_word = true;
                traits.not_word = true;
            }
            Assertion::EndDollar if !last => traits.inner_dollar = true,
            _ => {}
        },
        Node::Look { .. } => traits.look = true,
    }
}

/// The characters that are framed: the two frame letters and every word character outside ASCII.
fn framed_set() -> &'static CharSet {
    static CELL: OnceLock<CharSet> = OnceLock::new();
    CELL.get_or_init(|| {
        let frames = CharSet::from_ranges(vec![(FRAME_OPEN as u32, FRAME_OPEN as u32), (FRAME_CLOSE as u32, FRAME_CLOSE as u32)]);
        sets::word().intersect(&CharSet::range(128, sets::MAX)).union(&frames)
    })
}

fn class(set: &CharSet) -> Hir {
    let ranges: Vec<ClassUnicodeRange> = set.scalar_ranges().into_iter().map(|(low, high)| ClassUnicodeRange::new(low, high)).collect();
    if ranges.is_empty() {
        return Hir::fail();
    }
    Hir::class(Class::Unicode(ClassUnicode::new(ranges)))
}

fn letter(c: char) -> Hir {
    let mut bytes = [0u8; 4];
    Hir::literal(c.encode_utf8(&mut bytes).as_bytes())
}

/// The syntax tree the automata are built from.
///
/// `last` is as in `survey`: where it holds, a `$` may take the final line feed with it.
fn hir(node: &Node, shape: Shape, last: bool) -> Hir {
    match node {
        Node::Empty => Hir::empty(),
        Node::Fail => Hir::fail(),
        Node::Set(set) if !shape.framed => class(set),
        Node::Set(set) => {
            let inside = set.intersect(framed_set());
            let outside = set.minus(framed_set());
            let mut forms = Vec::new();
            if !outside.is_empty() {
                forms.push(class(&outside));
            }
            if !inside.is_empty() {
                forms.push(Hir::concat(vec![letter(FRAME_OPEN), class(&inside), letter(FRAME_CLOSE)]));
            }
            Hir::alternation(forms)
        }
        Node::Cat(nodes) => {
            Hir::concat(nodes.iter().enumerate().map(|(at, node)| hir(node, shape, last && at + 1 == nodes.len())).collect())
        }
        Node::Alt(nodes) => Hir::alternation(nodes.iter().map(|node| hir(node, shape, last)).collect()),
        Node::Repeat { min, max, lazy, sub } => Hir::repetition(Repetition {
            min: *min,
            max: if *max == MAXREPEAT { None } else { Some(*max) },
            greedy: !lazy,
            sub: Box::new(hir(sub, shape, last && *max <= 1)),
        }),
        Node::Assert(assertion) => match assertion {
            Assertion::StartText => Hir::look(Look::Start),
            Assertion::EndText => Hir::look(Look::End),
            Assertion::StartLine => Hir::look(Look::StartLF),
            Assertion::EndLine => Hir::look(Look::EndLF),
            Assertion::EndDollar if last => Hir::concat(vec![
                Hir::repetition(Repetition { min: 0, max: Some(1), greedy: true, sub: Box::new(letter('\n')) }),
                Hir::look(Look::End),
            ]),
            Assertion::EndDollar if shape.relaxed || shape.dollar == Dollar::Line => Hir::look(Look::EndLF),
            Assertion::EndDollar => Hir::look(Look::End),
            _ if shape.relaxed => Hir::empty(),
            Assertion::Word | Assertion::AsciiWord => Hir::look(Look::WordAscii),
            Assertion::NotWord | Assertion::NotAsciiWord => Hir::look(Look::WordAsciiNegate),
        },
        // Only a relaxed pattern is built from a tree with look-arounds.
        Node::Look { .. } => Hir::empty(),
    }
}

// ── texts ─────────────────────────────────────────────────────────────────────────────────────

/// A buffer larger than this is not kept between texts.
const KEEP: usize = 1 << 20;
/// A text longer than this is framed again each time it is asked about.
const REMEMBER: usize = 1 << 16;

thread_local! {
    /// The characters of the text the slow evaluator is working on.
    static CHARS: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
    /// The last few texts with a character outside ASCII: whether one has a word character
    /// there, and its framed form. A request is asked about by many patterns.
    static FRAMED: RefCell<Remembered> = const { RefCell::new(Remembered { texts: Vec::new(), turn: 0 }) };
}

struct Remembered {
    texts: Vec<(String, Option<String>)>,
    turn: usize,
}

/// Whether a text has a word character outside ASCII, and if so its framed form.
fn frame(text: &str) -> Option<String> {
    if !text.chars().any(|c| !c.is_ascii() && sets::is_word(c as u32)) {
        return None;
    }
    let mut out = String::with_capacity(text.len() + text.len() / 2);
    for c in text.chars() {
        let framed = if c.is_ascii() { c == FRAME_OPEN || c == FRAME_CLOSE } else { sets::is_word(c as u32) };
        if framed {
            out.push(FRAME_OPEN);
            out.push(c);
            out.push(FRAME_CLOSE);
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// Call `then` with the framed form of a text that is not all ASCII, or with `None` if it has
/// no word character outside ASCII and needs no framing.
fn with_framed<T>(text: &str, then: impl FnOnce(Option<&str>) -> T) -> T {
    if text.len() > REMEMBER {
        return then(frame(text).as_deref());
    }
    FRAMED.with(|remembered| {
        let mut remembered = remembered.borrow_mut();
        let at = match remembered.texts.iter().position(|(source, _)| source == text) {
            Some(at) => at,
            None => {
                let entry = (text.to_string(), frame(text));
                if remembered.texts.len() < 4 {
                    remembered.texts.push(entry);
                    remembered.texts.len() - 1
                } else {
                    let at = remembered.turn % 4;
                    remembered.turn = remembered.turn.wrapping_add(1);
                    remembered.texts[at] = entry;
                    at
                }
            }
        };
        then(remembered.texts[at].1.as_deref())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(pattern: &str, text: &str) -> (bool, Tier) {
        let regex = Regex::new(pattern).unwrap_or_else(|problem| panic!("{pattern}: {problem:?}"));
        let (answer, tier) = regex.search(text);
        // Whatever way was taken, the slow evaluator must agree.
        let chars: Vec<u32> = text.chars().map(|c| c as u32).collect();
        let slow = regex.slow().unwrap().search(&chars, SLOW_STEPS).unwrap();
        let answer = answer.unwrap();
        assert_eq!(answer, slow, "{pattern:?} on {text:?} by {tier:?}");
        (answer, tier)
    }

    #[test]
    fn the_fast_way_is_taken_where_it_is_exact() {
        for (pattern, text, expected, tier) in [
            (r"\bunion\s+(?:all\s+)?select\b", "/q?a=1 union all select 2", true, Tier::Fast),
            (r"\bunion\s+select\b", "/q?a=1 reunion select", false, Tier::Fast),
            (r"\bunion\b", "한국 union 조합", true, Tier::Framed),
            (r"\bunion\b", "한국union", false, Tier::Framed),
            (r"\bunion\b", "… union …", true, Tier::Fast),
            (r"\bunion\b", "e\u{301}union", true, Tier::Fast),
            (r"\bQZ\b", "한 QZ", true, Tier::Framed),
            (r"\bQZ\b", "한QZ", false, Tier::Framed),
            (r"Q\BZ", "한QZ", true, Tier::Framed),
            (r"[^a]\b", "한", true, Tier::Framed),
            (r"\B", "한", false, Tier::Slow),
            (r"\B", "", true, Tier::Fast),
            (r"\B", "… …", true, Tier::Slow),
            (r"a\Bb", "…ab", true, Tier::Fast),
            (r"(?a)\w\b", "a한", true, Tier::Fast),
            (r"(?a:\b)x\b", "한x", true, Tier::Slow),
            (r"(?a:\b)x\b", "한 x", true, Tier::Slow),
            ("a$", "a\n", true, Tier::Fast),
            ("a$", "a\n\n", false, Tier::Fast),
            ("a$|b", "a\nc\n", false, Tier::Fast),
            ("a$\n", "a\n", true, Tier::Fast),
            ("a$\n", "x\na\n", true, Tier::Slow),
            ("a$\nb", "a\nb", false, Tier::Fast),
            ("^$", "", true, Tier::Fast),
            ("^$", "\n", true, Tier::Fast),
            ("(?m)a$\nb", "a\nb", true, Tier::Fast),
            (r"page=(?!1\b)\d+", "page=12", true, Tier::Slow),
            (r"page=(?!1\b)\d+", "page=1&", false, Tier::Slow),
            (r"page=(?!1\b)\d+", "nothing", false, Tier::Slow),
            (r"\w+\s\d", "한글 ٣", true, Tier::Fast),
        ] {
            assert_eq!(answer(pattern, text), (expected, tier), "{pattern:?} on {text:?}");
        }
    }

    #[test]
    fn framing() {
        assert_eq!(frame("abc QZ"), None);
        assert_eq!(frame("… ‿ \u{301}"), None);
        assert_eq!(frame("aé-QZ한_"), Some("aQéZ-QQZQZZQ한Z_".to_string()));
        with_framed("é", |framed| assert_eq!(framed, Some("QéZ")));
        with_framed("é", |framed| assert_eq!(framed, Some("QéZ")));
        for text in ["a…", "b…", "c…", "d…", "e…", "é"] {
            with_framed(text, |framed| assert_eq!(framed.is_some(), text == "é"));
        }
    }

    #[test]
    fn refusals() {
        assert!(matches!(Regex::new("(a"), Err(Problem::Python(_))));
        assert!(matches!(Regex::new(r"(a)\1"), Err(Problem::Unsupported(_))));
        assert!(matches!(Regex::new("(?:(?:a{1000}){1000}){50}"), Err(Problem::Unsupported(_))));
        let regex = Regex::new("(?!.*b)a").unwrap();
        assert!(regex.is_match(&"c".repeat(100_000)).is_ok());      // ruled out before the slow way
        assert!(regex.is_match(&"a".repeat(100_000)).is_ok());      // found at once
        assert!(regex.is_match(&format!("{}ab", "ca".repeat(50_000))).is_err());
    }
}
