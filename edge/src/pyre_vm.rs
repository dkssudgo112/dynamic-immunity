//! The slow evaluator: a pattern tree run as a set of states over the characters of a text.
//!
//! It answers one question, whether the pattern matches anywhere, and it answers it for every
//! tree `pyre_parse` produces, look-arounds included. All the states that are alive at a position
//! are advanced together, so the time is bounded by the size of the pattern times the length of
//! the text (times the text again where a look-around has to be tried at many positions), and a
//! limit on the number of steps turns the rest into "not evaluated".
//!
//! That a set of states gives Python's answer rests on one fact: without backreferences,
//! whether the rest of a pattern can match from a position does not depend on how the position
//! was reached. Python's backtracking tries every way before it gives up, so it finds a match
//! exactly when some way exists, greedy or lazy. (Atomic groups and possessive quantifiers do
//! depend on the order; `pyre_parse` rewrites the ones it accepts into look-aheads.)

use std::collections::HashMap;

use crate::pyre_parse::{Assertion, Node, MAXREPEAT};
use crate::pyre_set::{is_ascii_word, is_word, CharSet, Fast};

/// More instructions than this and the pattern is not evaluated here.
pub const MAX_PROGRAM: usize = 200_000;

#[derive(Clone, Copy, Debug)]
enum Inst {
    /// One character out of a set, then the next instruction.
    Char(u32),
    Split(u32, u32),
    Jump(u32),
    Assert(Assertion),
    /// A look-around whose body starts at `start` and ends in `Match`.
    Look { ahead: bool, negate: bool, width: u32, start: u32 },
    Match,
    Fail,
}

pub struct Program {
    insts: Vec<Inst>,
    sets: Vec<Fast>,
    start: u32,
}

struct Compiler {
    insts: Vec<Inst>,
    sets: Vec<Fast>,
    known: HashMap<CharSet, u32>,
}

/// The pattern is too large.
pub struct TooLarge;

impl Compiler {
    fn push(&mut self, inst: Inst) -> Result<u32, TooLarge> {
        if self.insts.len() >= MAX_PROGRAM {
            return Err(TooLarge);
        }
        self.insts.push(inst);
        Ok(self.insts.len() as u32 - 1)
    }

    fn here(&self) -> u32 {
        self.insts.len() as u32
    }

    /// Code that runs `node` and falls through to whatever is emitted next.
    fn emit(&mut self, node: &Node) -> Result<(), TooLarge> {
        match node {
            Node::Empty => {}
            Node::Fail => {
                self.push(Inst::Fail)?;
            }
            Node::Set(set) => {
                let id = match self.known.get(set) {
                    Some(id) => *id,
                    None => {
                        self.sets.push(Fast::new(set));
                        let id = self.sets.len() as u32 - 1;
                        self.known.insert(set.clone(), id);
                        id
                    }
                };
                self.push(Inst::Char(id))?;
            }
            Node::Cat(nodes) => {
                for node in nodes {
                    self.emit(node)?;
                }
            }
            Node::Alt(nodes) => {
                // split a, (split b, (... last)); each alternative jumps to the end.
                let mut jumps = Vec::with_capacity(nodes.len());
                for (at, node) in nodes.iter().enumerate() {
                    let split = if at + 1 < nodes.len() { Some(self.push(Inst::Split(0, 0))?) } else { None };
                    let body = self.here();
                    self.emit(node)?;
                    if at + 1 < nodes.len() {
                        jumps.push(self.push(Inst::Jump(0))?);
                    }
                    if let Some(split) = split {
                        self.insts[split as usize] = Inst::Split(body, self.here());
                    }
                }
                let end = self.here();
                for jump in jumps {
                    self.insts[jump as usize] = Inst::Jump(end);
                }
            }
            Node::Repeat { min, max, sub, .. } => {
                for _ in 0..*min {
                    self.emit(sub)?;
                }
                if *max == MAXREPEAT {
                    let split = self.push(Inst::Split(0, 0))?;
                    self.emit(sub)?;
                    self.push(Inst::Jump(split))?;
                    self.insts[split as usize] = Inst::Split(split + 1, self.here());
                } else {
                    // (sub (sub (sub)?)?)?: every optional round can leave to the end.
                    let mut splits = Vec::new();
                    for _ in *min..*max {
                        splits.push(self.push(Inst::Split(0, 0))?);
                        self.emit(sub)?;
                    }
                    let end = self.here();
                    for split in splits {
                        self.insts[split as usize] = Inst::Split(split + 1, end);
                    }
                }
            }
            Node::Assert(assertion) => {
                self.push(Inst::Assert(*assertion))?;
            }
            Node::Look { ahead, negate, width, sub } => {
                let look = self.push(Inst::Look { ahead: *ahead, negate: *negate, width: *width, start: 0 })?;
                let over = self.push(Inst::Jump(0))?;
                let start = self.here();
                self.emit(sub)?;
                self.push(Inst::Match)?;
                self.insts[look as usize] = Inst::Look { ahead: *ahead, negate: *negate, width: *width, start };
                self.insts[over as usize] = Inst::Jump(self.here());
            }
        }
        Ok(())
    }
}

impl Program {
    pub fn new(node: &Node) -> Result<Program, TooLarge> {
        let mut compiler = Compiler { insts: Vec::new(), sets: Vec::new(), known: HashMap::new() };
        compiler.emit(node)?;
        compiler.push(Inst::Match)?;
        Ok(Program { insts: compiler.insts, sets: compiler.sets, start: 0 })
    }

    /// Whether the pattern matches somewhere in `text`. `None`: the step limit was reached.
    pub fn search(&self, text: &[u32], steps: u64) -> Option<bool> {
        let mut run = Run { program: self, text, steps, looked: HashMap::new(), spare: Vec::new() };
        run.go(self.start, 0, false).ok()
    }
}

struct Exhausted;

/// The states alive at one position: each instruction at most once.
#[derive(Default)]
struct States {
    dense: Vec<u32>,
    /// Where each instruction is in `dense`, if the entry there points back to it.
    sparse: Vec<u32>,
}

impl States {
    fn resize(&mut self, size: usize) {
        self.dense.clear();
        if self.sparse.len() < size {
            self.sparse.resize(size, 0);
        }
    }

    fn insert(&mut self, pc: u32) -> bool {
        let at = self.sparse[pc as usize] as usize;
        if at < self.dense.len() && self.dense[at] == pc {
            return false;
        }
        self.sparse[pc as usize] = self.dense.len() as u32;
        self.dense.push(pc);
        true
    }
}

#[derive(Default)]
struct Lists {
    now: States,
    next: States,
    stack: Vec<u32>,
}

struct Run<'a> {
    program: &'a Program,
    text: &'a [u32],
    steps: u64,
    /// What each look-around found at each position it was tried at.
    looked: HashMap<(u32, u32), bool>,
    /// Lists that a finished search has returned, for the next one.
    spare: Vec<Lists>,
}

impl Run<'_> {
    fn holds(&self, assertion: Assertion, at: usize) -> bool {
        let text = self.text;
        let before = |test: fn(u32) -> bool| at > 0 && test(text[at - 1]);
        let after = |test: fn(u32) -> bool| at < text.len() && test(text[at]);
        match assertion {
            Assertion::StartText => at == 0,
            Assertion::EndText => at == text.len(),
            Assertion::StartLine => at == 0 || text[at - 1] == 10,
            Assertion::EndLine => at == text.len() || text[at] == 10,
            Assertion::EndDollar => at == text.len() || (at + 1 == text.len() && text[at] == 10),
            Assertion::Word => before(is_word) != after(is_word),
            Assertion::NotWord => before(is_word) == after(is_word),
            Assertion::AsciiWord => before(is_ascii_word) != after(is_ascii_word),
            Assertion::NotAsciiWord => before(is_ascii_word) == after(is_ascii_word),
        }
    }

    /// Add an instruction and everything reachable from it without consuming a character.
    fn add(&mut self, states: &mut States, stack: &mut Vec<u32>, pc: u32, at: usize) -> Result<(), Exhausted> {
        stack.push(pc);
        while let Some(pc) = stack.pop() {
            if !states.insert(pc) {
                continue;
            }
            self.steps = self.steps.checked_sub(1).ok_or(Exhausted)?;
            match self.program.insts[pc as usize] {
                Inst::Jump(to) => stack.push(to),
                Inst::Split(first, second) => {
                    stack.push(second);
                    stack.push(first);
                }
                Inst::Assert(assertion) => {
                    if self.holds(assertion, at) {
                        stack.push(pc + 1);
                    }
                }
                Inst::Look { ahead, negate, width, start } => {
                    let found = match self.looked.get(&(pc, at as u32)) {
                        Some(found) => *found,
                        None => {
                            let found = if ahead {
                                self.go(start, at, true)?
                            } else if at < width as usize {
                                false
                            } else {
                                self.go(start, at - width as usize, true)?
                            };
                            self.looked.insert((pc, at as u32), found);
                            found
                        }
                    };
                    if found != negate {
                        stack.push(pc + 1);
                    }
                }
                Inst::Char(_) | Inst::Match | Inst::Fail => {}
            }
        }
        Ok(())
    }

    /// Whether the code at `start` reaches `Match`, beginning at `from` (anchored) or anywhere
    /// from there on.
    fn go(&mut self, start: u32, from: usize, anchored: bool) -> Result<bool, Exhausted> {
        let mut lists = self.spare.pop().unwrap_or_default();
        lists.now.resize(self.program.insts.len());
        lists.next.resize(self.program.insts.len());
        lists.stack.clear();
        let found = self.go_with(&mut lists, start, from, anchored);
        self.spare.push(lists);
        found
    }

    fn go_with(&mut self, lists: &mut Lists, start: u32, from: usize, anchored: bool) -> Result<bool, Exhausted> {
        let Lists { now, next, stack } = lists;
        for at in from..=self.text.len() {
            if !anchored || at == from {
                self.add(now, stack, start, at)?;
            } else if now.dense.is_empty() {
                return Ok(false);
            }
            let c = self.text.get(at).copied();
            next.dense.clear();
            for index in 0..now.dense.len() {
                let pc = now.dense[index];
                match self.program.insts[pc as usize] {
                    Inst::Match => return Ok(true),
                    Inst::Char(set) => {
                        if c.is_some_and(|c| self.program.sets[set as usize].contains(c)) {
                            self.add(next, stack, pc + 1, at + 1)?;
                        }
                    }
                    _ => {}
                }
            }
            self.steps = self.steps.checked_sub(now.dense.len() as u64 + 1).ok_or(Exhausted)?;
            std::mem::swap(now, next);
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pyre_parse::parse_pattern;

    fn found(pattern: &str, text: &str) -> bool {
        let node = parse_pattern(pattern).unwrap_or_else(|problem| panic!("{pattern}: {problem:?}"));
        let program = Program::new(&node).ok().unwrap();
        let text: Vec<u32> = text.chars().map(|c| c as u32).collect();
        program.search(&text, 1_000_000).unwrap()
    }

    #[test]
    fn searches() {
        for (pattern, text, expected) in [
            ("", "", true), ("a", "", false), ("a", "bab", true), ("ab|cd", "xcdx", true), ("a{2,3}", "a", false), ("a{2,3}", "baab", true),
            ("^a", "ba", false), ("a$", "ba\n", true), ("a$", "ba\n\n", false), (r"a\Z", "a\n", false), ("(?m)^b", "a\nb", true),
            ("(?m)a$", "a\nb", true), ("a.b", "a\nb", false), ("(?s)a.b", "a\nb", true), (r"\bab\b", "x ab.", true), (r"\bab\b", "xab", false),
            (r"\B", "", true), (r"\b", "", false), (r"\B", "a", false), (r"a\Bb", "ab", true), ("(a*)*b", "aaac", false), ("(a*)+", "", true),
            ("(?:a|b)*c", "ababc", true), ("x*", "aaa", true), ("(?=a)ab", "ab", true), ("(?!a)ab", "ab", false), ("a(?!b)", "ab", false),
            ("a(?!b)", "ac", true), ("(?<=a)b", "ab", true), ("(?<=a)b", "cb", false), ("(?<!a)b", "ab", false), ("(?<!a)b", "b", true),
            ("(?<=ab)c", "bc", false), (r"page=(?!1\b)\d+", "page=1", false), (r"page=(?!1\b)\d+", "page=12", true), ("(?!)", "a", false),
            ("(?=)*a", "a", true), ("a++a", "aaa", false), ("a++b", "aaab", true), ("a{1,2}+a", "aaa", true), ("a{1,2}+a", "aa", false),
            ("(?>a|ab)c", "abc", false), ("(?>ab|a)c", "abc", true), ("(?>a|ab)c", "ac", true), (r"\w+", "한글", true), (r"(?a)\w+", "한글", false),
            (r"é\b", "é-", true), (r"é\b", "éa", false), (r"\d", "٣", true), (r"\s", "\u{85}", true), ("(?i)STRASSE", "strasse", true),
        ] {
            assert_eq!(found(pattern, text), expected, "{pattern:?} on {text:?}");
        }
    }

    #[test]
    fn limits() {
        let node = parse_pattern("(?:a{1000}){1000}").unwrap();
        assert!(Program::new(&node).is_err());
        let node = parse_pattern("(?!.*b)a").unwrap();
        let program = Program::new(&node).ok().unwrap();
        let text: Vec<u32> = "c".repeat(5000).chars().map(|c| c as u32).collect();
        assert_eq!(program.search(&text, 100_000), None);
        assert_eq!(program.search(&text[..100], 100_000), Some(false));
    }
}
