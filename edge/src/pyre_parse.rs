//! Python's `re` syntax for str patterns, read as `re/_parser.py` of Python 3.14 reads it, and
//! given the meaning `re/_compiler.py` gives it.
//!
//! The first half is a port of the parser, statement for statement where the order matters, so
//! that a pattern is refused here exactly when `re.compile` raises. The second half turns the
//! parsed items into a tree of sets of code points, assertions, repetitions and alternatives:
//! flags, case-insensitive matching and classes are resolved here, from Python's tables, and what
//! is left needs no knowledge of Python to evaluate.

use std::collections::{HashMap, HashSet};

use crate::pyre_set::{self as sets, CharSet};

/// Why a pattern has no tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// `re.compile` raises.
    Python(String),
    /// Python accepts it and it cannot be evaluated exactly here.
    Unsupported(String),
    /// It is not known here whether Python accepts it.
    Unsure(String),
}

pub const FLAG_IGNORECASE: u32 = 2;
pub const FLAG_LOCALE: u32 = 4;
pub const FLAG_MULTILINE: u32 = 8;
pub const FLAG_DOTALL: u32 = 16;
pub const FLAG_UNICODE: u32 = 32;
pub const FLAG_VERBOSE: u32 = 64;
pub const FLAG_ASCII: u32 = 256;
const TYPE_FLAGS: u32 = FLAG_ASCII | FLAG_LOCALE | FLAG_UNICODE;

/// `_sre.MAXREPEAT`: "no upper limit".
pub const MAXREPEAT: u32 = u32::MAX;
const MAXGROUPS: u64 = 1_073_741_823;
const MAXWIDTH: u128 = 1 << 64;
const MAXCODE: u128 = (1 << 32) - 1;
/// Python parses with two frames a level and stops at its recursion limit, which depends on who
/// called it. Up to here it is certain to get through.
const MAX_NESTING: usize = 200;
/// A look-behind this wide can never be satisfied by a text the engine sees, and near 2^31 the
/// C validator refuses the pattern.
const MAX_LOOKBEHIND: u128 = 1 << 20;
/// `int()` refuses a number of more digits than a limit that can be configured, down to 640.
const MAX_INT_DIGITS: usize = 640;
const TOO_MANY_DIGITS: &str = "a number of more than 640 digits: whether Python reads it depends on its int digit limit";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Category {
    Digit,
    NotDigit,
    Space,
    NotSpace,
    Word,
    NotWord,
}

impl Category {
    fn negated(self) -> Category {
        match self {
            Category::Digit => Category::NotDigit,
            Category::NotDigit => Category::Digit,
            Category::Space => Category::NotSpace,
            Category::NotSpace => Category::Space,
            Category::Word => Category::NotWord,
            Category::NotWord => Category::Word,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SetItem {
    Negate,
    Literal(u32),
    Range(u32, u32),
    Category(Category),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    Beginning,
    BeginningString,
    Boundary,
    NonBoundary,
    End,
    EndString,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepeatKind {
    Greedy,
    Lazy,
    Possessive,
}

/// One element of a parsed sequence: what `_parser.py` appends to a `SubPattern`.
#[derive(Clone, Debug)]
pub enum Item {
    Literal(u32),
    NotLiteral(u32),
    Any,
    In(Vec<SetItem>),
    At(At),
    Branch(Vec<Vec<Item>>),
    Sub { group: Option<usize>, add: u32, del: u32, items: Vec<Item> },
    Atomic(Vec<Item>),
    Repeat { kind: RepeatKind, min: u32, max: u32, items: Vec<Item> },
    Assert { ahead: bool, negate: bool, items: Vec<Item> },
    Failure,
    GroupRef(usize),
    GroupRefExists(Vec<Item>, Option<Vec<Item>>),
}

/// Python compares the first elements of alternatives as tuples; an element that holds a
/// sub-pattern is only equal to itself.
fn same(a: &Item, b: &Item) -> bool {
    match (a, b) {
        (Item::Literal(x), Item::Literal(y)) | (Item::NotLiteral(x), Item::NotLiteral(y)) => x == y,
        (Item::Any, Item::Any) | (Item::Failure, Item::Failure) => true,
        (Item::In(x), Item::In(y)) => x == y,
        (Item::At(x), Item::At(y)) => x == y,
        (Item::GroupRef(x), Item::GroupRef(y)) => x == y,
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tok {
    Ch(char),
    /// A backslash and the character behind it.
    Esc(char),
}

struct Tokenizer {
    chars: Vec<char>,
    index: usize,
    next: Option<Tok>,
}

type Parsed<T> = Result<T, Problem>;

fn error<T>(message: impl Into<String>) -> Parsed<T> {
    Err(Problem::Python(message.into()))
}

impl Tokenizer {
    fn new(pattern: &str) -> Parsed<Tokenizer> {
        let mut source = Tokenizer { chars: pattern.chars().collect(), index: 0, next: None };
        source.advance()?;
        Ok(source)
    }

    fn advance(&mut self) -> Parsed<()> {
        let Some(&c) = self.chars.get(self.index) else {
            self.next = None;
            return Ok(());
        };
        if c == '\\' {
            let Some(&escaped) = self.chars.get(self.index + 1) else {
                return error("bad escape (end of pattern)");
            };
            self.index += 2;
            self.next = Some(Tok::Esc(escaped));
        } else {
            self.index += 1;
            self.next = Some(Tok::Ch(c));
        }
        Ok(())
    }

    fn matches(&mut self, c: char) -> Parsed<bool> {
        if self.next == Some(Tok::Ch(c)) {
            self.advance()?;
            return Ok(true);
        }
        Ok(false)
    }

    fn get(&mut self) -> Parsed<Option<Tok>> {
        let this = self.next;
        self.advance()?;
        Ok(this)
    }

    fn next_is(&self, test: impl Fn(char) -> bool) -> bool {
        matches!(self.next, Some(Tok::Ch(c)) if test(c))
    }

    /// Up to `count` characters that pass `test`.
    fn get_while(&mut self, count: usize, test: impl Fn(char) -> bool) -> Parsed<String> {
        let mut out = String::new();
        for _ in 0..count {
            match self.next {
                Some(Tok::Ch(c)) if test(c) => out.push(c),
                _ => break,
            }
            self.advance()?;
        }
        Ok(out)
    }

    fn get_until(&mut self, terminator: char, name: &str) -> Parsed<String> {
        let mut out = String::new();
        loop {
            let c = self.next;
            self.advance()?;
            match c {
                None if out.is_empty() => return error(format!("missing {name}")),
                None => return error(format!("missing {terminator}, unterminated name")),
                Some(Tok::Ch(c)) if c == terminator => {
                    if out.is_empty() {
                        return error(format!("missing {name}"));
                    }
                    return Ok(out);
                }
                Some(Tok::Ch(c)) => out.push(c),
                Some(Tok::Esc(c)) => {
                    out.push('\\');
                    out.push(c);
                }
            }
        }
    }

    fn tell(&self) -> usize {
        self.index
            - match self.next {
                None => 0,
                Some(Tok::Ch(_)) => 1,
                Some(Tok::Esc(_)) => 2,
            }
    }

    fn seek(&mut self, index: usize) -> Parsed<()> {
        self.index = index;
        self.advance()
    }
}

struct State {
    flags: u32,
    names: HashMap<String, usize>,
    /// The width of each closed group; `None` while it is open. Group 0 is the whole pattern.
    widths: Vec<Option<(u128, u128)>>,
    lookbehind_groups: Option<usize>,
    /// Numbered conditions, to be checked when all groups are known.
    condition_groups: Vec<u64>,
    unsupported: Option<String>,
}

impl State {
    fn groups(&self) -> usize {
        self.widths.len()
    }

    fn unsupported(&mut self, why: &str) {
        self.unsupported.get_or_insert_with(|| why.to_string());
    }

    fn open_group(&mut self, name: Option<&str>) -> Parsed<usize> {
        let gid = self.groups();
        self.widths.push(None);
        if let Some(name) = name {
            if self.names.contains_key(name) {
                return error(format!("redefinition of group name '{name}'"));
            }
            self.names.insert(name.to_string(), gid);
        }
        Ok(gid)
    }

    fn check_group(&self, gid: usize) -> bool {
        self.widths.get(gid).is_some_and(Option::is_some)
    }

    fn check_lookbehind_group(&self, gid: usize) -> Parsed<()> {
        if let Some(first) = self.lookbehind_groups {
            if !self.check_group(gid) {
                return error("cannot refer to an open group");
            }
            if gid >= first {
                return error("cannot refer to group defined in the same lookbehind subpattern");
            }
        }
        Ok(())
    }
}

fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else { return false };
    sets::contains(crate::rule_tables::XID_START, first as u32)
        && chars.all(|c| sets::contains(crate::rule_tables::XID_CONTINUE, c as u32))
}

fn check_group_name(name: &str) -> Parsed<()> {
    if is_identifier(name) {
        Ok(())
    } else {
        error(format!("bad character in group name '{name}'"))
    }
}

fn is_octal(c: char) -> bool {
    ('0'..='7').contains(&c)
}

/// `\a`, `\f` and the like: the same in a class and outside one, except `\b`.
fn simple_escape(c: char) -> Option<u32> {
    Some(match c {
        'a' => 7,
        'f' => 12,
        'n' => 10,
        'r' => 13,
        't' => 9,
        'v' => 11,
        '\\' => 92,
        _ => return None,
    })
}

fn category(c: char) -> Option<Category> {
    Some(match c {
        'd' => Category::Digit,
        'D' => Category::NotDigit,
        's' => Category::Space,
        'S' => Category::NotSpace,
        'w' => Category::Word,
        'W' => Category::NotWord,
        _ => return None,
    })
}

/// `\xhh`, `\uhhhh`, `\Uhhhhhhhh` and `\N{name}`, which read alike in a class and outside one.
/// `None`: the escape is none of these.
fn numbered_escape(source: &mut Tokenizer, c: char) -> Parsed<Option<u32>> {
    let digits = match c {
        'x' => 2,
        'u' => 4,
        'U' => 8,
        'N' => {
            if !source.matches('{')? {
                return error("missing {");
            }
            source.get_until('}', "character name")?;
            // Whether the name exists is in a table of some megabytes that is not carried here.
            return Err(Problem::Unsure("a character by its name (\\N{...})".to_string()));
        }
        _ => return Ok(None),
    };
    let hex = source.get_while(digits, |c| c.is_ascii_hexdigit())?;
    if hex.len() != digits {
        return error(format!("incomplete escape \\{c}{hex}"));
    }
    let value = u32::from_str_radix(&hex, 16).unwrap_or(u32::MAX);
    if value > sets::MAX {
        return error(format!("bad escape \\{c}{hex}"));
    }
    Ok(Some(value))
}

enum ClassCode {
    Literal(u32),
    Category(Category),
}

fn class_escape(source: &mut Tokenizer, c: char) -> Parsed<ClassCode> {
    if c == 'b' {
        return Ok(ClassCode::Literal(8));
    }
    if let Some(value) = simple_escape(c) {
        return Ok(ClassCode::Literal(value));
    }
    if let Some(category) = category(c) {
        return Ok(ClassCode::Category(category));
    }
    if let Some(value) = numbered_escape(source, c)? {
        return Ok(ClassCode::Literal(value));
    }
    if is_octal(c) {
        let more = source.get_while(2, is_octal)?;
        let value = u32::from_str_radix(&format!("{c}{more}"), 8).unwrap_or(u32::MAX);
        if value > 0o377 {
            return error(format!("octal escape value \\{c}{more} outside of range 0-0o377"));
        }
        return Ok(ClassCode::Literal(value));
    }
    if c.is_ascii_digit() || c.is_ascii_alphabetic() {
        return error(format!("bad escape \\{c}"));
    }
    Ok(ClassCode::Literal(c as u32))
}

fn escape(source: &mut Tokenizer, state: &mut State, c: char) -> Parsed<Item> {
    match c {
        'A' => return Ok(Item::At(At::BeginningString)),
        'b' => return Ok(Item::At(At::Boundary)),
        'B' => return Ok(Item::At(At::NonBoundary)),
        'z' | 'Z' => return Ok(Item::At(At::EndString)),
        _ => {}
    }
    if let Some(category) = category(c) {
        return Ok(Item::In(vec![SetItem::Category(category)]));
    }
    if let Some(value) = simple_escape(c) {
        return Ok(Item::Literal(value));
    }
    if let Some(value) = numbered_escape(source, c)? {
        return Ok(Item::Literal(value));
    }
    if c == '0' {
        let more = source.get_while(2, is_octal)?;
        return Ok(Item::Literal(u32::from_str_radix(&format!("0{more}"), 8).unwrap_or(0)));
    }
    if c.is_ascii_digit() {
        // An octal escape or a reference to a group by its number.
        let mut digits = String::from(c);
        if let Some(Tok::Ch(second)) = source.next.filter(|next| matches!(next, Tok::Ch(d) if d.is_ascii_digit())) {
            digits.push(second);
            source.advance()?;
            if is_octal(c) && is_octal(second) && source.next_is(is_octal) {
                if let Some(Tok::Ch(third)) = source.get()? {
                    digits.push(third);
                }
                let value = u32::from_str_radix(&digits, 8).unwrap_or(u32::MAX);
                if value > 0o377 {
                    return error(format!("octal escape value \\{digits} outside of range 0-0o377"));
                }
                return Ok(Item::Literal(value));
            }
        }
        let group: usize = digits.parse().unwrap_or(usize::MAX);
        if group < state.groups() {
            if !state.check_group(group) {
                return error("cannot refer to an open group");
            }
            state.check_lookbehind_group(group)?;
            state.unsupported("a backreference");
            return Ok(Item::GroupRef(group));
        }
        return error(format!("invalid group reference {group}"));
    }
    if c.is_ascii_alphabetic() {
        return error(format!("bad escape \\{c}"));
    }
    Ok(Item::Literal(c as u32))
}

fn uniq(items: Vec<SetItem>) -> Vec<SetItem> {
    let mut seen = HashSet::with_capacity(items.len());
    items.into_iter().filter(|item| seen.insert(item.clone())).collect()
}

fn parse_sub(source: &mut Tokenizer, state: &mut State, mut verbose: bool, nested: usize) -> Parsed<Vec<Item>> {
    let mut items: Vec<Vec<Item>> = Vec::new();
    loop {
        let first = nested == 0 && items.is_empty();
        items.push(parse(source, state, verbose, nested + 1, first)?);
        if !source.matches('|')? {
            break;
        }
        if nested == 0 {
            verbose = state.flags & FLAG_VERBOSE != 0;
        }
    }
    if items.len() == 1 {
        return Ok(items.pop().unwrap_or_default());
    }

    let mut sequence = Vec::new();
    // First elements that every alternative shares are moved in front of the alternatives.
    let mut shared = 0;
    while items.iter().all(|item| item.get(shared).is_some_and(|element| same(element, &items[0][shared]))) {
        shared += 1;
    }
    for item in items.iter_mut().skip(1) {
        item.drain(..shared);
    }
    sequence.extend(items[0].drain(..shared));

    // Alternatives that are one character each are a set.
    let mut set = Vec::new();
    let mut is_set = true;
    for item in &items {
        match item.as_slice() {
            [Item::Literal(c)] => set.push(SetItem::Literal(*c)),
            [Item::In(members)] if members.first() != Some(&SetItem::Negate) => set.extend(members.iter().cloned()),
            _ => {
                is_set = false;
                break;
            }
        }
    }
    if is_set {
        sequence.push(Item::In(uniq(set)));
    } else {
        sequence.push(Item::Branch(items));
    }
    Ok(sequence)
}

fn parse(source: &mut Tokenizer, state: &mut State, mut verbose: bool, nested: usize, first: bool) -> Parsed<Vec<Item>> {
    if nested > MAX_NESTING {
        return Err(Problem::Unsure(format!(
            "groups nested more than {} deep: Python may reach its recursion limit",
            MAX_NESTING / 2
        )));
    }
    let mut sequence: Vec<Item> = Vec::new();
    while let Some(this) = source.next {
        if matches!(this, Tok::Ch('|' | ')')) {
            break;
        }
        source.advance()?;

        if verbose {
            match this {
                Tok::Ch(' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c') => continue,
                Tok::Ch('#') => {
                    loop {
                        match source.get()? {
                            None | Some(Tok::Ch('\n')) => break,
                            Some(_) => {}
                        }
                    }
                    continue;
                }
                _ => {}
            }
        }

        let c = match this {
            Tok::Esc(c) => {
                sequence.push(escape(source, state, c)?);
                continue;
            }
            Tok::Ch(c) => c,
        };
        match c {
            '[' => sequence.push(parse_class(source)?),
            '*' | '+' | '?' | '{' => {
                let here = source.tell();
                let (min, max) = match c {
                    '?' => (0, 1),
                    '*' => (0, MAXREPEAT),
                    '+' => (1, MAXREPEAT),
                    _ => {
                        if source.next == Some(Tok::Ch('}')) {
                            sequence.push(Item::Literal('{' as u32));
                            continue;
                        }
                        let low = source.get_while(usize::MAX, |c| c.is_ascii_digit())?;
                        let high = if source.matches(',')? {
                            source.get_while(usize::MAX, |c| c.is_ascii_digit())?
                        } else {
                            low.clone()
                        };
                        if !source.matches('}')? {
                            sequence.push(Item::Literal('{' as u32));
                            source.seek(here)?;
                            continue;
                        }
                        let number = |digits: &str| -> Parsed<Option<u32>> {
                            if digits.is_empty() {
                                return Ok(None);
                            }
                            if digits.len() > MAX_INT_DIGITS {
                                return Err(Problem::Unsure(TOO_MANY_DIGITS.to_string()));
                            }
                            // More digits than fit is more than the limit.
                            match digits.trim_start_matches('0').parse::<u64>() {
                                Ok(value) if value < u64::from(MAXREPEAT) => Ok(Some(value as u32)),
                                Err(_) if digits.bytes().all(|b| b == b'0') => Ok(Some(0)),
                                _ => error("the repetition number is too large (OverflowError)"),
                            }
                        };
                        let min = number(&low)?.unwrap_or(0);
                        let max = match number(&high)? {
                            None => MAXREPEAT,
                            Some(max) if max < min => return error("min repeat greater than max repeat"),
                            Some(max) => max,
                        };
                        (min, max)
                    }
                };
                // Which element is repeated.
                match sequence.last() {
                    None | Some(Item::At(_)) => return error("nothing to repeat"),
                    Some(Item::Repeat { .. }) => return error("multiple repeat"),
                    Some(_) => {}
                }
                let items = match sequence.pop() {
                    Some(Item::Sub { group: None, add: 0, del: 0, items }) => items,
                    Some(item) => vec![item],
                    None => Vec::new(),
                };
                let kind = if source.matches('?')? {
                    RepeatKind::Lazy
                } else if source.matches('+')? {
                    RepeatKind::Possessive
                } else {
                    RepeatKind::Greedy
                };
                sequence.push(Item::Repeat { kind, min, max, items });
            }
            '.' => sequence.push(Item::Any),
            '(' => {
                let mut capture = true;
                let mut atomic = false;
                let mut name: Option<String> = None;
                let (mut add, mut del) = (0u32, 0u32);
                if source.matches('?')? {
                    let Some(option) = source.get()? else { return error("unexpected end of pattern") };
                    match option {
                        Tok::Ch('P') => {
                            if source.matches('<')? {
                                let group = source.get_until('>', "group name")?;
                                check_group_name(&group)?;
                                name = Some(group);
                            } else if source.matches('=')? {
                                let group = source.get_until(')', "group name")?;
                                check_group_name(&group)?;
                                let Some(&gid) = state.names.get(&group) else {
                                    return error(format!("unknown group name '{group}'"));
                                };
                                if !state.check_group(gid) {
                                    return error("cannot refer to an open group");
                                }
                                state.check_lookbehind_group(gid)?;
                                state.unsupported("a backreference");
                                sequence.push(Item::GroupRef(gid));
                                continue;
                            } else {
                                return match source.get()? {
                                    None => error("unexpected end of pattern"),
                                    Some(_) => error("unknown extension ?P"),
                                };
                            }
                        }
                        Tok::Ch(':') => capture = false,
                        Tok::Ch('#') => {
                            loop {
                                if source.next.is_none() {
                                    return error("missing ), unterminated comment");
                                }
                                if source.get()? == Some(Tok::Ch(')')) {
                                    break;
                                }
                            }
                            continue;
                        }
                        Tok::Ch(kind @ ('=' | '!' | '<')) => {
                            let mut kind = kind;
                            let mut ahead = true;
                            let mut outer = None;
                            if kind == '<' {
                                kind = match source.get()? {
                                    None => return error("unexpected end of pattern"),
                                    Some(Tok::Ch(c @ ('=' | '!'))) => c,
                                    Some(_) => return error("unknown extension ?<"),
                                };
                                ahead = false;
                                outer = Some(state.lookbehind_groups);
                                if state.lookbehind_groups.is_none() {
                                    state.lookbehind_groups = Some(state.groups());
                                }
                            }
                            let items = parse_sub(source, state, verbose, nested + 1)?;
                            if outer == Some(None) {
                                state.lookbehind_groups = None;
                            }
                            if !source.matches(')')? {
                                return error("missing ), unterminated subpattern");
                            }
                            if kind == '=' {
                                sequence.push(Item::Assert { ahead, negate: false, items });
                            } else if !items.is_empty() {
                                sequence.push(Item::Assert { ahead, negate: true, items });
                            } else {
                                sequence.push(Item::Failure);
                            }
                            continue;
                        }
                        Tok::Ch('(') => {
                            // A group that depends on whether another group matched.
                            let condition = source.get_until(')', "group name")?;
                            let group: usize = if condition.bytes().all(|b| b.is_ascii_digit()) {
                                if condition.len() > MAX_INT_DIGITS {
                                    return Err(Problem::Unsure(TOO_MANY_DIGITS.to_string()));
                                }
                                let number = condition.trim_start_matches('0').parse::<u64>();
                                let number = match number {
                                    Err(_) if condition.bytes().all(|b| b == b'0') => 0,
                                    Err(_) => u64::MAX,
                                    Ok(number) => number,
                                };
                                if number == 0 {
                                    return error("bad group number");
                                }
                                if number >= MAXGROUPS {
                                    return error(format!("invalid group reference {number}"));
                                }
                                state.condition_groups.push(number);
                                number as usize
                            } else {
                                check_group_name(&condition)?;
                                let Some(&gid) = state.names.get(&condition) else {
                                    return error(format!("unknown group name '{condition}'"));
                                };
                                gid
                            };
                            state.check_lookbehind_group(group)?;
                            let yes = parse(source, state, verbose, nested + 1, false)?;
                            let no = if source.matches('|')? {
                                let no = parse(source, state, verbose, nested + 1, false)?;
                                if source.next == Some(Tok::Ch('|')) {
                                    return error("conditional backref with more than two branches");
                                }
                                Some(no)
                            } else {
                                None
                            };
                            if !source.matches(')')? {
                                return error("missing ), unterminated subpattern");
                            }
                            state.unsupported("a conditional group");
                            sequence.push(Item::GroupRefExists(yes, no));
                            continue;
                        }
                        Tok::Ch('>') => {
                            capture = false;
                            atomic = true;
                        }
                        Tok::Ch(flag) if flag == '-' || flag_bit(flag).is_some() => {
                            match parse_flags(source, state, flag)? {
                                None => {
                                    // Flags for the whole pattern.
                                    if !first || !sequence.is_empty() {
                                        return error("global flags not at the start of the expression");
                                    }
                                    verbose = state.flags & FLAG_VERBOSE != 0;
                                    continue;
                                }
                                Some(flags) => {
                                    (add, del) = flags;
                                    capture = false;
                                }
                            }
                        }
                        _ => return error("unknown extension"),
                    }
                }
                let group = if capture { Some(state.open_group(name.as_deref())?) } else { None };
                let sub_verbose = (verbose || add & FLAG_VERBOSE != 0) && del & FLAG_VERBOSE == 0;
                let items = parse_sub(source, state, sub_verbose, nested + 1)?;
                if !source.matches(')')? {
                    return error("missing ), unterminated subpattern");
                }
                if let Some(gid) = group {
                    state.widths[gid] = Some(width(&items, state));
                }
                if atomic {
                    sequence.push(Item::Atomic(items));
                } else {
                    sequence.push(Item::Sub { group, add, del, items });
                }
            }
            '^' => sequence.push(Item::At(At::Beginning)),
            '$' => sequence.push(Item::At(At::End)),
            _ => sequence.push(Item::Literal(c as u32)),
        }
    }

    // Groups that only group are taken apart.
    let mut flat = Vec::with_capacity(sequence.len());
    for item in sequence {
        match item {
            Item::Sub { group: None, add: 0, del: 0, items } => flat.extend(items),
            other => flat.push(other),
        }
    }
    Ok(flat)
}

fn parse_class(source: &mut Tokenizer) -> Parsed<Item> {
    let mut set: Vec<SetItem> = Vec::new();
    let negate = source.matches('^')?;
    let item = |code: ClassCode| match code {
        ClassCode::Literal(c) => SetItem::Literal(c),
        ClassCode::Category(category) => SetItem::Category(category),
    };
    loop {
        let Some(this) = source.get()? else { return error("unterminated character set") };
        let first = match this {
            Tok::Ch(']') if !set.is_empty() => break,
            Tok::Esc(c) => class_escape(source, c)?,
            Tok::Ch(c) => ClassCode::Literal(c as u32),
        };
        if source.matches('-')? {
            // Perhaps a range.
            let Some(that) = source.get()? else { return error("unterminated character set") };
            let second = match that {
                Tok::Ch(']') => {
                    set.push(item(first));
                    set.push(SetItem::Literal('-' as u32));
                    break;
                }
                Tok::Esc(c) => class_escape(source, c)?,
                Tok::Ch(c) => ClassCode::Literal(c as u32),
            };
            match (first, second) {
                (ClassCode::Literal(low), ClassCode::Literal(high)) if low <= high => set.push(SetItem::Range(low, high)),
                _ => return error("bad character range"),
            }
        } else {
            set.push(item(first));
        }
    }
    let mut set = uniq(set);
    if let [SetItem::Literal(c)] = set.as_slice() {
        return Ok(if negate { Item::NotLiteral(*c) } else { Item::Literal(*c) });
    }
    if negate {
        set.insert(0, SetItem::Negate);
    }
    Ok(Item::In(set))
}

fn flag_bit(c: char) -> Option<u32> {
    Some(match c {
        'i' => FLAG_IGNORECASE,
        'L' => FLAG_LOCALE,
        'm' => FLAG_MULTILINE,
        's' => FLAG_DOTALL,
        'x' => FLAG_VERBOSE,
        'a' => FLAG_ASCII,
        'u' => FLAG_UNICODE,
        _ => return None,
    })
}

/// `None`: flags for the whole pattern, already added to the state. Otherwise the flags a group
/// turns on and off.
fn parse_flags(source: &mut Tokenizer, state: &mut State, first: char) -> Parsed<Option<(u32, u32)>> {
    let (mut add, mut del) = (0u32, 0u32);
    let mut c = first;
    if c != '-' {
        loop {
            let Some(flag) = flag_bit(c) else { return error("unknown flag") };
            if c == 'L' {
                return error("bad inline flags: cannot use 'L' flag with a str pattern");
            }
            add |= flag;
            if flag & TYPE_FLAGS != 0 && add & TYPE_FLAGS != flag {
                return error("bad inline flags: flags 'a', 'u' and 'L' are incompatible");
            }
            match source.get()? {
                None => return error("missing -, : or )"),
                Some(Tok::Ch(end @ (')' | '-' | ':'))) => {
                    c = end;
                    break;
                }
                Some(Tok::Ch(next)) if flag_bit(next).is_some() => c = next,
                Some(_) => return error("unknown flag"),
            }
        }
    }
    if c == ')' {
        state.flags |= add;
        return Ok(None);
    }
    if c == '-' {
        c = match source.get()? {
            None => return error("missing flag"),
            Some(Tok::Ch(c)) if flag_bit(c).is_some() => c,
            Some(_) => return error("missing flag"),
        };
        loop {
            let flag = flag_bit(c).unwrap_or(0);
            if flag & TYPE_FLAGS != 0 {
                return error("bad inline flags: cannot turn off flags 'a', 'u' and 'L'");
            }
            del |= flag;
            c = match source.get()? {
                None => return error("missing :"),
                Some(Tok::Ch(':')) => break,
                Some(Tok::Ch(c)) if flag_bit(c).is_some() => c,
                Some(_) => return error("missing :"),
            };
        }
    }
    if add & del != 0 {
        return error("bad inline flags: flag turned on and off");
    }
    Ok(Some((add, del)))
}

/// `SubPattern.getwidth`: the fewest and the most characters a sequence can match.
fn width(items: &[Item], state: &State) -> (u128, u128) {
    let (mut low, mut high) = (0u128, 0u128);
    for item in items {
        match item {
            Item::Branch(alternatives) => {
                let (mut least, mut most) = (MAXWIDTH, 0);
                for alternative in alternatives {
                    let (l, h) = width(alternative, state);
                    least = least.min(l);
                    most = most.max(h);
                }
                low = low.saturating_add(least);
                high = high.saturating_add(most);
            }
            Item::Atomic(items) | Item::Sub { items, .. } => {
                let (l, h) = width(items, state);
                low = low.saturating_add(l);
                high = high.saturating_add(h);
            }
            Item::Repeat { min, max, items, .. } => {
                let (l, h) = width(items, state);
                low = low.saturating_add(l.saturating_mul(u128::from(*min)));
                if *max == MAXREPEAT && h != 0 {
                    high = MAXWIDTH;
                } else {
                    high = high.saturating_add(h.saturating_mul(u128::from(*max)));
                }
            }
            Item::Literal(_) | Item::NotLiteral(_) | Item::Any | Item::In(_) => {
                low = low.saturating_add(1);
                high = high.saturating_add(1);
            }
            Item::GroupRef(group) => {
                let (l, h) = state.widths.get(*group).copied().flatten().unwrap_or((0, MAXWIDTH));
                low = low.saturating_add(l);
                high = high.saturating_add(h);
            }
            Item::GroupRefExists(yes, no) => {
                let (mut l, mut h) = width(yes, state);
                match no {
                    Some(no) => {
                        let (nl, nh) = width(no, state);
                        l = l.min(nl);
                        h = h.max(nh);
                    }
                    None => l = 0,
                }
                low = low.saturating_add(l);
                high = high.saturating_add(h);
            }
            Item::At(_) | Item::Assert { .. } | Item::Failure => {}
        }
    }
    (low.min(MAXWIDTH), high.min(MAXWIDTH))
}

// ── the meaning of what was parsed ────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Assertion {
    /// `\A`, and `^` without MULTILINE.
    StartText,
    /// `\Z`, `\z`.
    EndText,
    /// `^` with MULTILINE: at the start or behind a line feed.
    StartLine,
    /// `$` with MULTILINE: at the end or before a line feed.
    EndLine,
    /// `$` without MULTILINE: at the end, or before a line feed that is the last character.
    EndDollar,
    Word,
    NotWord,
    /// `\b` and `\B` under the ASCII flag.
    AsciiWord,
    NotAsciiWord,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    Empty,
    Fail,
    /// One character out of a set.
    Set(CharSet),
    Cat(Vec<Node>),
    Alt(Vec<Node>),
    /// `max` of `MAXREPEAT` is no limit.
    Repeat { min: u32, max: u32, lazy: bool, sub: Box<Node> },
    Assert(Assertion),
    /// A look-around. A look-behind tries its body `width` characters back.
    Look { ahead: bool, negate: bool, width: u32, sub: Box<Node> },
}

/// A pattern as Python reads it, or why there is none.
pub fn parse_pattern(pattern: &str) -> Result<Node, Problem> {
    let mut source = Tokenizer::new(pattern)?;
    let mut state = State {
        flags: 0,
        names: HashMap::new(),
        widths: vec![None],
        lookbehind_groups: None,
        condition_groups: Vec::new(),
        unsupported: None,
    };
    let items = parse_sub(&mut source, &mut state, false, 0)?;
    // fix_flags
    if state.flags & FLAG_ASCII == 0 {
        state.flags |= FLAG_UNICODE;
    } else if state.flags & FLAG_UNICODE != 0 {
        return error("ASCII and UNICODE flags are incompatible (ValueError)");
    }
    if source.next.is_some() {
        return error("unbalanced parenthesis");
    }
    if let Some(group) = state.condition_groups.iter().find(|group| **group >= state.groups() as u64) {
        return error(format!("invalid group reference {group}"));
    }
    // The compiler's own refusals come after the parser's, and before anything this program
    // cannot do: a pattern Python refuses is reported as refused.
    let mut unsupported = state.unsupported.take();
    let flags = state.flags & !FLAG_VERBOSE;
    let first = search_charset(&items, flags, &state);
    let node = compile(&items, flags, &state, &mut unsupported, first.as_ref())?;
    match unsupported {
        Some(why) => Err(Problem::Unsupported(why)),
        None => Ok(node),
    }
}

/// `_get_literal_prefix`: how many literal characters the pattern starts with, and whether the
/// whole sequence is literal.
fn literal_prefix(items: &[Item], flags: u32) -> (usize, bool) {
    let mut length = 0;
    for item in items {
        match item {
            Item::Literal(c) if !ignores_case_of(*c, flags) => length += 1,
            Item::Sub { add, del, items, .. } => {
                let (inner, all) = literal_prefix(items, combine(flags, *add, *del));
                length += inner;
                if !all {
                    return (length, false);
                }
            }
            _ => return (length, false),
        }
    }
    (length, true)
}

/// Whether a literal matches more than itself under these flags.
fn ignores_case_of(c: u32, flags: u32) -> bool {
    flags & FLAG_IGNORECASE != 0 && if flags & FLAG_UNICODE != 0 { sets::is_cased(c) } else { sets::ascii_is_cased(c) }
}

/// The set of characters `Pattern.search` scans for before it tries the pattern at a position.
///
/// When a pattern must consume a character and does not start with a literal, the compiler looks
/// at its first element (`_get_charset_prefix`) and, if that is a class or a choice of literals,
/// stores it for `search`, which then only tries positions whose character is in it. It stores
/// a class with the flags of the whole pattern, not with those of the group the class is in. A
/// class escape in a group that changes between `(?a:` and `(?u:` therefore means one set to
/// `search` and another to the pattern itself, and `re.search(r"(?a:\W)", "é")` finds nothing
/// although `re.match` does. The evaluator is to answer as `search` does, so the first element
/// is held to both sets.
fn search_charset(items: &[Item], flags: u32, state: &State) -> Option<CharSet> {
    if width(items, state).0 == 0 || literal_prefix(items, flags).0 > 0 {
        return None;
    }
    let (mut items, mut inner) = (items, flags);
    let first = loop {
        match items.first()? {
            Item::Sub { add, del, items: within, .. } => {
                inner = combine(inner, *add, *del);
                items = within;
            }
            other => break other,
        }
    };
    let Item::In(members) = first else {
        // A literal, or alternatives that each start with one: the same set either way.
        return None;
    };
    if inner & FLAG_IGNORECASE != 0 {
        for member in members {
            let cased = match *member {
                SetItem::Literal(c) => ignores_case_of(c, inner),
                SetItem::Range(_, high) if high > 0xFFFF => true,
                SetItem::Range(low, high) if inner & FLAG_UNICODE != 0 => sets::cased().intersects(low, high),
                SetItem::Range(low, high) => CharSet::from_ranges(vec![(0x41, 0x5A), (0x61, 0x7A)]).intersects(low, high),
                SetItem::Negate | SetItem::Category(_) => false,
            };
            if cased {
                return None;
            }
        }
    }
    let set = class_set(members, flags & !FLAG_IGNORECASE);
    (!set.is_empty() && set != CharSet::all()).then_some(set)
}

fn combine(flags: u32, add: u32, del: u32) -> u32 {
    let flags = if add & TYPE_FLAGS != 0 { flags & !TYPE_FLAGS } else { flags };
    (flags | add) & !del
}

fn category_set(category: Category, flags: u32) -> CharSet {
    let unicode = flags & FLAG_UNICODE != 0;
    let positive = match category {
        Category::Digit | Category::NotDigit if unicode => sets::digit().clone(),
        Category::Digit | Category::NotDigit => sets::ascii_digit(),
        Category::Space | Category::NotSpace if unicode => sets::space().clone(),
        Category::Space | Category::NotSpace => sets::ascii_space(),
        Category::Word | Category::NotWord if unicode => sets::word().clone(),
        Category::Word | Category::NotWord => sets::ascii_word(),
    };
    match category {
        Category::Digit | Category::Space | Category::Word => positive,
        _ => positive.complement(),
    }
}

/// The characters a literal matches when case is ignored.
fn literal_set(c: u32, flags: u32) -> CharSet {
    if flags & FLAG_IGNORECASE == 0 {
        return CharSet::single(c);
    }
    if flags & FLAG_UNICODE != 0 {
        if !sets::is_cased(c) {
            return CharSet::single(c);
        }
        let low = sets::lower(c);
        let mut targets = vec![(low, low)];
        targets.extend(sets::fixes(low).iter().map(|&other| (other, other)));
        sets::lowers_into(&CharSet::from_ranges(targets))
    } else {
        if !sets::ascii_is_cased(c) {
            return CharSet::single(c);
        }
        sets::ascii_lowers_into(&CharSet::single(sets::ascii_lower(c)))
    }
}

enum Tail {
    Literal(u32),
    Range(u32, u32),
    /// A range that reaches beyond the BMP when case is ignored: a character is in it if it or
    /// its upper case is.
    RangeEitherCase(u32, u32),
    Category(Category),
}

/// The characters a class matches: `_optimize_charset` and the way sre then tests a character.
fn class_set(items: &[SetItem], flags: u32) -> CharSet {
    let ignore = flags & FLAG_IGNORECASE != 0;
    let unicode = flags & FLAG_UNICODE != 0;
    let mut map: Vec<(u32, u32)> = Vec::new();
    let mut tail: Vec<Tail> = Vec::new();
    let mut negate = false;
    let mut has_cased = false;
    for item in items {
        match *item {
            SetItem::Negate => negate = true,
            SetItem::Literal(c) => {
                let c = match (ignore, unicode) {
                    (false, _) => c,
                    (true, true) => sets::lower(c),
                    (true, false) => sets::ascii_lower(c),
                };
                let cased = ignore && if unicode { sets::is_cased(c) } else { sets::ascii_is_cased(c) };
                if c <= 0xFFFF {
                    map.push((c, c));
                    if ignore && unicode {
                        map.extend(sets::fixes(c).iter().map(|&other| (other, other)));
                    }
                } else {
                    tail.push(Tail::Literal(c));
                }
                has_cased |= cased;
            }
            SetItem::Range(low, high) => {
                let in_bmp = high.min(0xFFFF);
                if low <= in_bmp {
                    match (ignore, unicode) {
                        (false, _) => map.push((low, in_bmp)),
                        (true, true) => {
                            let image = sets::lower_image(low, in_bmp);
                            for &(key, others) in crate::rule_tables::FIXES {
                                if image.contains(key) {
                                    map.extend(others.iter().map(|&other| (other, other)));
                                }
                            }
                            map.extend_from_slice(image.ranges());
                        }
                        (true, false) => {
                            let span = CharSet::range(low, in_bmp);
                            map.extend_from_slice(span.minus(&CharSet::range(0x41, 0x5A)).ranges());
                            let capitals = span.intersect(&CharSet::range(0x41, 0x5A));
                            map.extend(capitals.ranges().iter().map(|&(a, b)| (a + 32, b + 32)));
                        }
                    }
                }
                if high > 0xFFFF {
                    if ignore {
                        has_cased = true;
                    }
                    tail.push(if ignore && unicode { Tail::RangeEitherCase(low, high) } else { Tail::Range(low, high) });
                } else if ignore && !has_cased {
                    has_cased = if unicode {
                        sets::cased().intersects(low, high)
                    } else {
                        low <= 0x7A && high >= 0x41 && CharSet::from_ranges(vec![(0x41, 0x5A), (0x61, 0x7A)]).intersects(low, high)
                    };
                }
            }
            SetItem::Category(category) => {
                // `[\s\S]` and the like: everything, or with `^` nothing.
                if tail.iter().any(|other| matches!(other, Tail::Category(c) if *c == category.negated())) {
                    return if negate { CharSet::new() } else { CharSet::all() };
                }
                tail.push(Tail::Category(category));
            }
        }
    }
    for item in &tail {
        match *item {
            Tail::Literal(c) => map.push((c, c)),
            Tail::Range(low, high) => map.push((low, high)),
            Tail::RangeEitherCase(low, high) => {
                map.push((low, high));
                for &(c, upper) in crate::rule_tables::UPPER {
                    if low <= upper && upper <= high {
                        map.push((c, c));
                    }
                }
            }
            Tail::Category(category) => map.extend_from_slice(category_set(category, flags).ranges()),
        }
    }
    let members = CharSet::from_ranges(map);
    // Without a cased member the character itself is looked up; with one, its lower case is.
    let matched = match (has_cased, unicode) {
        (false, _) => members,
        (true, true) => sets::lowers_into(&members),
        (true, false) => sets::ascii_lowers_into(&members),
    };
    if negate {
        matched.complement()
    } else {
        matched
    }
}

/// The tree of a parsed sequence. `Err` is a refusal by Python's compiler. What Python accepts
/// and this program cannot evaluate is noted in `unsupported` and the walk goes on, so that a
/// refusal further on is still found.
///
/// `first`: the characters `search` looks for before it tries the pattern (see `search_charset`);
/// the first element is held to them.
fn compile(items: &[Item], flags: u32, state: &State, unsupported: &mut Option<String>, first: Option<&CharSet>) -> Result<Node, Problem> {
    let held = |node: Result<Node, String>, unsupported: &mut Option<String>| match node {
        Ok(node) => node,
        Err(why) => {
            unsupported.get_or_insert(why);
            Node::Fail
        }
    };
    let mut nodes = Vec::with_capacity(items.len());
    for (at, item) in items.iter().enumerate() {
        let first = first.filter(|_| at == 0);
        let node = match item {
            Item::Literal(c) => Node::Set(literal_set(*c, flags)),
            Item::NotLiteral(c) => Node::Set(literal_set(*c, flags).complement()),
            Item::Any if flags & FLAG_DOTALL != 0 => Node::Set(CharSet::all()),
            Item::Any => Node::Set(CharSet::single(10).complement()),
            Item::In(members) => {
                let mut set = class_set(members, flags);
                if let Some(first) = first {
                    set = set.intersect(first);
                }
                if set.is_empty() {
                    Node::Fail
                } else {
                    Node::Set(set)
                }
            }
            Item::At(at) => {
                let multiline = flags & FLAG_MULTILINE != 0;
                let unicode = flags & FLAG_UNICODE != 0;
                Node::Assert(match at {
                    At::Beginning if multiline => Assertion::StartLine,
                    At::Beginning | At::BeginningString => Assertion::StartText,
                    At::End if multiline => Assertion::EndLine,
                    At::End => Assertion::EndDollar,
                    At::EndString => Assertion::EndText,
                    At::Boundary if unicode => Assertion::Word,
                    At::Boundary => Assertion::AsciiWord,
                    At::NonBoundary if unicode => Assertion::NotWord,
                    At::NonBoundary => Assertion::NotAsciiWord,
                })
            }
            Item::Branch(alternatives) => {
                let mut nodes = Vec::with_capacity(alternatives.len());
                for alternative in alternatives {
                    nodes.push(compile(alternative, flags, state, unsupported, None)?);
                }
                Node::Alt(nodes)
            }
            Item::Sub { add, del, items, .. } => compile(items, combine(flags, *add, *del), state, unsupported, first)?,
            Item::Repeat { kind, min, max, items } => {
                let sub = compile(items, flags, state, unsupported, None)?;
                match kind {
                    RepeatKind::Greedy | RepeatKind::Lazy => {
                        Node::Repeat { min: *min, max: *max, lazy: *kind == RepeatKind::Lazy, sub: Box::new(sub) }
                    }
                    RepeatKind::Possessive => held(possessive(*min, *max, sub), unsupported),
                }
            }
            Item::Atomic(items) => {
                let sub = compile(items, flags, state, unsupported, None)?;
                held(atomic(sub), unsupported)
            }
            Item::Assert { ahead, negate, items } => {
                let mut back = 0;
                if !ahead {
                    let (low, high) = width(items, state);
                    if low > MAXCODE {
                        return error("looks too much behind");
                    }
                    if low != high {
                        return error("look-behind requires fixed-width pattern");
                    }
                    if low > MAX_LOOKBEHIND {
                        unsupported.get_or_insert("a look-behind of more than a million characters".to_string());
                    }
                    back = low.min(MAX_LOOKBEHIND) as u32;
                }
                let sub = compile(items, flags, state, unsupported, None)?;
                Node::Look { ahead: *ahead, negate: *negate, width: back, sub: Box::new(sub) }
            }
            Item::Failure => Node::Fail,
            // Reported by the caller, which knows them from the parser.
            Item::GroupRef(_) => Node::Fail,
            Item::GroupRefExists(yes, no) => {
                compile(yes, flags, state, unsupported, None)?;
                if let Some(no) = no {
                    compile(no, flags, state, unsupported, None)?;
                }
                Node::Fail
            }
        };
        nodes.push(node);
    }
    Ok(cat(nodes))
}

fn cat(mut nodes: Vec<Node>) -> Node {
    match nodes.len() {
        0 => Node::Empty,
        1 => nodes.pop().unwrap_or(Node::Empty),
        _ => Node::Cat(nodes),
    }
}

impl Node {
    /// Whether it can match without consuming a character (assertions permitting).
    pub fn nullable(&self) -> bool {
        match self {
            Node::Empty | Node::Assert(_) | Node::Look { .. } => true,
            Node::Fail | Node::Set(_) => false,
            Node::Cat(nodes) => nodes.iter().all(Node::nullable),
            Node::Alt(nodes) => nodes.iter().any(Node::nullable),
            Node::Repeat { min, sub, .. } => *min == 0 || sub.nullable(),
        }
    }

    /// How many nodes the tree has.
    fn size(&self) -> usize {
        1 + match self {
            Node::Empty | Node::Fail | Node::Set(_) | Node::Assert(_) => 0,
            Node::Cat(nodes) | Node::Alt(nodes) => nodes.iter().map(Node::size).sum(),
            Node::Repeat { sub, .. } | Node::Look { sub, .. } => sub.size(),
        }
    }

    /// Whether it has exactly one way to match at a position, or none: no alternatives and no
    /// repetition that could stop at more than one place.
    fn single_valued(&self) -> bool {
        match self {
            Node::Empty | Node::Fail | Node::Set(_) | Node::Assert(_) | Node::Look { .. } => true,
            Node::Cat(nodes) => nodes.iter().all(Node::single_valued),
            Node::Alt(_) => false,
            Node::Repeat { min, max, sub, .. } => min == max && sub.single_valued(),
        }
    }
}

fn not_ahead(node: &Node) -> Node {
    Node::Look { ahead: true, negate: true, width: 0, sub: Box::new(node.clone()) }
}

/// Writing a held group out copies its alternatives, and a copy can be copied again by a group
/// around it. A group larger than this is not written out.
const MAX_HELD: usize = 200;
const TOO_LARGE_TO_HOLD: &str = "an atomic group or possessive quantifier around more than 200 elements";
const NOT_ATOMIC: &str = "an atomic group or possessive quantifier whose first match depends on the order Python tries things in";

/// `(?>node)`: the node, held to the first way Python finds to match it.
///
/// Python tries alternatives from the left and a greedy repetition from the longest, takes the
/// first way the group matches, and never comes back for another. That first way is written
/// out here with look-aheads where it does not depend on anything else Python does, and refused
/// where it would (an optional empty repetition, a repetition followed by more of the group).
fn atomic(node: Node) -> Result<Node, String> {
    if node.single_valued() {
        return Ok(node);
    }
    if node.size() > MAX_HELD {
        return Err(TOO_LARGE_TO_HOLD.to_string());
    }
    match node {
        Node::Cat(mut nodes) => {
            // Everything before the last element has one way to match; the last is held.
            let last = nodes.pop().unwrap_or(Node::Empty);
            if !nodes.iter().all(Node::single_valued) {
                return Err(NOT_ATOMIC.to_string());
            }
            nodes.push(atomic(last)?);
            Ok(Node::Cat(nodes))
        }
        Node::Alt(alternatives) => {
            // The first alternative that matches at all, held in turn.
            let mut out = Vec::with_capacity(alternatives.len());
            for (at, alternative) in alternatives.iter().enumerate() {
                let mut guarded: Vec<Node> = alternatives[..at].iter().map(not_ahead).collect();
                guarded.push(atomic(alternative.clone())?);
                out.push(cat(guarded));
            }
            Ok(Node::Alt(out))
        }
        // Rounds that must happen are tried again in another way when a later one fails, so two
        // or more of them are only held when a round has one way to match. One round, and every
        // round that may happen, keeps its first match: what follows it cannot fail.
        Node::Repeat { min, sub, .. } if min >= 2 && !sub.single_valued() => Err(NOT_ATOMIC.to_string()),
        Node::Repeat { min, max, lazy: false, sub } => possessive(min, max, *sub),
        // The fewest repetitions come first.
        Node::Repeat { min: 0, lazy: true, .. } => Ok(Node::Empty),
        Node::Repeat { min: 1, lazy: true, sub, .. } => atomic(*sub),
        Node::Repeat { min, lazy: true, sub, .. } => Ok(Node::Repeat { min, max: min, lazy: false, sub }),
        _ => Err(NOT_ATOMIC.to_string()),
    }
}

/// `sub{min,max}+`: as many as there are, each held to its first match, and no fewer afterwards.
fn possessive(min: u32, max: u32, sub: Node) -> Result<Node, String> {
    if sub.nullable() {
        // Python stops such a loop when a round matches nothing, and where that happens depends
        // on the order it tries things in.
        return Err(NOT_ATOMIC.to_string());
    }
    if sub.size() > MAX_HELD {
        return Err(TOO_LARGE_TO_HOLD.to_string());
    }
    let failing = not_ahead(&sub);
    // What `atomic` returns has one way to match at a position, whatever it looks like.
    let held = atomic(sub)?;
    let repeat = |min: u32, max: u32| Node::Repeat { min, max, lazy: false, sub: Box::new(held.clone()) };
    if max == MAXREPEAT {
        return Ok(Node::Cat(vec![repeat(min, MAXREPEAT), failing]));
    }
    if max == 0 {
        return Ok(Node::Empty);
    }
    // Either all of them, or fewer and then no more.
    let mut alternatives = vec![repeat(max, max)];
    if min < max {
        alternatives.push(Node::Cat(vec![repeat(min, max - 1), failing]));
    }
    Ok(Node::Alt(alternatives))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(pattern: &str) -> bool {
        matches!(parse_pattern(pattern), Err(Problem::Python(_)))
    }

    fn unsupported(pattern: &str) -> bool {
        matches!(parse_pattern(pattern), Err(Problem::Unsupported(_) | Problem::Unsure(_)))
    }

    #[test]
    fn what_python_refuses() {
        for pattern in [
            "(", ")", "a)", "(a", "[a", "[]", "[^]", "a**", "a+*", "a{2}{3}", "*", "+a", "?", "^*", "$+", r"\b?", "{1}", "a{3,1}",
            "a{4294967295}", "a{99999999999999999999}", r"\", r"a\", r"\q", r"\x4", r"\u123", r"\U00110000", r"\8", r"\1",
            r"(a)\2", r"(a\1)", r"\400", r"[\400]", r"[\8]", r"[\A]", r"[\B]", r"[\z]", r"[z-a]", r"[\d-a]", r"[a-\d]",
            "(?", "(?P", "(?P<", "(?P<>a)", "(?P<1a>a)", "(?P<a>x)(?P<a>y)", "(?P=a)", "(?P<a>(?P=a))", "(?Px)", "(?<a>x)",
            "(?#", "(?#a", "(?z)", "a(?i)", "(?i", "(?i-)", "(?i-:a)", "(?-:a)", "(?i-i:a)", "(?L)a", "(?au)a", "(?a)(?u)a",
            "(?-a:x)", "(?-u:x)", "(?i:", "(?=a", "(?<=a+)", "(?<=a|bc)", "(?<!a*)", "(?<x)", "(?(1)a)", "(?(a)b)", "(?(0)a)",
            "(a)(?(1)b|c|d)", "(a)(?(2)b)", r"\N", r"\N{", r"\Nx", "(?i)(?m", "a|(?i)b", "(?:(?i)a)",
            "(?<=(a))(?<=\\1)x(?<=(b)\\2)",
        ] {
            assert!(refused(pattern), "{pattern}");
        }
    }

    #[test]
    fn what_python_accepts() {
        for pattern in [
            "", "a", "a|b", "()", "(?:)", "a{", "a{}", "a{,}", "a{,3}", "a{2,}", "a{x}", "a{1,2", "{", "}", "a{1}{", "]", "[]a]",
            "[^]a]", "[]-a]", "[a-]", "[-a]", "[a\\-z]", "[[]", "[a&&b]", r"[\b]", r"[\d\D]", r"[^\d\D]", r"\0", r"\07", r"\012",
            r"\141", r"\x41", r"\u00e9", r"\U0001F600", r"\ud800", r"\é", r"\ ", r"\-", r"\/", r"\Z", r"\z", r"\A", r"a\b",
            "(?i)a", "(?i)(?m)a", "(?#x)(?i)a", "(?imsx)a", "(?a)a", "(?u)a", "(?i:a)", "(?-i:a)", "(?i-s:a)", "(?a:a)", "(?u:a)",
            "(?s-im:a)", "(?P<n>a)", "(?P<é>a)", "(?P<_1>a)", "(?=a)", "(?!a)", "(?<=a)", "(?<!ab)", "(?<=a|b)", "(?<=a{2})",
            "(?!)", "(?=)*", "(?=a)+", "(?=a){2}", "(?!)*", "a*?", "a+?", "a??", "a{1,2}?", "(?:a{2}){3}", "(a)*",
            "(?x) a b # c\n d", "(?x)a{1, 2}", "(?x:a b)c d", "(?<=\\b)a", "(?<=$)a", "(?<=(?=a))", "(?<=a(?!b))",
            "a{0}", "a{4294967294}", "(?>a)", "a*+", "a++", "a?+", "a{1,3}+", "(?>a|ab)c", "(?>a+)", "(?>ab|a)*",
        ] {
            assert!(!refused(pattern), "{pattern}");
        }
    }

    #[test]
    fn what_is_not_evaluated_here() {
        for pattern in [r"(a)\1", "(?P<n>a)(?P=n)", "(a)(?(1)b|c)", "(?P<n>a)(?(n)b)", r"\N{DASH}", "(?>a*b)", "(?:a?)*+", "(?>a*?a)", "(?>(a|b)*c)"] {
            assert!(unsupported(pattern), "{pattern}");
        }
        let nested = "(?>".repeat(6) + &"a|b|c|d|e|f|g|h".repeat(4) + &")|x|y|z".repeat(6);
        assert!(unsupported(&nested), "{nested}");
        // A refusal by Python comes before anything this program cannot do.
        for pattern in [r"(a)\1(", r"(a)\1(?<=b+)", r"(?>a*b)[z-a]", r"(?>a*b)(?<=b+)", r"(?<=a{2000000})(?<=b+)"] {
            assert!(refused(pattern), "{pattern}");
        }
    }

    fn set_of(pattern: &str) -> CharSet {
        match parse_pattern(pattern) {
            Ok(Node::Set(set)) => set,
            other => panic!("{pattern}: {other:?}"),
        }
    }

    fn has(set: &CharSet, text: &str) -> String {
        text.chars().map(|c| if set.contains(c as u32) { '1' } else { '0' }).collect()
    }

    #[test]
    fn classes_as_python_defines_them() {
        assert_eq!(has(&set_of(r"\d"), "5٣a²"), "1100");
        assert_eq!(has(&set_of(r"(?a)\d"), "5٣a²"), "1000");
        assert_eq!(has(&set_of(r"\w"), "a_é한²\u{301}\u{200d}‿-"), "111110000");
        assert_eq!(has(&set_of(r"(?a)\w"), "a_é한²"), "11000");
        assert_eq!(has(&set_of(r"\s"), " \t\n\u{1c}\u{1f}\u{85}\u{a0}\u{3000}\u{200b}a"), "1111111100");
        assert_eq!(has(&set_of(r"(?a)\s"), " \t\n\u{1c}\u{85}\u{a0}"), "111000");
        assert_eq!(has(&set_of("."), "a\n\r\u{2028}"), "1011");
        assert_eq!(has(&set_of("(?s)."), "a\n"), "11");
        assert_eq!(has(&set_of("[^a]"), "ab\n"), "011");
        assert_eq!(has(&set_of(r"[\W\d]"), "a5-_"), "0110");
        assert_eq!(has(&set_of(r"[^\W\d]"), "a5-_"), "1001");
        assert_eq!(set_of(r"[\s\S]"), CharSet::all());
        assert_eq!(parse_pattern(r"[^\s\S]"), Ok(Node::Fail));
        assert_eq!(has(&set_of("[]-a]"), "]^_`ab\\"), "1111100");
        assert_eq!(has(&set_of(r"[\b]"), "\u{8}b"), "10");
        assert_eq!(has(&set_of("a|b|[c-e]"), "abcdef"), "111110");
    }

    #[test]
    fn case_is_ignored_the_way_sre_ignores_it() {
        assert_eq!(has(&set_of("(?i)k"), "kK\u{212a}x"), "1110");
        assert_eq!(has(&set_of("(?i)[k]"), "kK\u{212a}x"), "1110");
        assert_eq!(has(&set_of("(?ai)k"), "kK\u{212a}x"), "1100");
        assert_eq!(has(&set_of("(?i)[a-c]"), "aAbBcCdD"), "11111100");
        assert_eq!(has(&set_of("(?i)[^a-c]"), "aAbBcCdD"), "00000011");
        assert_eq!(has(&set_of("(?i)s"), "sSſ"), "111");
        assert_eq!(has(&set_of("(?i)ß"), "ßẞsS"), "1100");
        assert_eq!(has(&set_of("(?i)İ"), "İiIı"), "1111");
        assert_eq!(has(&set_of("(?i)1"), "1"), "1");
        assert_eq!(has(&set_of("(?i)\u{10400}"), "\u{10400}\u{10428}\u{10401}"), "110");
        assert_eq!(has(&set_of("(?i)[\u{10400}x]"), "\u{10400}\u{10428}\u{10401}xX"), "11011");
        assert_eq!(has(&set_of("(?i)[\u{10400}-\u{10401}]"), "\u{10400}\u{10428}\u{10401}\u{10429}\u{10402}"), "11110");
        assert_eq!(has(&set_of("(?i:a)"), "aA"), "11");
        assert_eq!(parse_pattern("(?i:a)b"), parse_pattern("[aA]b"));
        assert_eq!(parse_pattern("(?i)a(?-i:b)"), parse_pattern("[aA]b"));
    }

    #[test]
    fn the_first_class_as_search_sees_it() {
        // Python's search looks for the Unicode class and then tries the ASCII one.
        assert_eq!(has(&set_of(r"(?a:\W)"), "é-a한"), "0100");
        assert_eq!(has(&set_of(r"(?a:\S)"), "\u{a0}a "), "010");
        assert_eq!(has(&set_of(r"(?a:\D)"), "٣5x"), "001");
        assert_eq!(has(&set_of(r"(?a)(?u:\w)"), "éa_"), "011");
        assert_eq!(has(&set_of(r"((?a:[^\w]))"), "é-"), "01");
        assert_eq!(has(&set_of(r"(?a:\w)"), "éa"), "01");
        // Not the first element, or one that need not match: the class as the group defines it.
        let class = |pattern: &str| match parse_pattern(pattern) {
            Ok(Node::Cat(nodes)) => nodes.into_iter().find_map(|node| match node {
                Node::Set(set) if set.contains('é' as u32) => Some(set),
                _ => None,
            }),
            Ok(Node::Repeat { sub, .. }) => match *sub {
                Node::Set(set) => Some(set),
                _ => None,
            },
            _ => None,
        };
        assert!(class(r"\b(?a:\W)").is_some());
        assert!(class(r"(?a:\W)?").is_some());
        assert!(class(r"(?a:\W)+").is_some());
        assert!(class(r"()(?a:\W)").is_some());
        assert!(class(r"x(?a:\W)").is_some());
    }

    #[test]
    fn structure() {
        let a = || Node::Set(CharSet::single('a' as u32));
        let b = || Node::Set(CharSet::single('b' as u32));
        assert_eq!(parse_pattern("ab"), Ok(Node::Cat(vec![a(), b()])));
        assert_eq!(parse_pattern("(?:a)(b)"), Ok(Node::Cat(vec![a(), b()])));
        assert_eq!(parse_pattern("a{2,5}?"), Ok(Node::Repeat { min: 2, max: 5, lazy: true, sub: Box::new(a()) }));
        assert_eq!(parse_pattern("a*"), Ok(Node::Repeat { min: 0, max: MAXREPEAT, lazy: false, sub: Box::new(a()) }));
        assert_eq!(parse_pattern("(?:ab)+"), Ok(Node::Repeat { min: 1, max: MAXREPEAT, lazy: false, sub: Box::new(Node::Cat(vec![a(), b()])) }));
        assert_eq!(parse_pattern("ab|a"), Ok(Node::Cat(vec![a(), Node::Alt(vec![b(), Node::Empty])])));
        assert_eq!(parse_pattern("^a$"), Ok(Node::Cat(vec![Node::Assert(Assertion::StartText), a(), Node::Assert(Assertion::EndDollar)])));
        assert_eq!(parse_pattern("(?m)^a$"), Ok(Node::Cat(vec![Node::Assert(Assertion::StartLine), a(), Node::Assert(Assertion::EndLine)])));
        assert_eq!(parse_pattern(r"\Aa\Z"), Ok(Node::Cat(vec![Node::Assert(Assertion::StartText), a(), Node::Assert(Assertion::EndText)])));
        assert_eq!(parse_pattern(r"(?a)\b\B"), Ok(Node::Cat(vec![Node::Assert(Assertion::AsciiWord), Node::Assert(Assertion::NotAsciiWord)])));
        assert_eq!(parse_pattern(r"\b(?a:\b)"), Ok(Node::Cat(vec![Node::Assert(Assertion::Word), Node::Assert(Assertion::AsciiWord)])));
        assert_eq!(parse_pattern("(?<=ab)"), Ok(Node::Look { ahead: false, negate: false, width: 2, sub: Box::new(Node::Cat(vec![a(), b()])) }));
        assert_eq!(parse_pattern("(?!)"), Ok(Node::Fail));
        assert_eq!(parse_pattern("(?x) a # b\n b"), Ok(Node::Cat(vec![a(), b()])));
        assert_eq!(parse_pattern("(?x)[ ]"), Ok(Node::Set(CharSet::single(32))));
        assert_eq!(parse_pattern(r"(?x)\ "), Ok(Node::Set(CharSet::single(32))));
        assert_eq!(parse_pattern("a{"), Ok(Node::Cat(vec![a(), Node::Set(CharSet::single('{' as u32))])));
        assert_eq!(parse_pattern("(?>a)"), Ok(a()));
        assert_eq!(parse_pattern("a++"), Ok(Node::Cat(vec![Node::Repeat { min: 1, max: MAXREPEAT, lazy: false, sub: Box::new(a()) }, not_ahead(&a())])));
    }
}
