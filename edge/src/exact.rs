//! Rules, evaluated exactly as `rules.py` evaluates them.
//!
//! `Matcher::matches(view)` is `dynamic_immunity.rules._eval(tree, view)` (and so `Rule.matches`):
//! the same answer for every tree and every view, or `Unportable` with the reason. There is no
//! third answer that stands for "probably": where this program cannot be sure, it says so.
//!
//! When there is no answer:
//!
//! * Python raises. `_eval` has no answer either; the reason starts with `python raises`.
//! * A regular expression uses something that is not evaluated here (see `pyregex`), or the slow
//!   evaluator reached its step limit on this text.
//! * A text is not known: a number beyond 64 bits or a negative zero has to be printed, or a
//!   dict of several keys while serde_json does not keep their order (see `pyrepr`) and the
//!   test is not one whose answer is the same in every order.
//!
//! `and`, `or` and `not` are Python's: left to right, stopping at the first child that decides.
//! A child without an answer does not end the evaluation if a later child decides it anyway
//! (a false child of `all` after one whose answer is merely not known here), but a child that
//! raises does, as it does in Python.
//!
//! `Index` is `rules.RuleIndex`: the rules that can match a view, by the route or tool they name.

use std::borrow::Cow;
use std::collections::HashMap;

use serde_json::{Map, Value};

use crate::pyglob::Glob;
use crate::pyregex::{Problem, Regex, Tier};
use crate::pyrepr::{self, Text, Unordered};

/// Why a tree, or one evaluation of it, has no exact answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unportable(pub String);

/// `_eval` nests two Python frames a level; beyond this depth Python may reach its recursion
/// limit, and this program does not follow it there.
const MAX_DEPTH: usize = 64;

pub struct Matcher {
    root: Node,
    problem: Option<String>,
}

enum Node {
    All(Vec<Node>),
    Any(Vec<Node>),
    Not(Box<Node>),
    Leaf(Box<Leaf>),
    /// `{"all": ""}` and the like: decided when the tree is read.
    Fixed(bool),
    /// Python raises as soon as it gets here.
    Raises(String),
    /// Whether Python answers or raises here is not known.
    Opaque(String),
}

enum Outcome {
    Is(bool),
    Raises(String),
    /// Python answers true or false; which is not known here.
    Unknown(String),
    /// Python answers or raises.
    Opaque(String),
}

struct Leaf {
    path: Vec<String>,
    test: Test,
}

/// `str(expected)`, or why it is not known.
type Wanted = Result<String, String>;

enum Test {
    Exists(bool),
    Eq(Wanted),
    Ne(Wanted),
    Contains(Wanted),
    StartsWith(Wanted),
    EndsWith(Wanted),
    /// `Err`: the expected value cannot be iterated, and Python raises TypeError.
    In(Result<Vec<Wanted>, String>),
    Has(Wanted),
    HasAny(Result<Vec<Wanted>, String>),
    HasAll(Result<Vec<Wanted>, String>),
    Glob(Result<Glob, Outcome>),
    Regex(Result<Regex, Outcome>),
    /// The comparison and `float(expected)`, `None` where that raises TypeError or ValueError.
    Compare(Order, Option<f64>),
    /// An operator `rules.py` does not know: false.
    Other,
}

#[derive(Clone, Copy)]
enum Order {
    Gt,
    Ge,
    Lt,
    Le,
}

impl Matcher {
    /// Read a match tree. Never fails: what is wrong with the tree is found by `portable` and
    /// by `matches`.
    pub fn compile(tree: &Value) -> Matcher {
        let root = compile(tree, 0);
        let problem = root.problem();
        Matcher { root, problem }
    }

    /// `Err` if something in the tree cannot be evaluated exactly whatever the view: Python
    /// raises there, or a test is not evaluated by this program.
    pub fn portable(&self) -> Result<(), Unportable> {
        match &self.problem {
            None => Ok(()),
            Some(why) => Err(Unportable(why.clone())),
        }
    }

    /// `rules._eval(tree, view)`.
    pub fn matches(&self, view: &Value) -> Result<bool, Unportable> {
        self.evaluate(view).0
    }

    /// Report regex resource exhaustion separately from representation differences.
    pub fn checked(&self, view: &Value) -> (Result<bool, Unportable>, bool) {
        let (answer, trace) = self.evaluate(view);
        (answer, trace.limited)
    }

    pub fn matches_traced(&self, view: &Value) -> (Result<bool, Unportable>, Option<Tier>) {
        let (answer, trace) = self.evaluate(view);
        (answer, trace.last)
    }

    fn evaluate(&self, view: &Value) -> (Result<bool, Unportable>, Trace) {
        let mut trace = Trace::default();
        let answer = match self.root.eval(view, &mut trace) {
            Outcome::Is(answer) => Ok(answer),
            Outcome::Raises(why) => Err(Unportable(format!("python raises {why}"))),
            Outcome::Unknown(why) | Outcome::Opaque(why) => Err(Unportable(why)),
        };
        (answer, trace)
    }
}

fn compile(node: &Value, depth: usize) -> Node {
    if depth > MAX_DEPTH {
        return Node::Opaque(format!("conditions nested more than {MAX_DEPTH} deep: Python may reach its recursion limit"));
    }
    let Value::Object(node) = node else {
        return Node::Raises("an exception: a condition is not an object".to_string());
    };
    // The same order as rules.py: a node with "all" is a conjunction whatever else it has.
    for (key, all) in [("all", true), ("any", false)] {
        let Some(children) = node.get(key) else { continue };
        return match children {
            Value::Array(children) => {
                let parts = children.iter().map(|child| compile(child, depth + 1)).collect();
                if all {
                    Node::All(parts)
                } else {
                    Node::Any(parts)
                }
            }
            // Python iterates whatever it is given: nothing in an empty text or dict, ...
            Value::String(text) if text.is_empty() => Node::Fixed(all),
            Value::Object(members) if members.is_empty() => Node::Fixed(all),
            // ... characters and keys, which are no conditions, ...
            Value::String(_) | Value::Object(_) => Node::Raises(format!("an exception: '{key}' holds text, not conditions")),
            // ... and a number, a boolean or null not at all.
            _ => Node::Raises(format!("TypeError: '{key}' is not iterable")),
        };
    }
    if let Some(inner) = node.get("not") {
        return Node::Not(Box::new(compile(inner, depth + 1)));
    }
    leaf(node)
}

fn wanted(expected: &Value) -> Wanted {
    pyrepr::exact_str(expected).map(Cow::into_owned).map_err(|why| why.0.to_string())
}

/// What Python gets when it iterates the expected value and takes `str()` of each element.
fn members(expected: &Value) -> Result<Vec<Wanted>, String> {
    match expected {
        Value::Array(items) => Ok(items.iter().map(wanted).collect()),
        Value::String(text) => Ok(text.chars().map(|c| Ok(c.to_string())).collect()),
        Value::Object(members) => Ok(members.keys().map(|key| Ok(key.clone())).collect()),
        Value::Null => Err("TypeError: 'NoneType' object is not iterable".to_string()),
        Value::Bool(_) => Err("TypeError: 'bool' object is not iterable".to_string()),
        Value::Number(_) => Err("TypeError: a number is not iterable".to_string()),
    }
}

fn leaf(node: &Map<String, Value>) -> Node {
    let path: Vec<String> = match node.get("field") {
        None => return Node::Raises("KeyError: a condition without 'field'".to_string()),
        Some(Value::String(name)) => name.split('.').map(str::to_string).collect(),
        Some(_) => return Node::Raises("AttributeError: 'field' is not text".to_string()),
    };
    let null = Value::Null;
    let expected = node.get("value").unwrap_or(&null);
    let op = match node.get("op") {
        None => "eq",
        Some(Value::String(op)) => op.as_str(),
        // Any other value is an operator rules.py does not know.
        Some(_) => "",
    };
    let test = match op {
        "exists" => Test::Exists(expected.is_null() || pyrepr::truth(expected)),
        "eq" => Test::Eq(wanted(expected)),
        "ne" => Test::Ne(wanted(expected)),
        "contains" => Test::Contains(wanted(expected)),
        "startswith" => Test::StartsWith(wanted(expected)),
        "endswith" => Test::EndsWith(wanted(expected)),
        "in" => Test::In(members(expected)),
        "has" => Test::Has(wanted(expected)),
        "has_any" => Test::HasAny(members(expected)),
        "has_all" => Test::HasAll(members(expected)),
        "glob" => Test::Glob(match wanted(expected) {
            Ok(pattern) => Glob::new(&pattern).map_err(Outcome::Opaque),
            Err(why) => Err(Outcome::Unknown(why)),
        }),
        "regex" => Test::Regex(match wanted(expected) {
            Ok(pattern) => Regex::new(&pattern).map_err(|problem| match problem {
                Problem::Python(why) => Outcome::Raises(format!("re.error: {why} (pattern {pattern:?})")),
                Problem::Unsupported(why) => Outcome::Unknown(format!("the pattern {pattern:?} uses {why}")),
                Problem::Unsure(why) => Outcome::Opaque(format!("the pattern {pattern:?} uses {why}")),
            }),
            // Whether the pattern compiles is not known without its text.
            Err(why) => Err(Outcome::Opaque(why)),
        }),
        "gt" => Test::Compare(Order::Gt, pyrepr::float_of(expected)),
        "ge" => Test::Compare(Order::Ge, pyrepr::float_of(expected)),
        "lt" => Test::Compare(Order::Lt, pyrepr::float_of(expected)),
        "le" => Test::Compare(Order::Le, pyrepr::float_of(expected)),
        _ => Test::Other,
    };
    Node::Leaf(Box::new(Leaf { path, test }))
}

impl Outcome {
    fn copy(&self) -> Outcome {
        match self {
            Outcome::Is(answer) => Outcome::Is(*answer),
            Outcome::Raises(why) => Outcome::Raises(why.clone()),
            Outcome::Unknown(why) => Outcome::Unknown(why.clone()),
            Outcome::Opaque(why) => Outcome::Opaque(why.clone()),
        }
    }

    fn not(self) -> Outcome {
        match self {
            Outcome::Is(answer) => Outcome::Is(!answer),
            other => other,
        }
    }

    fn why(&self) -> Option<String> {
        match self {
            Outcome::Is(_) => None,
            Outcome::Raises(why) => Some(format!("python raises {why}")),
            Outcome::Unknown(why) | Outcome::Opaque(why) => Some(why.clone()),
        }
    }
}

/// `any()` over outcomes that come one after the other, as Python evaluates them: it stops at
/// the first true one and at the first that raises. With `all` set it is `all()`.
fn fold(all: bool, mut outcomes: impl Iterator<Item = Outcome>) -> Outcome {
    let mut unknown: Option<String> = None;
    loop {
        match outcomes.next() {
            None => return unknown.map_or(Outcome::Is(all), Outcome::Unknown),
            // Decided, whatever the ones before it were: each of them either decided the same
            // way or let the evaluation come here.
            Some(Outcome::Is(answer)) if answer != all => return Outcome::Is(answer),
            Some(Outcome::Is(_)) => {}
            Some(Outcome::Unknown(why)) => {
                unknown.get_or_insert(why);
            }
            Some(Outcome::Raises(why)) => {
                return match unknown {
                    // Python got here only if the unknown ones did not decide.
                    Some(unknown) => Outcome::Opaque(unknown),
                    None => Outcome::Raises(why),
                };
            }
            Some(Outcome::Opaque(why)) => return Outcome::Opaque(unknown.unwrap_or(why)),
        }
    }
}

#[derive(Default)]
struct Trace {
    last: Option<Tier>,
    limited: bool,
}

impl Node {
    /// The first thing in the tree that has no exact answer whatever the view.
    fn problem(&self) -> Option<String> {
        match self {
            Node::All(children) | Node::Any(children) => children.iter().find_map(Node::problem),
            Node::Not(inner) => inner.problem(),
            Node::Fixed(_) => None,
            Node::Raises(why) => Some(format!("python raises {why}")),
            Node::Opaque(why) => Some(why.clone()),
            Node::Leaf(leaf) => {
                let text = |wanted: &Wanted| wanted.as_ref().err().cloned();
                let all = |members: &Result<Vec<Wanted>, String>| match members {
                    Err(why) => Some(format!("python raises {why}")),
                    Ok(members) => members.iter().find_map(text),
                };
                match &leaf.test {
                    Test::Eq(w) | Test::Ne(w) | Test::Contains(w) | Test::StartsWith(w) | Test::EndsWith(w) | Test::Has(w) => text(w),
                    Test::In(m) | Test::HasAny(m) | Test::HasAll(m) => all(m),
                    Test::Glob(glob) => glob.as_ref().err().and_then(Outcome::why),
                    Test::Regex(regex) => regex.as_ref().err().and_then(Outcome::why),
                    Test::Exists(_) | Test::Compare(..) | Test::Other => None,
                }
            }
        }
    }

    fn eval(&self, view: &Value, trace: &mut Trace) -> Outcome {
        match self {
            Node::Fixed(answer) => Outcome::Is(*answer),
            Node::Raises(why) => Outcome::Raises(why.clone()),
            Node::Opaque(why) => Outcome::Opaque(why.clone()),
            Node::Not(inner) => inner.eval(view, trace).not(),
            Node::All(children) => fold(true, children.iter().map(|child| child.eval(view, trace))),
            Node::Any(children) => fold(false, children.iter().map(|child| child.eval(view, trace))),
            Node::Leaf(leaf) => leaf.eval(view, trace),
        }
    }
}

/// `rules.lookup`: through dicts only, and a missing part is None, as is a null. Two fields are found beside
/// the view (`events.beside`): `respelled`, and what a JSON body says beyond `args`, which is read as part of it.
fn lookup<'a>(view: &'a Value, path: &[String]) -> Option<Cow<'a, Value>> {
    if let ([only], Value::Object(members)) = (path, view) {
        match only.as_str() {
            "respelled" => return members.get("_respelled").filter(|value| !value.is_null()).map(Cow::Borrowed),
            "args" => {
                if let Some(Value::Array(more)) = members.get("_more").filter(|more| more.as_array().is_some_and(|more| !more.is_empty())) {
                    let plain = members.get("args").and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
                    return Some(Cow::Owned(Value::Array(plain.iter().chain(more).cloned().collect())));
                }
            }
            _ => {}
        }
    }
    let mut current = view;
    for part in path {
        match current {
            Value::Object(members) => current = members.get(part)?,
            _ => return None,
        }
    }
    (!current.is_null()).then_some(Cow::Borrowed(current))
}

/// An actual value as a rule sees it: its text, and for the comparisons its number.
enum Seen<'a> {
    Text(Text<'a>),
    /// It has no certain text.
    Opaque(&'static str),
}

fn seen(value: &Value) -> Seen<'_> {
    match pyrepr::str_of(value) {
        Ok(text) => Seen::Text(text),
        Err(why) => Seen::Opaque(why.0),
    }
}

/// Whether a text is one of the expected ones. `None`: not known.
fn among(text: &Seen<'_>, expected: &[Wanted]) -> Outcome {
    let mut unknown: Option<String> = None;
    for wanted in expected {
        match equals(text, wanted) {
            Outcome::Is(true) => return Outcome::Is(true),
            Outcome::Is(false) => {}
            other => {
                if let Some(why) = other.why() {
                    unknown.get_or_insert(why);
                }
            }
        }
    }
    unknown.map_or(Outcome::Is(false), Outcome::Unknown)
}

fn equals(text: &Seen<'_>, wanted: &Wanted) -> Outcome {
    match (text, wanted) {
        (Seen::Text(Text::Exact(text)), Ok(wanted)) => Outcome::Is(text == wanted),
        // The length of a dict's text is the same in every order.
        (Seen::Text(Text::Unordered(unordered)), Ok(wanted)) if unordered.text.len() != wanted.len() => Outcome::Is(false),
        (Seen::Text(Text::Unordered(_)), Ok(_)) => Outcome::Unknown(pyrepr::UNORDERED.0.to_string()),
        (Seen::Opaque(why), _) => Outcome::Unknown(why.to_string()),
        (_, Err(why)) => Outcome::Unknown(why.clone()),
    }
}

fn contains(unordered: &Unordered, needle: &str) -> Outcome {
    if unordered.has_in_a_run(needle) {
        Outcome::Is(true)
    } else if !unordered.could_span(needle) {
        Outcome::Is(false)
    } else {
        Outcome::Unknown(pyrepr::UNORDERED.0.to_string())
    }
}

/// `text.startswith(prefix)` for a text whose runs can change places; with `ends`, `endswith`.
fn at_edge(unordered: &Unordered, wanted: &str, ends: bool) -> Outcome {
    let fits = |run: &str, wanted: &str| {
        if ends {
            run.ends_with(wanted) || wanted.ends_with(run)
        } else {
            run.starts_with(wanted) || wanted.starts_with(run)
        }
    };
    let edge = if ends { unordered.runs().last() } else { unordered.runs().next() };
    let Some((edge, _, _)) = edge else { return Outcome::Unknown(pyrepr::UNORDERED.0.to_string()) };
    if if ends { edge.ends_with(wanted) } else { edge.starts_with(wanted) } {
        return Outcome::Is(true);
    }
    if !fits(edge, wanted) {
        return Outcome::Is(false);
    }
    // The fixed run is all there; what is left of the wanted text must fit a run that can be next to it.
    let rest = if ends { &wanted[..wanted.len() - edge.len()] } else { &wanted[edge.len()..] };
    let next = unordered.runs().any(|(run, before, after)| if ends { after && fits(run, rest) } else { before && fits(run, rest) });
    if next {
        Outcome::Unknown(pyrepr::UNORDERED.0.to_string())
    } else {
        Outcome::Is(false)
    }
}

fn compare(order: Order, actual: f64, expected: f64) -> bool {
    match order {
        Order::Gt => actual > expected,
        Order::Ge => actual >= expected,
        Order::Lt => actual < expected,
        Order::Le => actual <= expected,
    }
}

impl Leaf {
    fn eval(&self, view: &Value, trace: &mut Trace) -> Outcome {
        let actual = lookup(view, &self.path);
        let actual = actual.as_deref();
        if let Test::Exists(wanted) = &self.test {
            let exists = match actual {
                None => false,
                Some(Value::String(text)) => !text.is_empty(),
                Some(Value::Array(items)) => !items.is_empty(),
                Some(_) => true,
            };
            return Outcome::Is(exists == *wanted);
        }
        let Some(actual) = actual else { return Outcome::Is(false) };
        let Value::Array(items) = actual else {
            return match &self.test {
                // rules.py answers False to the list tests on a value that is not a list.
                Test::Has(_) | Test::HasAny(_) | Test::HasAll(_) | Test::Other => Outcome::Is(false),
                Test::Compare(order, expected) => {
                    // float(actual) first, then float(expected); either failing is False.
                    match (pyrepr::float_of(actual), expected) {
                        (Some(actual), Some(expected)) => Outcome::Is(compare(*order, actual, *expected)),
                        _ => Outcome::Is(false),
                    }
                }
                _ => self.scalar(&seen(actual), trace),
            };
        };
        match &self.test {
            Test::Has(wanted) => fold(false, items.iter().map(|item| equals(&seen(item), wanted))),
            Test::HasAny(Err(why)) | Test::HasAll(Err(why)) => Outcome::Raises(why.clone()),
            Test::HasAny(Ok(expected)) | Test::HasAll(Ok(expected)) => {
                let texts: Vec<Seen<'_>> = items.iter().map(seen).collect();
                let all = matches!(self.test, Test::HasAll(_));
                fold(all, expected.iter().map(|wanted| fold(false, texts.iter().map(|text| equals(text, wanted)))))
            }
            Test::Compare(order, expected) => {
                // Every item was turned into text first: `float` reads "True" as no number.
                fold(false, items.iter().map(|item| {
                    let number = match item {
                        Value::String(text) => pyrepr::float_of_str(text),
                        Value::Number(number) => number.as_f64(),
                        _ => None,
                    };
                    Outcome::Is(matches!((number, expected), (Some(actual), Some(expected)) if compare(*order, actual, *expected)))
                }))
            }
            Test::Other => Outcome::Is(false),
            _ => fold(false, items.iter().map(|item| self.scalar(&seen(item), trace))),
        }
    }

    /// One of the tests on text, on one text.
    fn scalar(&self, text: &Seen<'_>, trace: &mut Trace) -> Outcome {
        let unordered = || Outcome::Unknown(pyrepr::UNORDERED.0.to_string());
        match &self.test {
            Test::Eq(wanted) => equals(text, wanted),
            Test::Ne(wanted) => equals(text, wanted).not(),
            Test::In(Err(why)) => Outcome::Raises(why.clone()),
            Test::In(Ok(expected)) => among(text, expected),
            Test::Glob(Err(problem)) | Test::Regex(Err(problem)) => problem.copy(),
            Test::Contains(Err(why)) | Test::StartsWith(Err(why)) | Test::EndsWith(Err(why)) => Outcome::Unknown(why.clone()),
            _ => match text {
                Seen::Opaque(why) => Outcome::Unknown(why.to_string()),
                Seen::Text(Text::Exact(text)) => match &self.test {
                    Test::Contains(Ok(wanted)) => Outcome::Is(text.contains(wanted.as_str())),
                    Test::StartsWith(Ok(wanted)) => Outcome::Is(text.starts_with(wanted.as_str())),
                    Test::EndsWith(Ok(wanted)) => Outcome::Is(text.ends_with(wanted.as_str())),
                    Test::Glob(Ok(glob)) => Outcome::Is(glob.is_match(text)),
                    Test::Regex(Ok(regex)) => {
                        let (answer, tier) = regex.search(text);
                        trace.last = Some(tier);
                        trace.limited |= answer.is_err();
                        match answer {
                            Ok(answer) => Outcome::Is(answer),
                            Err(why) => Outcome::Unknown(why),
                        }
                    }
                    _ => Outcome::Is(false),
                },
                Seen::Text(Text::Unordered(text)) => match &self.test {
                    Test::Contains(Ok(wanted)) => contains(text, wanted),
                    Test::StartsWith(Ok(wanted)) => at_edge(text, wanted, false),
                    Test::EndsWith(Ok(wanted)) => at_edge(text, wanted, true),
                    // A pattern that is plain text is found where the text is.
                    Test::Regex(Ok(regex)) => regex.literal().map_or_else(unordered, |literal| contains(text, &literal)),
                    Test::Glob(Ok(_)) => unordered(),
                    _ => Outcome::Is(false),
                },
            },
        }
    }
}

// ── the rules that can match ──────────────────────────────────────────────────────────────────

const INDEX_OPS: [&str; 5] = ["eq", "in", "has", "has_any", "has_all"];
/// The more specific fields first: a rule that pins both the route and the method is kept by its route.
const INDEX_FIELDS: [&str; 11] =
    ["route", "path_template", "path_clean", "path", "mcp_tool", "tool", "signal", "mcp_server", "source", "host", "method"];

/// `rules.index_key`: a field and the values one of which a view must have there for the tree
/// to match. `None`: there is none, or its text is not known, and the rule is tried always.
fn index_key(tree: &Value) -> Option<(&str, Vec<String>)> {
    let Value::Object(top) = tree else { return None };
    if top.contains_key("any") || top.contains_key("not") {
        return None;
    }
    let single = [tree];
    let tests: Vec<&Value> = match top.get("all") {
        Some(Value::Array(tests)) => tests.iter().collect(),
        Some(_) => return None,
        None => single.to_vec(),
    };
    let mut found: Vec<(&str, &str, &Value)> = Vec::new();
    let null = &Value::Null;
    for node in tests {
        let Value::Object(node) = node else { continue };
        if node.contains_key("all") || node.contains_key("any") || node.contains_key("not") {
            continue;
        }
        let Some(Value::String(name)) = node.get("field") else { continue };
        let op = match node.get("op") {
            None => "eq",
            Some(Value::String(op)) if INDEX_OPS.contains(&op.as_str()) => op.as_str(),
            Some(_) => continue,
        };
        if found.iter().any(|(known, _, _)| known == name) {
            continue;
        }
        let value = node.get("value").unwrap_or(null);
        if matches!(op, "eq" | "has") || matches!(value, Value::Array(items) if !items.is_empty()) {
            found.push((name.as_str(), op, value));
        }
    }
    let by_rank = INDEX_FIELDS.iter().find_map(|field| found.iter().find(|(name, _, _)| name == field));
    let (name, op, value) = *by_rank.or_else(|| found.iter().min_by_key(|(name, _, _)| *name))?;
    let text = |value: &Value| pyrepr::exact_str(value).ok().map(Cow::into_owned);
    let values = match (op, value) {
        ("eq" | "has", value) => vec![text(value)?],
        // Every value of `has_all` must be there, so the first of them is enough to look under.
        ("has_all", Value::Array(items)) => vec![text(items.first()?)?],
        (_, Value::Array(items)) => items.iter().map(text).collect::<Option<Vec<String>>>()?,
        _ => return None,
    };
    Some((name, values))
}

/// `rules.RuleIndex`: the rules of one surface, arranged so that `candidates` returns few of them.
pub struct Index {
    always: Vec<usize>,
    keyed: Keyed,
}

/// For each field that some rule is kept under: its path, and the rules by value.
type Keyed = Vec<(Vec<String>, HashMap<String, Vec<usize>>)>;

impl Index {
    pub fn new(trees: &[&Value]) -> Index {
        let mut always = Vec::new();
        let mut names: Vec<&str> = Vec::new();
        let mut keyed: Keyed = Vec::new();
        for (position, tree) in trees.iter().enumerate() {
            let Some((name, values)) = index_key(tree) else {
                always.push(position);
                continue;
            };
            let at = names.iter().position(|known| *known == name).unwrap_or_else(|| {
                names.push(name);
                keyed.push((name.split('.').map(str::to_string).collect(), HashMap::new()));
                names.len() - 1
            });
            for value in values {
                let positions = keyed[at].1.entry(value).or_default();
                if positions.last() != Some(&position) {
                    positions.push(position);
                }
            }
        }
        Index { always, keyed }
    }

    /// The positions of the rules that can match the view, ascending. It may name a rule that
    /// does not match; it never leaves out one that does.
    pub fn candidates(&self, view: &Value) -> Vec<usize> {
        let mut hits: Vec<usize> = Vec::new();
        for (path, table) in &self.keyed {
            let Some(actual) = lookup(view, path) else { continue };
            let mut look = |value: &Value| match value {
                Value::String(text) => hits.extend(table.get(text.as_str()).into_iter().flatten()),
                value => match pyrepr::exact_str(value) {
                    Ok(text) => hits.extend(table.get(text.as_ref()).into_iter().flatten()),
                    // Its text is not known: any of the rules kept under this field could be meant.
                    Err(_) => hits.extend(table.values().flatten()),
                },
            };
            match actual.as_ref() {
                Value::Array(items) => items.iter().for_each(&mut look),
                value => look(value),
            }
        }
        if hits.is_empty() {
            return self.always.clone();
        }
        hits.extend_from_slice(&self.always);
        hits.sort_unstable();
        hits.dedup();
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn eval(tree: Value, view: &Value) -> Result<bool, String> {
        Matcher::compile(&tree).matches(view).map_err(|why| why.0)
    }

    #[test]
    fn a_limit_is_distinct_from_a_normal_negative_match() {
        let matcher = Matcher::compile(&json!({"field": "sample", "op": "regex", "value": "(?!.*b)a"}));
        assert_eq!(matcher.checked(&json!({"sample": "ordinary b"})), (Ok(false), false));
        let (answer, limited) = matcher.checked(&json!({"sample": format!("{}ab", "ca".repeat(50_000))}));
        assert!(answer.is_err() && limited);
    }

    fn view() -> Value {
        json!({
            "method": "GET", "path": "/shop/42", "route": "/shop/{n}", "target": "/shop/42?tab=reviews&n=7", "query": "tab=reviews&n=7",
            "args": ["tab=reviews", "n=7"], "param_names": ["tab", "n"], "ua": "mozilla/5.0 (x11)", "body": "", "length": 0,
            "has_null": false, "headers": {"user-agent": "sqlmap/1.8"}, "ratio": 0.5, "labels": [], "nothing": null,
            "mixed": [1, 2.5, true, null, "x", ["y"], {"k": "v"}], "nested": {"a": {"b": "c"}},
        })
    }

    #[test]
    fn shared_by_threads() {
        fn shared<T: Send + Sync>() {}
        shared::<Matcher>();
        shared::<Index>();
    }

    #[test]
    fn many_threads_one_matcher() {
        // The automata are built on first use and the framed form of a text is kept per thread.
        let tree = json!({"any": [
            {"field": "target", "op": "regex", "value": r"\bunion\s+select\b"},
            {"field": "target", "op": "regex", "value": r"page=(?!1\b)\d+"},
            {"field": "body", "op": "regex", "value": r"^\w+$"},
            {"field": "args", "op": "glob", "value": "tab=*"},
        ]});
        let matcher = std::sync::Arc::new(Matcher::compile(&tree));
        let views: Vec<(Value, bool)> = vec![
            (json!({"target": "/q?a=1 union select 2", "body": ""}), true),
            (json!({"target": "/검색?q=한글 union  select", "body": "x y"}), true),
            (json!({"target": "/검색?q=한글union select", "body": "x y"}), false),
            (json!({"target": "/a?page=12", "body": "-"}), true),
            (json!({"target": "/a?page=1", "body": "-", "args": ["a=1"]}), false),
            (json!({"target": "/", "body": "한글\n"}), true),
            (json!({"target": "/", "body": "한 글", "args": ["x", "tab=1"]}), true),
        ];
        let workers: Vec<_> = (0..8)
            .map(|worker| {
                let (matcher, views) = (matcher.clone(), views.clone());
                std::thread::spawn(move || {
                    for round in 0..400 {
                        let (view, expected) = &views[(round + worker) % views.len()];
                        assert_eq!(matcher.matches(view), Ok(*expected), "{view}");
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
    }

    #[test]
    fn leaves() {
        let view = view();
        for (tree, expected) in [
            (json!({"field": "method", "value": "GET"}), true),
            (json!({"field": "method", "op": "eq", "value": "get"}), false),
            (json!({"field": "method", "op": "ne", "value": "POST"}), true),
            (json!({"field": "method"}), false),
            (json!({"field": "method", "op": null, "value": "GET"}), false),
            (json!({"field": "method", "op": 5, "value": "GET"}), false),
            (json!({"field": "method", "op": "like", "value": "GET"}), false),
            (json!({"field": "method", "op": "in", "value": ["TRACE", "GET"]}), true),
            (json!({"field": "method", "op": "in", "value": "GET"}), false),
            (json!({"field": "method", "op": "in", "value": "xGx"}), false),
            (json!({"field": "has_null", "op": "in", "value": {"False": 1}}), true),
            (json!({"field": "target", "op": "contains", "value": "tab=rev"}), true),
            (json!({"field": "target", "op": "contains", "value": ""}), true),
            (json!({"field": "target", "op": "startswith", "value": "/shop"}), true),
            (json!({"field": "target", "op": "endswith", "value": "n=7"}), true),
            (json!({"field": "target", "op": "glob", "value": "/shop/*?tab=*"}), true),
            (json!({"field": "target", "op": "glob", "value": "/shop/[0-9]"}), false),
            (json!({"field": "target", "op": "regex", "value": r"tab=\w+&n=\d$"}), true),
            (json!({"field": "has_null", "value": "False"}), true),
            (json!({"field": "has_null", "value": false}), true),
            (json!({"field": "length", "value": "0"}), true),
            (json!({"field": "length", "value": 0}), true),
            (json!({"field": "ratio", "value": "0.5"}), true),
            (json!({"field": "ratio", "value": 0.5}), true),
            (json!({"field": "ratio", "op": "gt", "value": "0.25"}), true),
            (json!({"field": "ratio", "op": "le", "value": 0.5}), true),
            (json!({"field": "length", "op": "lt", "value": true}), true),
            (json!({"field": "has_null", "op": "ge", "value": 0}), true),
            (json!({"field": "method", "op": "gt", "value": 0}), false),
            (json!({"field": "length", "op": "gt", "value": null}), false),
            (json!({"field": "length", "op": "ge", "value": " 0_0 "}), true),
            (json!({"field": "headers", "op": "gt", "value": 0}), false),
            (json!({"field": "body", "value": ""}), true),
            (json!({"field": "nothing", "value": "None"}), false),
            (json!({"field": "missing", "op": "ne", "value": "x"}), false),
            (json!({"field": "headers.user-agent", "op": "contains", "value": "sqlmap"}), true),
            (json!({"field": "headers", "op": "contains", "value": "sqlmap"}), true),
            (json!({"field": "headers", "value": "{'user-agent': 'sqlmap/1.8'}"}), true),
            (json!({"field": "headers", "op": "regex", "value": r"^\{'user-agent': '\w+/[\d.]+'\}$"}), true),
            (json!({"field": "nested.a.b", "value": "c"}), true),
            (json!({"field": "nested.a.b.c", "value": "c"}), false),
            (json!({"field": "method.x", "op": "exists", "value": false}), true),
            (json!({"field": "nested.a", "value": "{'b': 'c'}"}), true),
            (json!({"field": "method", "op": "has", "value": "GET"}), false),
            (json!({"field": "method", "op": "has_any", "value": null}), false),
        ] {
            assert_eq!(eval(tree.clone(), &view), Ok(expected), "{tree}");
        }
    }

    #[test]
    fn exists() {
        let view = view();
        for (field, expected) in [
            ("method", true), ("body", false), ("labels", false), ("nothing", false), ("missing", false), ("length", true),
            ("has_null", true), ("args", true), ("headers", true), ("headers.x", false), ("nested.a.b", true),
        ] {
            assert_eq!(eval(json!({"field": field, "op": "exists"}), &view), Ok(expected), "{field}");
            assert_eq!(eval(json!({"field": field, "op": "exists", "value": null}), &view), Ok(expected), "{field}");
            for falsy in [json!(false), json!(0), json!(0.0), json!(""), json!([]), json!({})] {
                assert_eq!(eval(json!({"field": field, "op": "exists", "value": falsy}), &view), Ok(!expected), "{field}");
            }
            for truthy in [json!(true), json!(1), json!("0"), json!([0]), json!(1e30)] {
                assert_eq!(eval(json!({"field": field, "op": "exists", "value": truthy}), &view), Ok(expected), "{field}");
            }
        }
        assert_eq!(eval(json!({"field": "method", "op": "exists"}), &json!("not a dict")), Ok(false));
    }

    #[test]
    fn lists() {
        let view = view();
        for (tree, expected) in [
            (json!({"field": "args", "op": "has", "value": "n=7"}), true),
            (json!({"field": "args", "op": "has", "value": "n=8"}), false),
            (json!({"field": "args", "op": "has_any", "value": ["x", "n=7"]}), true),
            (json!({"field": "args", "op": "has_any", "value": []}), false),
            (json!({"field": "args", "op": "has_all", "value": ["tab=reviews", "n=7"]}), true),
            (json!({"field": "args", "op": "has_all", "value": ["tab=reviews", "n=8"]}), false),
            (json!({"field": "args", "op": "has_all", "value": []}), true),
            (json!({"field": "param_names", "op": "has_any", "value": "xnx"}), true),
            (json!({"field": "param_names", "op": "has_all", "value": {"tab": 1, "n": 2}}), true),
            (json!({"field": "args", "value": "n=7"}), true),
            (json!({"field": "args", "op": "ne", "value": "n=7"}), true),
            (json!({"field": "labels", "op": "ne", "value": "n=7"}), false),
            (json!({"field": "args", "op": "contains", "value": "review"}), true),
            (json!({"field": "args", "op": "regex", "value": r"^n=\d$"}), true),
            (json!({"field": "args", "op": "glob", "value": "tab=*"}), true),
            (json!({"field": "args", "op": "in", "value": ["n=1", "n=7"]}), true),
            (json!({"field": "labels", "op": "in", "value": null}), false),
            (json!({"field": "labels", "op": "regex", "value": "("}), false),
            (json!({"field": "mixed", "op": "has", "value": 1}), true),
            (json!({"field": "mixed", "op": "has", "value": "2.5"}), true),
            (json!({"field": "mixed", "op": "has", "value": true}), true),
            (json!({"field": "mixed", "op": "has", "value": null}), true),
            (json!({"field": "mixed", "op": "has", "value": "['y']"}), true),
            (json!({"field": "mixed", "op": "has", "value": {"k": "v"}}), true),
            (json!({"field": "mixed", "op": "has_all", "value": ["None", "True", "{'k': 'v'}"]}), true),
            (json!({"field": "mixed", "op": "gt", "value": 2}), true),
            (json!({"field": "mixed", "op": "gt", "value": 2.5}), false),
            // True is the text "True" in a list, and no number.
            (json!({"field": "mixed", "op": "le", "value": 0}), false),
            (json!({"field": "mixed", "op": "le", "value": 1}), true),
            (json!({"field": "mixed", "op": "like", "value": 1}), false),
        ] {
            assert_eq!(eval(tree.clone(), &view), Ok(expected), "{tree}");
        }
    }

    #[test]
    fn where_python_raises() {
        let view = view();
        for tree in [
            json!(5), json!(null), json!("all"), json!(["all"]), json!([]), json!({}), json!({"op": "eq", "value": 1}),
            json!({"field": 5}), json!({"field": null}), json!({"field": ["method"]}), json!({"all": 5}), json!({"any": null}),
            json!({"all": "x"}), json!({"any": {"field": "method"}}), json!({"not": 3}), json!({"all": [3]}),
            json!({"field": "method", "op": "in", "value": 5}), json!({"field": "method", "op": "in", "value": null}),
            json!({"field": "args", "op": "has_any", "value": 5}), json!({"field": "labels", "op": "has_all", "value": true}),
            json!({"field": "method", "op": "regex", "value": "("}), json!({"field": "args", "op": "regex", "value": "a**"}),
            json!({"all": [{"field": "method", "value": "GET"}, {"field": "method", "op": "regex", "value": "["}]}),
            json!({"any": [{"field": "method", "value": "POST"}, 7]}),
        ] {
            let answer = eval(tree.clone(), &view);
            assert!(answer.as_ref().is_err_and(|why| why.starts_with("python raises ")), "{tree}: {answer:?}");
            assert!(Matcher::compile(&tree).portable().is_err(), "{tree}");
        }
        // Python does not get to the part that raises.
        for (tree, expected) in [
            (json!({"all": [{"field": "method", "value": "POST"}, 7]}), false),
            (json!({"any": [{"field": "method", "value": "GET"}, {"field": 5}]}), true),
            (json!({"field": "missing", "op": "regex", "value": "("}), false),
            (json!({"field": "labels", "op": "in", "value": 5}), false),
            (json!({"field": "method", "op": "has_all", "value": 5}), false),
            (json!({"all": ""}), true), (json!({"any": ""}), false), (json!({"all": {}}), true), (json!({"any": {}}), false),
            (json!({"all": [], "any": [3], "field": 7}), true), (json!({"any": [], "not": 3}), false),
            (json!({"not": {"all": []}}), false),
        ] {
            assert_eq!(eval(tree.clone(), &view), Ok(expected), "{tree}");
        }
    }

    #[test]
    fn what_is_not_known_does_not_decide() {
        let view = view();
        let unknown = json!({"field": "target", "op": "regex", "value": r"(\w)\1"});
        let yes = json!({"field": "method", "value": "GET"});
        let no = json!({"field": "method", "value": "POST"});
        let raises = json!({"field": "method", "op": "regex", "value": "("});
        assert!(Matcher::compile(&unknown).portable().is_err_and(|why| why.0.contains("backreference")));
        assert!(eval(unknown.clone(), &view).is_err_and(|why| why.contains("backreference")));
        assert_eq!(eval(json!({"all": [unknown, no]}), &view), Ok(false));
        assert_eq!(eval(json!({"any": [unknown, yes]}), &view), Ok(true));
        assert!(eval(json!({"all": [unknown, yes]}), &view).is_err());
        assert!(eval(json!({"any": [unknown, no]}), &view).is_err());
        assert!(eval(json!({"not": unknown}), &view).is_err());
        // What raises decides, unless something before it is not known.
        assert!(eval(json!({"all": [raises, no]}), &view).is_err_and(|why| why.starts_with("python raises")));
        assert!(eval(json!({"all": [unknown, raises, no]}), &view).is_err_and(|why| why.contains("backreference")));
        assert_eq!(eval(json!({"all": [no, unknown, raises]}), &view), Ok(false));
        // Not reached: no answer is needed.
        assert_eq!(eval(json!({"field": "missing", "op": "regex", "value": r"(\w)\1"}), &view), Ok(false));
        let deep = (0..70).fold(yes.clone(), |inner, _| json!({"not": inner}));
        assert!(eval(deep, &view).is_err_and(|why| why.contains("nested")));
        let shallow = (0..60).fold(yes, |inner, _| json!({"not": inner}));
        assert_eq!(eval(shallow, &view), Ok(true));
    }

    #[test]
    fn numbers_without_a_certain_text() {
        let view = json!({"big": 1e30, "zero": -0.0, "list": [1e30, "x"], "ok": 1e18});
        assert!(eval(json!({"field": "big", "value": "1e+30"}), &view).is_err());
        assert!(eval(json!({"field": "zero", "value": "-0.0"}), &view).is_err());
        assert!(eval(json!({"field": "zero", "op": "contains", "value": "0"}), &view).is_err());
        assert_eq!(eval(json!({"field": "ok", "value": "1e+18"}), &view), Ok(true));
        assert_eq!(eval(json!({"field": "big", "op": "gt", "value": 1e29}), &view), Ok(true));
        assert_eq!(eval(json!({"field": "zero", "op": "ge", "value": 0}), &view), Ok(true));
        assert_eq!(eval(json!({"field": "big", "op": "exists"}), &view), Ok(true));
        assert_eq!(eval(json!({"field": "list", "op": "has", "value": "x"}), &view), Ok(true));
        assert!(eval(json!({"field": "list", "op": "has", "value": "y"}), &view).is_err());
        assert_eq!(eval(json!({"field": "list", "op": "gt", "value": 5}), &view), Ok(true));
        assert!(eval(json!({"field": "ok", "value": 1e30}), &view).is_err());
        assert!(Matcher::compile(&json!({"field": "ok", "value": 1e30})).portable().is_err());
        assert!(Matcher::compile(&json!({"field": "ok", "op": "in", "value": [1, -0.0]})).portable().is_err());
        assert_eq!(eval(json!({"field": "ok", "op": "in", "value": ["1e+18", -0.0]}), &view), Ok(true));
    }

    #[test]
    fn a_dict_of_several_keys() {
        let view = json!({"headers": {"user-agent": "sqlmap/1.8", "accept": "*/*", "host": "shop.example"}});
        let on = |op: &str, value: &str| eval(json!({"field": "headers", "op": op, "value": value}), &view);
        if pyrepr::keeps_order() {
            assert_eq!(on("eq", "{'user-agent': 'sqlmap/1.8', 'accept': '*/*', 'host': 'shop.example'}"), Ok(true));
            assert_eq!(on("contains", "'*/*', 'host'"), Ok(true));
            return;
        }
        // What is the same in every order has an answer.
        assert_eq!(on("contains", "sqlmap"), Ok(true));
        assert_eq!(on("contains", "'user-agent': 'sqlmap/1.8'"), Ok(true));
        assert_eq!(on("contains", "nikto"), Ok(false));
        assert_eq!(on("contains", ", "), Ok(true));
        assert_eq!(on("contains", "{"), Ok(true));
        assert_eq!(on("regex", "sqlmap"), Ok(true));
        assert_eq!(on("regex", "nikto"), Ok(false));
        assert_eq!(on("eq", "short"), Ok(false));
        assert_eq!(on("ne", "short"), Ok(true));
        assert_eq!(on("startswith", "{"), Ok(true));
        assert_eq!(on("startswith", "x"), Ok(false));
        assert_eq!(on("startswith", "{'nothing"), Ok(false));
        assert_eq!(on("endswith", "}"), Ok(true));
        assert_eq!(on("endswith", "'nothing'}"), Ok(false));
        assert_eq!(on("gt", "1"), Ok(false));
        assert_eq!(on("exists", "1"), Ok(true));
        // What depends on the order has none.
        assert!(on("contains", "'*/*', 'host'").is_err_and(|why| why.contains("preserve_order")));
        assert!(on("contains", "{'accept'").is_err());
        assert!(on("startswith", "{'host'").is_err());
        assert!(on("endswith", "'*/*'}").is_err());
        assert!(on("eq", "{'user-agent': 'sqlmap/1.8', 'accept': '*/*', 'host': 'shop.example'}").is_err());
        assert!(on("regex", "^.*sqlmap").is_err());
        assert!(on("glob", "*sqlmap*").is_err());
        // In a rule's own value too.
        let tree = json!({"field": "x", "value": {"b": 1, "a": 2}});
        assert!(Matcher::compile(&tree).portable().is_err());
        assert_eq!(eval(tree, &view), Ok(false));
    }

    fn candidates(trees: &[Value], view: &Value) -> Vec<usize> {
        let trees: Vec<&Value> = trees.iter().collect();
        Index::new(&trees).candidates(view)
    }

    #[test]
    fn index() {
        let trees = [
            json!({"all": [{"field": "route", "value": "/shop/{n}"}, {"field": "method", "value": "POST"}]}),
            json!({"field": "target", "op": "contains", "value": "x"}),
            json!({"all": [{"field": "method", "op": "in", "value": ["GET", "HEAD", "GET"]}, {"field": "zzz", "value": 1}]}),
            json!({"field": "args", "op": "has_all", "value": ["n=7", "nothing"]}),
            json!({"field": "args", "op": "has_any", "value": ["a=1", "tab=reviews"]}),
            json!({"any": [{"field": "route", "value": "/shop/{n}"}]}),
            json!({"field": "route", "value": "/other"}),
            json!({"field": "length", "value": 0}),
            json!({"all": [{"field": "b", "value": 1}, {"field": "a", "value": 2}]}),
            json!({"field": "method", "op": "in", "value": []}),
            json!({"field": "route", "op": "ne", "value": "/shop/{n}"}),
            json!({"not": {"field": "route", "value": "/x"}}),
            json!("nonsense"),
            json!({"all": "x"}),
            json!({"field": "headers.user-agent", "value": "sqlmap/1.8"}),
        ];
        assert_eq!(candidates(&trees, &view()), vec![0, 1, 2, 3, 4, 5, 7, 9, 10, 11, 12, 13, 14]);
        assert_eq!(candidates(&trees, &json!({"route": "/other", "a": 2, "method": ["HEAD"]})), vec![1, 2, 5, 6, 8, 9, 10, 11, 12, 13]);
        assert_eq!(candidates(&trees, &json!({})), vec![1, 5, 9, 10, 11, 12, 13]);
        assert_eq!(candidates(&trees, &json!(null)), vec![1, 5, 9, 10, 11, 12, 13]);
        assert_eq!(candidates(&[], &view()), Vec::<usize>::new());
        // A value without a certain text: every rule kept under that field.
        assert_eq!(candidates(&trees, &json!({"route": 1e30})), vec![0, 1, 5, 6, 9, 10, 11, 12, 13]);
        // A rule whose own value has none is tried always.
        assert_eq!(candidates(&[json!({"field": "route", "value": -0.0})], &json!({})), vec![0]);
    }
}
