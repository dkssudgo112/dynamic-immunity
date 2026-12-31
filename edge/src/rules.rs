//! Rules, evaluated as `rules.py` evaluates them, with a third answer.
//!
//! The edge never acts on a rule. It only has to know whether the engine could find one that
//! matches, so a test it cannot be sure about is *unknown*, and a rule that is true or unknown
//! sends the request to the engine.

use regex::Regex;
use serde_json::{Map, Value};

use crate::plain::{is_pass_through, View};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tri {
    False,
    True,
    Unknown,
}

impl Tri {
    fn of(value: bool) -> Tri {
        if value {
            Tri::True
        } else {
            Tri::False
        }
    }

    fn not(self) -> Tri {
        match self {
            Tri::False => Tri::True,
            Tri::True => Tri::False,
            Tri::Unknown => Tri::Unknown,
        }
    }
}

pub struct Rule {
    pub id: String,
    node: Node,
    /// Some test in the rule can never be evaluated here. Reported, so that an operator can see
    /// which rules cost the edge its use.
    pub has_unknown_test: bool,
}

impl Rule {
    pub fn compile(id: &str, matcher: Option<&Value>, secret_headers: &[String]) -> Rule {
        let node = compile(matcher, secret_headers, 0);
        let has_unknown_test = node.has_unknown();
        Rule { id: id.to_string(), node, has_unknown_test }
    }

    pub fn eval(&self, view: &View) -> Tri {
        self.node.eval(view)
    }
}

enum Node {
    All(Vec<Node>),
    Any(Vec<Node>),
    Not(Box<Node>),
    Leaf(Field, Test),
    /// Settled when the policy was read: a test on a field no request has, a comparison with the
    /// length of a body that is never there, or a test that cannot be evaluated at all.
    Fixed(Tri),
}

const UNKNOWN: Node = Node::Fixed(Tri::Unknown);
// serde_json gives up at 128 levels; this only keeps the recursion below honest by itself.
const MAX_DEPTH: usize = 64;

#[derive(Clone, Copy, PartialEq)]
enum Scalar {
    Method,
    Path,
    PathTemplate,
    Route,
    Query,
    Target,
    Ua,
    Host,
    ContentType,
    Ip,
    /// The check request carries no body.
    Body,
    Length,
    HasNull,
}

enum Field {
    Scalar(Scalar),
    ParamNames,
    Args,
    /// A request header, by its name in lower case.
    Header(String),
}

enum Actual<'a> {
    Absent,
    Text(&'a str),
    List(&'a [String]),
}

impl Field {
    fn of<'a>(&'a self, view: &'a View) -> Actual<'a> {
        match self {
            Field::Scalar(which) => Actual::Text(match which {
                Scalar::Method => &view.method,
                Scalar::Path => &view.path,
                Scalar::PathTemplate => &view.path_template,
                Scalar::Route => &view.route,
                Scalar::Query => &view.query,
                Scalar::Target => &view.target,
                Scalar::Ua => &view.ua,
                Scalar::Host => view.host,
                Scalar::ContentType => view.content_type.as_str(),
                Scalar::Ip => view.ip,
                // What Python's str() makes of the engine's values: "", 0 and False.
                Scalar::Body => "",
                Scalar::Length => "0",
                Scalar::HasNull => "False",
            }),
            Field::ParamNames => Actual::List(&view.param_names),
            Field::Args => Actual::List(&view.seen_args),
            Field::Header(name) => view.header(name).map_or(Actual::Absent, Actual::Text),
        }
    }
}

enum Test {
    Exists(bool),
    Eq(String),
    Ne(String),
    /// The values, and whether one of them could not be written the way Python's str() writes it.
    In(Vec<String>, bool),
    Contains(String),
    StartsWith(String),
    EndsWith(String),
    /// The pattern, and whether it contains `\B`.
    Regex(Regex, bool),
    Has(String),
    HasAny(Vec<String>, bool),
    HasAll(Vec<String>, bool),
}

impl Node {
    fn has_unknown(&self) -> bool {
        match self {
            Node::All(children) | Node::Any(children) => children.iter().any(Node::has_unknown),
            Node::Not(inner) => inner.has_unknown(),
            Node::Leaf(..) => false,
            Node::Fixed(answer) => *answer == Tri::Unknown,
        }
    }

    fn eval(&self, view: &View) -> Tri {
        match self {
            Node::Fixed(answer) => *answer,
            Node::Not(inner) => inner.eval(view).not(),
            Node::All(children) => {
                let mut answer = Tri::True;
                for child in children {
                    match child.eval(view) {
                        Tri::False => return Tri::False,
                        Tri::Unknown => answer = Tri::Unknown,
                        Tri::True => {}
                    }
                }
                answer
            }
            Node::Any(children) => {
                let mut answer = Tri::False;
                for child in children {
                    match child.eval(view) {
                        Tri::True => return Tri::True,
                        Tri::Unknown => answer = Tri::Unknown,
                        Tri::False => {}
                    }
                }
                answer
            }
            Node::Leaf(field, test) => match field.of(view) {
                Actual::Absent => match test {
                    Test::Exists(wanted) => Tri::of(!*wanted),
                    _ => Tri::False,
                },
                Actual::Text(text) => match test {
                    Test::Exists(wanted) => Tri::of(text.is_empty() != *wanted),
                    _ => test.on_text(text),
                },
                Actual::List(items) => test.on_list(items),
            },
        }
    }
}

impl Test {
    fn on_text(&self, text: &str) -> Tri {
        match self {
            Test::Eq(expected) => Tri::of(text == expected),
            Test::Ne(expected) => Tri::of(text != expected),
            Test::In(values, uncertain) => among(values.iter().any(|v| v == text), *uncertain),
            Test::Contains(expected) => Tri::of(text.contains(expected.as_str())),
            Test::StartsWith(expected) => Tri::of(text.starts_with(expected.as_str())),
            Test::EndsWith(expected) => Tri::of(text.ends_with(expected.as_str())),
            Test::Regex(regex, not_boundary) => {
                // Python before 3.14 does not find `\B` in an empty text; this engine and Python
                // from 3.14 on do.
                if *not_boundary && text.is_empty() {
                    Tri::Unknown
                } else {
                    Tri::of(regex.is_match(text))
                }
            }
            // rules.py answers False to the list tests on a value that is not a list. (They are
            // settled when the rule is compiled, and `exists` by the caller; neither gets here.)
            Test::Has(_) | Test::HasAny(..) | Test::HasAll(..) | Test::Exists(_) => Tri::False,
        }
    }

    fn on_list(&self, items: &[String]) -> Tri {
        match self {
            Test::Exists(wanted) => Tri::of(items.is_empty() != *wanted),
            Test::Has(expected) => Tri::of(items.contains(expected)),
            Test::HasAny(values, uncertain) => among(values.iter().any(|v| items.contains(v)), *uncertain),
            Test::HasAll(values, uncertain) => {
                if !values.iter().all(|v| items.contains(v)) {
                    Tri::False
                } else if *uncertain {
                    Tri::Unknown
                } else {
                    Tri::True
                }
            }
            // Every other test is true of a list when it is true of one of its items, `ne` too.
            _ => {
                let mut answer = Tri::False;
                for item in items {
                    match self.on_text(item) {
                        Tri::True => return Tri::True,
                        Tri::Unknown => answer = Tri::Unknown,
                        Tri::False => {}
                    }
                }
                answer
            }
        }
    }
}

fn among(found: bool, uncertain: bool) -> Tri {
    if found {
        Tri::True
    } else if uncertain {
        Tri::Unknown
    } else {
        Tri::False
    }
}

fn compile(node: Option<&Value>, secret_headers: &[String], depth: usize) -> Node {
    let Some(Value::Object(node)) = node else { return UNKNOWN };
    if depth > MAX_DEPTH {
        return UNKNOWN;
    }
    // The same order as rules.py: a node with "all" is a conjunction whatever else it has.
    for (key, all) in [("all", true), ("any", false)] {
        if let Some(children) = node.get(key) {
            let Value::Array(children) = children else { return UNKNOWN };
            let parts = children.iter().map(|c| compile(Some(c), secret_headers, depth + 1)).collect();
            return if all { Node::All(parts) } else { Node::Any(parts) };
        }
    }
    if let Some(inner) = node.get("not") {
        return Node::Not(Box::new(compile(Some(inner), secret_headers, depth + 1)));
    }
    leaf(node, secret_headers)
}

/// Where a field name leads in the engine's view of a plain request.
enum Place {
    Known(Field),
    /// No plain request has it.
    Absent,
    /// The engine has it and the edge does not.
    Hidden,
}

fn place(name: &str, secret_headers: &[String]) -> Place {
    let mut parts = name.split('.');
    let first = parts.next().unwrap_or("");
    let second = parts.next();
    let deeper = parts.next().is_some();
    if first == "_secrets" || first == "_rate" {
        return Place::Hidden;
    }
    if first == "headers" {
        return match second {
            None => Place::Hidden,
            Some(_) if deeper => Place::Absent, // a header value is text, there is nothing inside it
            Some(header) if secret_headers.iter().any(|s| s == header) => Place::Hidden,
            // The engine keeps headers by their names in lower case and never sees these.
            Some(header) if header.bytes().any(|b| b.is_ascii_uppercase()) || is_pass_through(header.as_bytes()) => {
                Place::Absent
            }
            Some(header) => Place::Known(Field::Header(header.to_string())),
        };
    }
    if second.is_some() {
        return Place::Absent;
    }
    let scalar = match first {
        "method" => Scalar::Method,
        "path" | "path_clean" => Scalar::Path,
        "path_template" => Scalar::PathTemplate,
        "route" => Scalar::Route,
        "query" => Scalar::Query,
        "target" => Scalar::Target,
        "ua" => Scalar::Ua,
        "host" => Scalar::Host,
        "content_type" => Scalar::ContentType,
        "ip" => Scalar::Ip,
        "body" => Scalar::Body,
        "length" => Scalar::Length,
        "has_null" => Scalar::HasNull,
        "param_names" => return Place::Known(Field::ParamNames),
        "args" => return Place::Known(Field::Args),
        // Which parameters were sent in another spelling: the engine knows, and this reader does not say.
        "respelled" | "lines" => return Place::Hidden,
        _ => return Place::Absent,
    };
    Place::Known(Field::Scalar(scalar))
}

fn leaf(node: &Map<String, Value>, secret_headers: &[String]) -> Node {
    let Some(Value::String(name)) = node.get("field") else { return UNKNOWN };
    let op = match node.get("op") {
        None => "eq",
        Some(Value::String(op)) => op.as_str(),
        Some(_) => return UNKNOWN,
    };
    const KNOWN_OPS: [&str; 15] = [
        "exists", "eq", "ne", "in", "contains", "startswith", "endswith", "regex", "has", "has_any", "has_all", "gt",
        "ge", "lt", "le",
    ];
    // `glob`, and whatever a later engine may add.
    if !KNOWN_OPS.contains(&op) {
        return UNKNOWN;
    }
    let expected = node.get("value");
    let field = match place(name, secret_headers) {
        Place::Hidden => return UNKNOWN,
        Place::Absent => {
            return match (op, truth(expected)) {
                ("exists", Some(wanted)) => Node::Fixed(Tri::of(!wanted)),
                ("exists", None) => UNKNOWN,
                _ => Node::Fixed(Tri::False),
            }
        }
        Place::Known(field) => field,
    };
    let is_list = matches!(field, Field::ParamNames | Field::Args);
    let test = match op {
        "exists" => truth(expected).map(Test::Exists),
        "gt" | "ge" | "lt" | "le" => {
            // Only the length is a number here, and it is always 0.
            let sign = match (&field, expected) {
                (Field::Scalar(Scalar::Length), Some(Value::Number(n))) if n.is_i64() => n.as_i64().map(i64::signum),
                (Field::Scalar(Scalar::Length), Some(Value::Number(n))) if n.is_u64() => Some(1),
                _ => None,
            };
            return match sign {
                None => UNKNOWN,
                Some(sign) => Node::Fixed(Tri::of(match op {
                    "gt" => 0 > sign,
                    "ge" => 0 >= sign,
                    "lt" => 0 < sign,
                    _ => 0 <= sign,
                })),
            };
        }
        "has" | "has_any" | "has_all" if !is_list => return Node::Fixed(Tri::False),
        "has" => py_str(expected).map(Test::Has),
        "has_any" => py_strs(expected).map(|(values, uncertain)| Test::HasAny(values, uncertain)),
        "has_all" => py_strs(expected).map(|(values, uncertain)| Test::HasAll(values, uncertain)),
        "in" => py_strs(expected).map(|(values, uncertain)| Test::In(values, uncertain)),
        "eq" => py_str(expected).map(Test::Eq),
        "ne" => py_str(expected).map(Test::Ne),
        "contains" => py_str(expected).map(Test::Contains),
        "startswith" => py_str(expected).map(Test::StartsWith),
        "endswith" => py_str(expected).map(Test::EndsWith),
        _ => py_str(expected).and_then(|pattern| common_regex(&pattern)).map(|(regex, b)| Test::Regex(regex, b)),
    };
    match test {
        Some(test) => Node::Leaf(field, test),
        None => UNKNOWN,
    }
}

/// What Python's `str()` gives for a JSON value, where that can be said without doubt.
fn py_str(value: Option<&Value>) -> Option<String> {
    match value {
        None | Some(Value::Null) => Some("None".to_string()),
        Some(Value::Bool(true)) => Some("True".to_string()),
        Some(Value::Bool(false)) => Some("False".to_string()),
        Some(Value::String(text)) => Some(text.clone()),
        Some(Value::Number(n)) if n.is_i64() || n.is_u64() => Some(n.to_string()),
        // A fraction, an exponent, a number too large for 64 bits, a list, an object.
        Some(_) => None,
    }
}

fn py_strs(value: Option<&Value>) -> Option<(Vec<String>, bool)> {
    let Some(Value::Array(items)) = value else { return None };
    let known: Vec<String> = items.iter().filter_map(|item| py_str(Some(item))).collect();
    let uncertain = known.len() != items.len();
    Some((known, uncertain))
}

/// Python's `bool()` of the expected value of `exists`; a missing value means "exists".
fn truth(value: Option<&Value>) -> Option<bool> {
    match value {
        None | Some(Value::Null) => Some(true),
        Some(Value::Bool(wanted)) => Some(*wanted),
        Some(Value::String(text)) => Some(!text.is_empty()),
        Some(Value::Array(items)) => Some(!items.is_empty()),
        Some(Value::Object(members)) => Some(!members.is_empty()),
        Some(Value::Number(n)) if n.is_i64() || n.is_u64() => Some(n.as_i64() != Some(0)),
        Some(Value::Number(_)) => None,
    }
}

/// Compile a pattern if Python's `re` and the `regex` crate read it alike, on ASCII text.
/// Also says whether it contains `\B`.
pub fn common_regex(pattern: &str) -> Option<(Regex, bool)> {
    let not_boundary = in_common_syntax(pattern)?;
    Regex::new(pattern).ok().map(|regex| (regex, not_boundary))
}

/// The check before compiling: `Some` if the pattern uses only what both engines read alike,
/// with whether `\B` occurs in it.
///
/// This is a list of what is allowed, not of what is forbidden: anything not named here is
/// refused, because each engine has syntax the other reads as something else (`\<`, `\b{start}`,
/// `(?<name>`, `[a&&b]`, `[[:alpha:]]` here; look-around, back-references, possessive
/// quantifiers, `\Z`, `{,n}` there).
fn in_common_syntax(pattern: &str) -> Option<bool> {
    let p = pattern.as_bytes();
    if !pattern.is_ascii() || pattern.contains("{,") {
        return None;
    }
    let mut not_boundary = false;
    let mut i = ["(?is)", "(?si)", "(?i)", "(?s)"].iter().find(|flags| pattern.starts_with(**flags)).map_or(0, |f| f.len());
    let mut in_class = false;
    let mut after_quantifier = false;
    while i < p.len() {
        let c = p[i];
        if c == b'\\' {
            let escaped = *p.get(i + 1)?;
            i += 2;
            match escaped {
                b'd' | b'D' | b'w' | b'W' | b's' | b'S' | b'n' | b'r' | b't' | b'f' | b'v' | b'a' => {}
                // In a class `\b` is a backspace to Python, and the other two are errors.
                b'b' | b'B' | b'A' if in_class => return None,
                b'b' if p.get(i) == Some(&b'{') => return None,
                b'b' | b'A' => {}
                b'B' => not_boundary = true,
                b'x' => {
                    if !(p.get(i)?.is_ascii_hexdigit() && p.get(i + 1)?.is_ascii_hexdigit()) {
                        return None;
                    }
                    i += 2;
                }
                b'<' | b'>' => return None,
                other if other.is_ascii_punctuation() => {}
                _ => return None,
            }
            after_quantifier = false;
            continue;
        }
        i += 1;
        if in_class {
            match c {
                b'[' => return None,
                b']' => in_class = false,
                b'&' | b'-' | b'~' if p.get(i) == Some(&c) => return None,
                _ => {}
            }
            continue;
        }
        match c {
            b'[' => {
                in_class = true;
                if p.get(i) == Some(&b'^') {
                    i += 1;
                }
                // A `]` that comes first is a member of the class, to both. A `-` behind it starts a
                // range to Python (`[]-a]` is `]` to `a`) and is a member too to the `regex` crate.
                if p.get(i) == Some(&b']') {
                    i += 1;
                    if p.get(i) == Some(&b'-') {
                        return None;
                    }
                }
            }
            b'(' if p.get(i) == Some(&b'?') => {
                if p.get(i + 1) == Some(&b':') {
                    i += 2;
                } else if p[i..].starts_with(b"?P<") {
                    let name = &p[i + 3..];
                    let end = name.iter().position(|b| *b == b'>')?;
                    let valid = end > 0
                        && !name[0].is_ascii_digit()
                        && name[..end].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_');
                    if !valid {
                        return None;
                    }
                    i += 3 + end + 1;
                } else {
                    return None;
                }
            }
            b'{' => {
                // `{2}`, `{2,}` and `{2,5}` and nothing else. Python reads a brace that is not a
                // count as a brace; the `regex` crate allows spaces around the numbers.
                let digits = |from: usize| p[from.min(p.len())..].iter().take_while(|b| b.is_ascii_digit()).count();
                let low = digits(i);
                let mut end = i + low;
                if p.get(end) == Some(&b',') {
                    end += 1 + digits(end + 1);
                }
                if low == 0 || p.get(end) != Some(&b'}') {
                    return None;
                }
                i = end + 1;
                after_quantifier = true;
                continue;
            }
            b'+' if after_quantifier => return None,
            _ => {}
        }
        after_quantifier = matches!(c, b'*' | b'+' | b'?' | b'}');
    }
    if in_class {
        return None;
    }
    Some(not_boundary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plain::tests::view_of;

    fn rule(json: &str) -> Rule {
        let value: Value = serde_json::from_str(json).unwrap();
        Rule::compile("test", Some(&value), &["cookie".to_string(), "authorization".to_string()])
    }

    fn answer(json: &str, target: &str, headers: &[(&str, &str)]) -> Tri {
        view_of("GET", target, headers, |view| rule(json).eval(view))
    }

    fn on(json: &str, target: &str) -> Tri {
        answer(json, target, &[("Host", "shop.example"), ("User-Agent", "Mozilla/5.0  (X11)")])
    }

    #[test]
    fn whitelist_accepts_what_both_engines_read_alike() {
        for pattern in [
            r"\bunion\s+(?:all\s+)?select\b",
            r"'\s*or\s+'?\w{1,12}'?\s*=\s*'?\w",
            r"(?:;|\|\||&&|`)\s*(?:cat|ls)(?:\s|$|;|`)",
            r"\$\([^)]{1,80}\)",
            r"\{\{\s*\d+\s*[*+]\s*\d+\s*\}\}",
            r"<%=\s*\d+\s*[*+]\s*\d+",
            r"(?:^|[/\\?&=])\.\.(?:[/\\]|$)",
            r#"\bo:\d+:"[a-z_\\]{1,60}":\d+:\{"#,
            r"(?i)select",
            r"(?is)a.b",
            r"(?P<word>\w+)-\x41",
            r"[]a]+[^]b]",
            r"a+?b*?c??",
            r"\Aabc\++",
            r"a{2,3}?",
        ] {
            assert!(common_regex(pattern).is_some(), "{pattern}");
        }
    }

    #[test]
    fn whitelist_refuses_what_they_read_differently() {
        for pattern in [
            r"(?=a)", r"(?!a)", r"(?<=a)b", r"(?<!a)b", r"(a)\1", r"a*+", r"a++", r"a?+", r"a{2}+", r"(?>a)",
            r"a{,3}", r"a(?i)b", r"(?m)^a", r"(?x)a b", r"(?i:a)", r"(?-i)a", r"a\Z", r"a\z", r"\0", r"\141",
            r"[a[b]]", r"[[:alpha:]]", r"[a&&b]", r"[a--b]", r"[a~~b]", r"\<a", r"a\>", r"\b{start}a", r"(?<n>a)",
            r"(?P=n)", r"(?P<1n>a)", r"\p{L}", r"\pL", r"\u0041", r"\x{41}", r"\x4", r"\N{DASH}", r"\Qa\E", r"\e",
            r"[]-a]", r"[^]-a]", r"[]-]", r"[\b]", r"[\A]", r"é", r"\ ", r"abc\", r"[abc", r"(?#note)a", r"(?P>a)", r"\h", r"\R", r"\G",
        ] {
            assert!(common_regex(pattern).is_none(), "{pattern}");
        }
        // A count in braces is one to both only when it is written without spaces.
        for pattern in ["a{1, 3}", "a{ 1}", "a{1 }", "a{1,3 }", "a{1 ,3}", "a{}", "a{x}", "a{", "{", "a{1", "a{1,2", "a{-1}", "a{1}+"] {
            assert!(common_regex(pattern).is_none(), "{pattern}");
        }
        for pattern in ["a{1}", "a{1,}", "a{1,3}", "a{01,003}?", "[{ ,}]", r"\{ \}", "a}"] {
            assert!(common_regex(pattern).is_some(), "{pattern}");
        }
        // Read alike by the check, refused by the compiler: still unknown.
        assert!(common_regex(r"a{3,1}").is_none());
        assert!(common_regex(r"(a").is_none());
        assert!(common_regex(r"a{2}{3,1}").is_none());
    }

    #[test]
    fn whitelist_notes_not_boundary() {
        assert_eq!(in_common_syntax(r"a\Bb"), Some(true));
        assert_eq!(in_common_syntax(r"a\bb"), Some(false));
        let never_at_empty = r#"{"field": "query", "op": "regex", "value": "\\B"}"#;
        assert_eq!(on(never_at_empty, "/a"), Tri::Unknown);
        assert_eq!(on(never_at_empty, "/a?b=1"), Tri::False);
        assert_eq!(on(never_at_empty, "/a?bb=1"), Tri::True);
    }

    #[test]
    fn inline_flags_cover_every_branch() {
        let (regex, _) = common_regex("(?i)select|union").unwrap();
        assert!(regex.is_match("a UNION b"));
        let (regex, _) = common_regex("(?s)a.b").unwrap();
        assert!(regex.is_match("a\nb"));
    }

    #[test]
    fn three_valued_logic() {
        let t = r#"{"field": "method", "value": "GET"}"#;
        let f = r#"{"field": "method", "value": "POST"}"#;
        let u = r#"{"field": "target", "op": "glob", "value": "*"}"#;
        let all = |parts: &[&str]| on(&format!(r#"{{"all": [{}]}}"#, parts.join(",")), "/a");
        let any = |parts: &[&str]| on(&format!(r#"{{"any": [{}]}}"#, parts.join(",")), "/a");
        assert_eq!(all(&[]), Tri::True);
        assert_eq!(any(&[]), Tri::False);
        assert_eq!(all(&[t, t]), Tri::True);
        assert_eq!(all(&[t, u]), Tri::Unknown);
        assert_eq!(all(&[u, f]), Tri::False);
        assert_eq!(all(&[f, u]), Tri::False);
        assert_eq!(any(&[f, f]), Tri::False);
        assert_eq!(any(&[f, u]), Tri::Unknown);
        assert_eq!(any(&[u, t]), Tri::True);
        assert_eq!(on(&format!(r#"{{"not": {t}}}"#), "/a"), Tri::False);
        assert_eq!(on(&format!(r#"{{"not": {f}}}"#), "/a"), Tri::True);
        assert_eq!(on(&format!(r#"{{"not": {u}}}"#), "/a"), Tri::Unknown);
        // "all" wins over "any" in the same node, as in rules.py.
        assert_eq!(on(&format!(r#"{{"all": [{f}], "any": [{t}]}}"#), "/a"), Tri::False);
        assert!(rule(&format!(r#"{{"all": [{t}, {u}]}}"#)).has_unknown_test);
        assert!(!rule(&format!(r#"{{"all": [{t}, {f}]}}"#)).has_unknown_test);
    }

    #[test]
    fn malformed_nodes_are_unknown() {
        for json in [
            "5",
            "[]",
            r#""text""#,
            "{}",
            r#"{"all": {"field": "method"}}"#,
            r#"{"any": "x"}"#,
            r#"{"not": 3}"#,
            r#"{"field": 5, "value": "GET"}"#,
            r#"{"op": "eq", "value": "GET"}"#,
            r#"{"field": "method", "op": 5, "value": "GET"}"#,
            r#"{"field": "method", "op": null, "value": "GET"}"#,
            r#"{"field": "method", "op": "like", "value": "GET"}"#,
            r#"{"field": "method", "op": "glob", "value": "G*"}"#,
            r#"{"field": "method", "op": "in", "value": "GET"}"#,
            r#"{"field": "method", "op": "eq", "value": ["GET"]}"#,
            r#"{"field": "method", "op": "eq", "value": 1.5}"#,
            r#"{"field": "method", "op": "eq", "value": 1e2}"#,
            r#"{"field": "method", "op": "regex", "value": "(?=G)"}"#,
            r#"{"field": "method", "op": "gt", "value": 1}"#,
            r#"{"field": "length", "op": "gt", "value": "1"}"#,
            r#"{"field": "length", "op": "gt", "value": 0.5}"#,
            r#"{"field": "args", "op": "has_any", "value": "a=1"}"#,
            r#"{"field": "args", "op": "has", "value": 1.5}"#,
            r#"{"field": "method", "op": "exists", "value": 0.5}"#,
        ] {
            assert_eq!(on(json, "/a?a=1"), Tri::Unknown, "{json}");
            assert!(rule(json).has_unknown_test, "{json}");
        }
        assert!(Rule::compile("none", None, &[]).has_unknown_test);
    }

    #[test]
    fn fields_the_edge_does_not_know() {
        for field in ["headers", "headers.cookie", "headers.authorization", "_secrets", "_rate", "_secrets.x"] {
            for op in ["eq", "exists", "regex", "contains"] {
                let json = format!(r#"{{"field": "{field}", "op": "{op}", "value": "x"}}"#);
                assert_eq!(on(&json, "/a"), Tri::Unknown, "{json}");
            }
        }
    }

    #[test]
    fn absent_fields_are_false() {
        // No request has the first of these. The last two are headers this request does not have:
        // there a test has to be one that could be evaluated if the header were sent.
        let never = ["tool", "signal", "labels", "", "method.x", "headers.host.x", "headers.cookie.x", "headers.x-real-ip", "headers.Host"];
        for field in never.iter().chain(&["headers.x-nothing", "headers."]) {
            let ops: &[&str] = if never.contains(field) { &["eq", "ne", "in", "regex", "has", "gt", "contains"] } else { &["eq", "ne", "regex", "has", "contains"] };
            for op in ops {
                let json = format!(r#"{{"field": "{field}", "op": "{op}", "value": "x"}}"#);
                assert_eq!(on(&json, "/a"), Tri::False, "{json}");
            }
            let exists = |value: &str| on(&format!(r#"{{"field": "{field}", "op": "exists", "value": {value}}}"#), "/a");
            assert_eq!(exists("true"), Tri::False, "{field}");
            assert_eq!(exists("null"), Tri::False, "{field}");
            assert_eq!(exists("false"), Tri::True, "{field}");
            assert_eq!(exists("0"), Tri::True, "{field}");
            assert_eq!(exists(r#""""#), Tri::True, "{field}");
        }
    }

    #[test]
    fn exists_follows_rules_py() {
        let exists = |field: &str| on(&format!(r#"{{"field": "{field}", "op": "exists"}}"#), "/a?b=1");
        for field in ["method", "path", "query", "target", "ua", "host", "ip", "length", "has_null", "args", "param_names", "headers.host"] {
            assert_eq!(exists(field), Tri::True, "{field}");
        }
        for field in ["body", "content_type", "headers.accept"] {
            assert_eq!(exists(field), Tri::False, "{field}");
        }
        let bare = |field: &str| on(&format!(r#"{{"field": "{field}", "op": "exists", "value": [1]}}"#), "/a");
        assert_eq!(bare("query"), Tri::False);
        assert_eq!(bare("args"), Tri::False);
        assert_eq!(bare("param_names"), Tri::False);
    }

    #[test]
    fn scalar_tests() {
        let test = |field: &str, op: &str, value: &str| {
            on(&format!(r#"{{"field": "{field}", "op": "{op}", "value": {value}}}"#), "/Shop/42?Tab=Reviews&n=7")
        };
        assert_eq!(test("path", "eq", r#""/shop/42""#), Tri::True);
        assert_eq!(test("path_clean", "eq", r#""/shop/42""#), Tri::True);
        assert_eq!(test("route", "eq", r#""/shop/{n}""#), Tri::True);
        assert_eq!(test("path", "ne", r#""/shop/42""#), Tri::False);
        assert_eq!(test("method", "in", r#"["TRACE", "GET"]"#), Tri::True);
        assert_eq!(test("method", "in", r#"["TRACE", 1.5]"#), Tri::Unknown);
        assert_eq!(test("method", "in", r#"["GET", 1.5]"#), Tri::True);
        assert_eq!(test("method", "in", "[]"), Tri::False);
        assert_eq!(test("target", "contains", r#""tab=rev""#), Tri::True);
        assert_eq!(test("target", "contains", r#""""#), Tri::True);
        assert_eq!(test("target", "startswith", r#""/shop""#), Tri::True);
        assert_eq!(test("target", "endswith", r#""n=7""#), Tri::True);
        assert_eq!(test("target", "regex", r#""tab=\\w+&n=\\d$""#), Tri::True);
        assert_eq!(test("ua", "eq", r#""mozilla/5.0 (x11)""#), Tri::True);
        assert_eq!(test("host", "eq", r#""shop.example""#), Tri::True);
        assert_eq!(test("headers.user-agent", "eq", r#""Mozilla/5.0  (X11)""#), Tri::True);
        assert_eq!(test("ip", "eq", r#""203.0.113.7""#), Tri::True);
        // Python's str() of the engine's own values and of the expected ones.
        assert_eq!(test("has_null", "eq", r#""True""#), Tri::False);
        assert_eq!(test("has_null", "eq", "false"), Tri::True);
        assert_eq!(test("has_null", "eq", "true"), Tri::False);
        assert_eq!(test("length", "eq", "0"), Tri::True);
        assert_eq!(test("length", "eq", r#""0""#), Tri::True);
        assert_eq!(test("body", "eq", r#""""#), Tri::True);
        assert_eq!(test("body", "eq", "null"), Tri::False);
        assert_eq!(test("method", "ne", "null"), Tri::True);
        assert_eq!(on(r#"{"field": "body", "op": "ne"}"#, "/a"), Tri::True);
        assert_eq!(on(r#"{"field": "method"}"#, "/a"), Tri::False);
        // Lists are not scalars.
        assert_eq!(test("method", "has", r#""GET""#), Tri::False);
        assert_eq!(test("method", "has_any", "5"), Tri::False);
    }

    #[test]
    fn length_is_always_zero() {
        let test = |op: &str, value: &str| on(&format!(r#"{{"field": "length", "op": "{op}", "value": {value}}}"#), "/a");
        assert_eq!(test("gt", "0"), Tri::False);
        assert_eq!(test("ge", "0"), Tri::True);
        assert_eq!(test("lt", "1"), Tri::True);
        assert_eq!(test("le", "-1"), Tri::False);
        assert_eq!(test("gt", "-1"), Tri::True);
        assert_eq!(test("lt", "18446744073709551615"), Tri::True);
        assert_eq!(test("gt", "true"), Tri::Unknown);
    }

    #[test]
    fn list_tests() {
        let test = |field: &str, op: &str, value: &str| {
            on(&format!(r#"{{"field": "{field}", "op": "{op}", "value": {value}}}"#), "/a?Id=7&q=Red+Shoes&id=8")
        };
        assert_eq!(test("param_names", "has", r#""id""#), Tri::True);
        assert_eq!(test("param_names", "has", r#""Id""#), Tri::False);
        assert_eq!(test("args", "has", r#""q=red shoes""#), Tri::True);
        assert_eq!(test("args", "has_any", r#"["x=1", "id=8"]"#), Tri::True);
        assert_eq!(test("args", "has_any", r#"["x=1", 1.5]"#), Tri::Unknown);
        assert_eq!(test("args", "has_any", "[]"), Tri::False);
        assert_eq!(test("args", "has_all", r#"["id=7", "id=8"]"#), Tri::True);
        assert_eq!(test("args", "has_all", r#"["id=7", "id=9"]"#), Tri::False);
        assert_eq!(test("args", "has_all", r#"["id=7", 1.5]"#), Tri::Unknown);
        assert_eq!(test("args", "has_all", r#"["id=9", 1.5]"#), Tri::False);
        assert_eq!(test("args", "has_all", "[]"), Tri::True);
        assert_eq!(test("param_names", "has", "7"), Tri::False);
        // Scalar tests are true of a list when they are true of an item.
        assert_eq!(test("args", "eq", r#""id=8""#), Tri::True);
        assert_eq!(test("args", "contains", r#""shoes""#), Tri::True);
        assert_eq!(test("args", "startswith", r#""q=""#), Tri::True);
        assert_eq!(test("args", "regex", r#""^id=\\d$""#), Tri::True);
        assert_eq!(test("args", "in", r#"["id=1", "id=7"]"#), Tri::True);
        assert_eq!(test("param_names", "ne", r#""id""#), Tri::True);
        assert_eq!(on(r#"{"field": "param_names", "op": "ne", "value": "id"}"#, "/a?id=1"), Tri::False);
        assert_eq!(on(r#"{"field": "args", "op": "ne", "value": "id=1"}"#, "/a"), Tri::False);
        assert_eq!(test("args", "gt", "1"), Tri::Unknown);
    }
}
