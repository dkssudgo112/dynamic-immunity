//! `immunity-edge match`: the exact evaluator, asked one JSON line at a time.
//!
//! It exists so that the evaluator can be compared with Python on any number of cases:
//! `tests/test_edge_rules.py` and the fuzzers in `edge/tools` put the same cases to both.
//!
//! ```text
//! {"match": tree, "view": {...}}          {"result": true} | {"unportable": "why"}
//! {"pattern": "a+", "text": "caab"}       the same, for re.compile(pattern).search(text) is not None
//! {"candidates": [tree, ...], "view": {}} {"result": [0, 3]}
//! ```
//!
//! `"views": [...]` or `"texts": [...]` in place of the single one gives `{"results": [...]}`,
//! each entry `true`, `false` or `{"unportable": "why"}`. With `"trace": true` an answer also
//! says how the last regular expression was evaluated (`"tier"`: fast, framed or slow; for
//! `texts`, `"tiers"` with a letter for each) and what kind of refusal a pattern met (add
//! `"both": true` and the slow evaluator is asked too whenever the automata answered), and with
//! `"repeat": n` how many nanoseconds one evaluation took (`"ns"`). Three more kinds of line ask
//! about the parts: `{"glob": pattern, "text": ...}`, `{"str": value}` and `{"float": "text"}`;
//! `{"about": 1}` says which Python the tables were generated from, and
//! `{"rules": [tree, ...], "views": [...]}` puts all the rules to each view in turn and gives the
//! positions of those that match (with `"repeat"`, the time for one view).

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use serde_json::{json, Map, Value};

use crate::exact::{Index, Matcher, Unportable};
use crate::pyglob::Glob;
use crate::pyregex::{Problem, Regex, Tier};
use crate::pyrepr;

/// Compiled patterns and trees are kept between lines: a fuzzer asks about each many times.
const KEPT: usize = 4096;

#[derive(Default)]
struct Kept {
    patterns: HashMap<String, Result<Regex, Problem>>,
    trees: HashMap<String, Matcher>,
}

pub fn answer_lines() -> io::Result<()> {
    let mut input = BufReader::with_capacity(1 << 16, io::stdin());
    let mut output = BufWriter::with_capacity(1 << 16, io::stdout());
    let mut kept = Kept::default();
    let mut line = Vec::new();
    loop {
        line.clear();
        if input.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        let answer = catch_unwind(AssertUnwindSafe(|| answer_line(&mut kept, &line)));
        let answer = answer.unwrap_or_else(|_| {
            kept = Kept::default();
            unportable("internal error")
        });
        output.write_all(answer.to_string().as_bytes())?;
        output.write_all(b"\n")?;
        if input.buffer().is_empty() {
            output.flush()?;
        }
    }
    output.flush()
}

fn unportable(why: &str) -> Value {
    json!({ "unportable": why })
}

fn entry(answer: &Result<bool, String>) -> Value {
    match answer {
        Ok(answer) => Value::Bool(*answer),
        Err(why) => unportable(why),
    }
}

/// One answer as the whole line, or many as `results`.
fn told(answers: Vec<Result<bool, String>>, many: bool, tier: Option<Tier>, nanos: Option<u128>) -> Value {
    let mut out = Map::new();
    if many {
        out.insert("results".to_string(), Value::Array(answers.iter().map(entry).collect()));
    } else {
        match answers.first() {
            Some(Ok(answer)) => out.insert("result".to_string(), Value::Bool(*answer)),
            Some(Err(why)) => out.insert("unportable".to_string(), Value::from(why.as_str())),
            None => out.insert("unportable".to_string(), Value::from("bad input")),
        };
    }
    if let Some(tier) = tier {
        out.insert("tier".to_string(), Value::from(tier.name()));
    }
    if let Some(nanos) = nanos {
        out.insert("ns".to_string(), Value::from(nanos as u64));
    }
    Value::Object(out)
}

fn problem_text(problem: &Problem) -> String {
    match problem {
        Problem::Python(why) => format!("python raises re.error: {why}"),
        Problem::Unsupported(why) | Problem::Unsure(why) => format!("the pattern uses {why}"),
    }
}

fn answer_line(kept: &mut Kept, line: &[u8]) -> Value {
    let input = match serde_json::from_slice::<Value>(line) {
        Ok(Value::Object(input)) => input,
        Ok(_) => return unportable("bad input: not an object"),
        Err(error) => return unportable(&format!("bad input: {error}")),
    };
    let trace = input.get("trace") == Some(&Value::Bool(true));
    let both = input.get("both") == Some(&Value::Bool(true));
    let repeat = input.get("repeat").and_then(Value::as_u64).unwrap_or(0);
    // The single case or the many, and which it was.
    let cases = |one: &str, many: &str| -> Option<(Vec<&Value>, bool)> {
        match (input.get(one), input.get(many)) {
            (Some(case), None) => Some((vec![case], false)),
            (None, Some(Value::Array(cases))) => Some((cases.iter().collect(), true)),
            _ => None,
        }
    };

    if let Some(tree) = input.get("match") {
        let Some((views, many)) = cases("view", "views") else { return unportable("bad input: no view") };
        if kept.trees.len() >= KEPT {
            kept.trees.clear();
        }
        let matcher = kept.trees.entry(tree.to_string()).or_insert_with(|| Matcher::compile(tree));
        let mut tier = None;
        let mut answers = Vec::with_capacity(views.len());
        for view in &views {
            let (answer, last) = matcher.matches_traced(view);
            tier = last.or(tier);
            answers.push(answer.map_err(|Unportable(why)| why));
        }
        let nanos = (repeat > 0).then(|| {
            let start = Instant::now();
            for _ in 0..repeat {
                for view in &views {
                    std::hint::black_box(matcher.matches(std::hint::black_box(view)).is_ok());
                }
            }
            start.elapsed().as_nanos() / u128::from(repeat)
        });
        let mut out = told(answers, many, tier.filter(|_| trace), nanos);
        if trace {
            if let (Value::Object(out), Err(Unportable(why))) = (&mut out, matcher.portable()) {
                out.insert("not_portable".to_string(), Value::from(why));
            }
        }
        return out;
    }

    if let Some(pattern) = input.get("pattern") {
        let Some(pattern) = pattern.as_str() else { return unportable("bad input: the pattern is not text") };
        let Some((texts, many)) = cases("text", "texts") else { return unportable("bad input: no text") };
        if kept.patterns.len() >= KEPT {
            kept.patterns.clear();
        }
        let regex = kept.patterns.entry(pattern.to_string()).or_insert_with(|| Regex::new(pattern));
        let mut tiers = Vec::new();
        let mut answers = Vec::with_capacity(texts.len());
        for text in texts {
            let Some(text) = text.as_str() else { return unportable("bad input: a text is not text") };
            answers.push(match regex {
                Ok(regex) if trace => {
                    let (answer, way) = if both { regex.search_both(text) } else { regex.search(text) };
                    tiers.push(way);
                    answer
                }
                Ok(regex) => regex.is_match(text),
                Err(problem) => Err(problem_text(problem)),
            });
        }
        let mut out = told(answers, many, tiers.last().copied().filter(|_| !many), None);
        if let (true, Value::Object(out)) = (trace, &mut out) {
            if many {
                // One letter a text: f(ast), F(ramed), s(low).
                let ways: String = tiers.iter().map(|tier| match tier {
                    Tier::Fast => 'f',
                    Tier::Framed => 'F',
                    Tier::Slow => 's',
                }).collect();
                out.insert("tiers".to_string(), Value::from(ways));
            }
            if let Err(problem) = regex {
                let kind = match problem {
                    Problem::Python(_) => "python",
                    Problem::Unsupported(_) => "unsupported",
                    Problem::Unsure(_) => "unsure",
                };
                out.insert("refused".to_string(), Value::from(kind));
            }
        }
        return out;
    }

    if let (Some(Value::Array(trees)), Some(Value::Array(views))) = (input.get("rules"), input.get("views")) {
        // Every rule on each view in turn, as an engine does: the positions of those that match.
        let matchers: Vec<Matcher> = trees.iter().map(Matcher::compile).collect();
        let matching = |view: &Value| -> Value {
            let mut hits = Vec::new();
            for (position, matcher) in matchers.iter().enumerate() {
                match matcher.matches(view) {
                    Ok(true) => hits.push(position),
                    Ok(false) => {}
                    Err(Unportable(why)) => return json!({ "unportable": why, "rule": position }),
                }
            }
            Value::from(hits)
        };
        let mut out = json!({ "results": views.iter().map(matching).collect::<Vec<_>>() });
        if repeat > 0 {
            let start = Instant::now();
            for _ in 0..repeat {
                for view in views {
                    for matcher in &matchers {
                        std::hint::black_box(matcher.matches(std::hint::black_box(view)).is_ok());
                    }
                }
            }
            // For one view.
            out["ns"] = Value::from((start.elapsed().as_nanos() / u128::from(repeat) / views.len().max(1) as u128) as u64);
        }
        return out;
    }

    if let Some(Value::Array(trees)) = input.get("candidates") {
        let Some((views, many)) = cases("view", "views") else { return unportable("bad input: no view") };
        let trees: Vec<&Value> = trees.iter().collect();
        let index = Index::new(&trees);
        let mut found = views.iter().map(|view| Value::from(index.candidates(view)));
        return if many { json!({ "results": found.collect::<Vec<_>>() }) } else { json!({ "result": found.next() }) };
    }

    if let Some(Value::String(pattern)) = input.get("glob") {
        let Some((texts, many)) = cases("text", "texts") else { return unportable("bad input: no text") };
        let glob = Glob::new(pattern);
        let answers = texts
            .iter()
            .map(|text| match (&glob, text.as_str()) {
                (Ok(glob), Some(text)) => Ok(glob.is_match(text)),
                (Err(why), _) => Err(why.clone()),
                (_, None) => Err("bad input: a text is not text".to_string()),
            })
            .collect();
        return told(answers, many, None, None);
    }

    if let Some(value) = input.get("str") {
        return match pyrepr::str_of(value) {
            Ok(pyrepr::Text::Exact(text)) => json!({ "result": text }),
            Ok(pyrepr::Text::Unordered(unordered)) => {
                json!({ "unportable": pyrepr::UNORDERED.0, "one_order": unordered.text, "runs": unordered.runs().map(|(run, _, _)| run).collect::<Vec<_>>() })
            }
            Err(why) => unportable(why.0),
        };
    }

    if let Some(Value::String(text)) = input.get("float") {
        // The float as Python prints it, or null where float() raises.
        return json!({ "result": pyrepr::float_of_str(text).map(|value| {
            let mut out = String::new();
            pyrepr::repr_float(value, &mut out);
            out
        }) });
    }

    if input.contains_key("about") {
        // What the evaluator was generated from: it answers as this Python does.
        return json!({ "python": crate::rule_tables::PYTHON_VERSION, "unicode": crate::rule_tables::UNICODE_VERSION,
            "keeps_order": pyrepr::keeps_order() });
    }

    unportable("bad input: none of match, pattern, candidates, glob, str, float, about")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(line: &str) -> Value {
        answer_line(&mut Kept::default(), line.as_bytes())
    }

    #[test]
    fn lines() {
        assert_eq!(ask(r#"{"match": {"field": "a", "value": 1}, "view": {"a": 1}}"#), json!({"result": true}));
        assert_eq!(ask(r#"{"match": {"field": "a", "value": 1}, "views": [{"a": 1}, {"a": 2}, {}]}"#), json!({"results": [true, false, false]}));
        assert_eq!(ask(r#"{"match": {"field": "a", "op": "regex", "value": "("}, "views": [{"a": 1}, {}]}"#)["results"][1], json!(false));
        assert!(ask(r#"{"match": 5, "view": {}}"#)["unportable"].as_str().is_some_and(|why| why.starts_with("python raises")));
        assert_eq!(ask(r#"{"pattern": "a+b", "text": "caab"}"#), json!({"result": true}));
        assert_eq!(ask(r#"{"pattern": "a+b\\b", "texts": ["caab", "b", "é ab"], "trace": true}"#), json!({"results": [true, false, true], "tiers": "ffF"}));
        assert_eq!(ask(r#"{"pattern": "(?=a)", "text": "a", "trace": true}"#), json!({"result": true, "tier": "slow"}));
        assert_eq!(ask(r#"{"pattern": "(", "text": "a", "trace": true}"#)["refused"], json!("python"));
        assert_eq!(ask(r#"{"pattern": "(a)\\1", "text": "a", "trace": true}"#)["refused"], json!("unsupported"));
        assert_eq!(ask(r#"{"candidates": [{"field": "route", "value": "/a"}, {"field": "x", "op": "ne", "value": 1}], "view": {"route": "/b"}}"#), json!({"result": [1]}));
        assert_eq!(ask(r#"{"glob": "a*", "texts": ["ab", "ba"]}"#), json!({"results": [true, false]}));
        assert_eq!(ask(r#"{"str": [1.5, "a", null]}"#), json!({"result": "[1.5, 'a', None]"}));
        assert_eq!(ask(r#"{"float": " 1_0 "}"#), json!({"result": "10.0"}));
        assert_eq!(ask(r#"{"float": "x"}"#), json!({"result": null}));
        assert_eq!(ask(r#"{"rules": [{"field": "a", "value": 1}, {"field": "a", "op": "regex", "value": "("}, {"field": "b", "op": "exists"}], "views": [{"a": 1}, {"b": 2}, {}]}"#),
            json!({"results": [{"unportable": "python raises re.error: missing ), unterminated subpattern (pattern \"(\")", "rule": 1}, [2], []]}));
        let timed = ask(r#"{"match": {"field": "a", "value": 1}, "view": {"a": 1}, "repeat": 3, "trace": true}"#);
        assert!(timed["ns"].is_u64() && timed["result"] == json!(true) && timed.get("tier").is_none());
    }

    #[test]
    fn bad_lines_are_answered_too() {
        for line in ["", "\n", "{", "[]", "5", "{}", r#"{"match": {}}"#, r#"{"pattern": 5, "text": "a"}"#, r#"{"pattern": "a"}"#,
            r#"{"pattern": "a", "text": 5}"#, r#"{"pattern": "a", "texts": "b"}"#, r#"{"candidates": [], "views": 5}"#,
            r#"{"pattern": "a", "text": "\ud800"}"#, r#"{"match": {"field": "a"}, "view": 1e999}"#, "\u{feff}{}"] {
            assert!(ask(line)["unportable"].as_str().is_some_and(|why| why.starts_with("bad input")), "{line:?}");
        }
        assert!(answer_line(&mut Kept::default(), b"\xff\xfe")["unportable"].is_string());
    }
}
