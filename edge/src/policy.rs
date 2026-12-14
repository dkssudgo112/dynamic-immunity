//! The policy the engine publishes, and what the edge may decide from it.
//!
//! The file format and the order of the decision are in `docs/edge.md`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use regex::Regex;
use serde_json::Value;

use crate::plain::{self, Reading, Request, View};
use crate::rules::{Rule, Tri};

const FORMAT: u64 = 1;
const POLL: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Pass,
    Ask,
    Refuse,
}

impl Decision {
    pub fn name(self) -> &'static str {
        match self {
            Decision::Pass => "pass",
            Decision::Ask => "ask",
            Decision::Refuse => "refuse",
        }
    }
}

/// Why a request was decided the way it was.
#[derive(Debug, PartialEq, Eq)]
pub enum Why<'a> {
    Blocked,
    ReferAll,
    Suspect,
    /// How many requests the address sent in the burst window, this one included.
    Burst(u64),
    NotPlain(&'static str),
    Token,
    DecoyPath,
    /// The id of the first rule that matches or may match.
    Rule(&'a str),
    /// Nothing the engine would have anything to say about.
    Clear,
}

impl fmt::Display for Why<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Why::Blocked => out.write_str("blocked"),
            Why::ReferAll => out.write_str("refer_all"),
            Why::Suspect => out.write_str("suspect"),
            Why::Burst(sent) => write!(out, "burst {sent}"),
            Why::NotPlain(step) => write!(out, "not plain: {step}"),
            Why::Token => out.write_str("token"),
            Why::DecoyPath => out.write_str("decoy path"),
            Why::Rule(id) => write!(out, "rule {id}"),
            Why::Clear => out.write_str("clear"),
        }
    }
}

pub struct Policy {
    pub generated: f64,
    /// Reasons why nothing may be passed. The engine's, and the edge's own (see `parse`).
    pub refer_all: Vec<String>,
    blocked: HashMap<String, f64>,
    suspect: HashSet<String>,
    decoys: HashSet<String>,
    tokens: Tokens,
    pub burst_requests: u64,
    pub burst_seconds: f64,
    pub rules: Vec<Rule>,
    pub reading: Reading,
}

/// The decoy credentials, in the spellings the engine looks for.
struct Tokens {
    /// All of them as one pattern, so that a text is read once and not once for each.
    any: Option<Regex>,
    each: Vec<String>,
}

impl Tokens {
    fn new(each: Vec<String>) -> Tokens {
        let any = if each.is_empty() {
            None
        } else {
            let pattern: Vec<String> = each.iter().map(|token| regex::escape(token)).collect();
            Regex::new(&pattern.join("|")).ok()
        };
        Tokens { any, each }
    }

    fn occur_in(&self, text: &str) -> bool {
        match &self.any {
            Some(any) => any.is_match(text),
            None => self.each.iter().any(|token| text.contains(token.as_str())),
        }
    }
}

fn strings(policy: &Value, key: &str) -> Result<Vec<String>, String> {
    let items = policy.get(key).and_then(Value::as_array).ok_or(format!("'{key}' is not a list"))?;
    items.iter().map(|item| item.as_str().map(str::to_string).ok_or(format!("'{key}' has an entry that is not text"))).collect()
}

impl Policy {
    pub fn parse(text: &str) -> Result<Policy, String> {
        let policy: Value = serde_json::from_str(text).map_err(|error| error.to_string())?;
        let profile = policy.pointer("/engine/web_profile").is_some();
        let format = if profile { 2 } else { FORMAT };
        if policy.get("format").and_then(Value::as_u64) != Some(format) {
            return Err(format!("'format' is not {format}"));
        }
        let generated = policy.get("generated").and_then(Value::as_f64).ok_or("'generated' is not a number")?;
        let mut refer_all = strings(&policy, "refer_all")?;
        if profile && refer_all.is_empty() {
            refer_all.push("web profile requires the full engine".to_string());
        }
        let mut blocked = HashMap::new();
        for (address, until) in policy.get("blocked").and_then(Value::as_object).ok_or("'blocked' is not an object")? {
            blocked.insert(address.clone(), until.as_f64().ok_or("'blocked' has a time that is not a number")?);
        }
        let burst = policy.get("burst").ok_or("no 'burst'")?;
        let burst_requests = burst.get("requests").and_then(Value::as_u64).ok_or("'burst.requests' is not a count")?;
        let burst_seconds = burst.get("seconds").and_then(Value::as_f64).ok_or("'burst.seconds' is not a number")?;
        let reading = Reading::new(
            strings(&policy, "legacy_entities")?,
            strings(&policy, "secret_headers")?,
            strings(&policy, "secret_params")?,
        );
        let mut rules = Vec::new();
        for rule in policy.get("rules").and_then(Value::as_array).ok_or("'rules' is not a list")? {
            let id = rule.get("id").and_then(Value::as_str).ok_or("a rule has no id")?;
            rules.push(Rule::compile(id, rule.get("match"), &reading.secret_headers));
        }
        let tokens = strings(&policy, "tokens")?;
        // The engine looks for a credential in one text: the secret headers in an order of its
        // own, the query and the target, with spaces between. The edge looks in each part. That
        // is the same unless a credential can lie across a space.
        if tokens.iter().any(|token| token.contains(' ')) {
            refer_all.push("a decoy credential contains a space, and the edge cannot look for it as the engine does".to_string());
        }
        Ok(Policy {
            generated,
            refer_all,
            blocked,
            suspect: strings(&policy, "suspect")?.into_iter().collect(),
            decoys: strings(&policy, "decoys")?.into_iter().collect(),
            tokens: Tokens::new(tokens),
            burst_requests,
            burst_seconds,
            rules,
            reading,
        })
    }

    /// "What the edge may decide", in the order of docs/edge.md. `sent` is how many requests the
    /// address sent in the burst window, where that is counted.
    pub fn decide<'p>(&'p self, request: &Request, now: f64, sent: Option<u64>) -> (Decision, Why<'p>) {
        let address = std::str::from_utf8(request.ip).unwrap_or("");
        if self.blocked.get(address).is_some_and(|until| *until > now) {
            return (Decision::Refuse, Why::Blocked);
        }
        if !self.refer_all.is_empty() {
            return (Decision::Ask, Why::ReferAll);
        }
        if self.suspect.contains(address) {
            return (Decision::Ask, Why::Suspect);
        }
        if let Some(sent) = sent.filter(|sent| *sent > self.burst_requests) {
            return (Decision::Ask, Why::Burst(sent));
        }
        let view = match plain::read(request, &self.reading) {
            Ok(view) => view,
            Err(step) => return (Decision::Ask, Why::NotPlain(step)),
        };
        if self.carries_token(&view) {
            return (Decision::Ask, Why::Token);
        }
        if self.decoys.contains(view.decoy_key()) {
            return (Decision::Ask, Why::DecoyPath);
        }
        match self.rules.iter().find(|rule| rule.eval(&view) != Tri::False) {
            Some(rule) => (Decision::Ask, Why::Rule(&rule.id)),
            None => (Decision::Pass, Why::Clear),
        }
    }

    /// The engine's `reflex.honeytoken`, on what a check request can carry.
    fn carries_token(&self, view: &View) -> bool {
        if self.tokens.each.is_empty() {
            return false;
        }
        self.tokens.occur_in(&view.raw_query.to_ascii_lowercase())
            || self.tokens.occur_in(&view.target)
            || view
                .headers
                .iter()
                .any(|(name, value)| self.reading.is_secret_header(name) && self.tokens.occur_in(&value.to_ascii_lowercase()))
    }

    /// Every rule that matches the view or may match it, not only the first.
    pub fn matching<'p>(&'p self, view: &View) -> Vec<&'p str> {
        self.rules.iter().filter(|rule| rule.eval(view) != Tri::False).map(|rule| rule.id.as_str()).collect()
    }

    pub fn unknown_rules(&self) -> Vec<&str> {
        self.rules.iter().filter(|rule| rule.has_unknown_test).map(|rule| rule.id.as_str()).collect()
    }
}

/// The policy in force, replaced as a whole when the file changes.
#[derive(Default)]
pub struct Current {
    policy: RwLock<Option<Arc<Policy>>>,
}

impl Current {
    pub fn get(&self) -> Option<Arc<Policy>> {
        self.policy.read().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
    }

    fn set(&self, policy: Policy) {
        *self.policy.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(policy));
    }

    /// Read the file if its time or size is not the one in `seen`. A file that cannot be read or
    /// understood leaves the policy in force as it is.
    pub fn refresh(&self, path: &Path, seen: &mut Option<(SystemTime, u64)>) {
        let stamp = std::fs::metadata(path).ok().and_then(|meta| Some((meta.modified().ok()?, meta.len())));
        if stamp.is_none() || stamp == *seen {
            return;
        }
        match std::fs::read_to_string(path).map_err(|error| error.to_string()).and_then(|text| Policy::parse(&text)) {
            Ok(policy) => self.set(policy),
            Err(error) => eprintln!("immunity-edge: {} not taken: {error}", path.display()),
        }
        // Remembered either way: a file that was refused is not read again until it changes.
        *seen = stamp;
    }

    /// Keep the policy current for as long as the process runs.
    pub fn follow(&self, path: &Path, mut seen: Option<(SystemTime, u64)>) {
        loop {
            std::thread::sleep(POLL);
            // A file that makes reading it fail must not be the last one ever read.
            let _ = catch_unwind(AssertUnwindSafe(|| self.refresh(path, &mut seen)));
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const POLICY: &str = r#"{
        "format": 1,
        "generated": 1797009031.2,
        "refer_all": [],
        "blocked": {"203.0.113.9": 4102444800.0, "203.0.113.10": 1.0},
        "suspect": ["198.51.100.4"],
        "decoys": ["/.env", "/backup.sql"],
        "tokens": ["faa668b471eadea47ee3", "zmfhnjy4yjq3mwvh"],
        "burst": {"requests": 60, "seconds": 10.0},
        "rules": [
            {"id": "sqli", "match": {"any": [{"field": "target", "op": "regex", "value": "\\bunion\\s+select\\b"}]}},
            {"id": "admin", "match": {"all": [{"field": "route", "value": "/admin"}, {"field": "target", "op": "glob", "value": "*x*"}]}},
            {"id": "cookie", "match": {"all": [{"field": "route", "value": "/login"}, {"field": "headers.cookie", "op": "contains", "value": "debug"}]}}
        ],
        "legacy_entities": ["amp", "copy", "lt", "gt"],
        "secret_headers": ["authorization", "cookie"],
        "secret_params": ["password", "token"]
    }"#;

    fn decide(policy: &Policy, target: &str, ip: &str, headers: &[(&str, &str)], sent: Option<u64>) -> (Decision, String) {
        let request = Request {
            method: b"GET",
            target: target.as_bytes(),
            ip: ip.as_bytes(),
            headers: headers.iter().map(|(name, value)| (name.as_bytes(), value.as_bytes())).collect(),
            irregular: false,
        };
        let (decision, why) = policy.decide(&request, 1797009040.0, sent);
        (decision, why.to_string())
    }

    #[test]
    fn the_order_of_the_decision() {
        let policy = Policy::parse(POLICY).unwrap();
        let ask = |why: &str| (Decision::Ask, why.to_string());
        let client = "203.0.113.7";
        assert_eq!(decide(&policy, "/products/42?tab=reviews", client, &[("Host", "a")], Some(3)), (Decision::Pass, "clear".to_string()));
        // 1: blocked, whatever is asked for; a block that has run out is none.
        assert_eq!(decide(&policy, "/a%00", "203.0.113.9", &[], Some(999)), (Decision::Refuse, "blocked".to_string()));
        assert_eq!(decide(&policy, "/a", "203.0.113.10", &[], None), (Decision::Pass, "clear".to_string()));
        // 2: under suspicion.
        assert_eq!(decide(&policy, "/a", "198.51.100.4", &[], Some(999)), ask("suspect"));
        // 3: more than the burst allows, before the request is looked at.
        assert_eq!(decide(&policy, "/a", client, &[], Some(60)), (Decision::Pass, "clear".to_string()));
        assert_eq!(decide(&policy, "/a%00", client, &[], Some(61)), ask("burst 61"));
        // 4: not plain.
        assert_eq!(decide(&policy, "/a%00", client, &[], Some(1)), ask("not plain: percent"));
        // 5: decoy credentials and decoy paths.
        assert_eq!(decide(&policy, "/a?k=FAA668B471EADEA47EE3", client, &[], None), ask("token"));
        assert_eq!(decide(&policy, "/a/faa668b471eadea47ee3", client, &[], None), ask("token"));
        assert_eq!(decide(&policy, "/a", client, &[("Cookie", "s=FAA668b471eadea47ee3")], None), ask("token"));
        assert_eq!(decide(&policy, "/a", client, &[("Authorization", "Basic ZmFhNjY4YjQ3MWVh")], None), ask("token"));
        assert_eq!(decide(&policy, "/a", client, &[("Referer", "faa668b471eadea47ee3")], None).0, Decision::Pass);
        assert_eq!(decide(&policy, "/.ENV", client, &[], None), ask("decoy path"));
        assert_eq!(decide(&policy, "/backup.sql/?x=1", client, &[], None), ask("decoy path"));
        assert_eq!(decide(&policy, "/backup.sql.gz", client, &[], None).0, Decision::Pass);
        // 6: a rule that matches, and a rule that may.
        assert_eq!(decide(&policy, "/a?q=1+UNION++SELECT+2", client, &[], None), ask("rule sqli"));
        assert_eq!(decide(&policy, "/admin/", client, &[], None), ask("rule admin"));
        assert_eq!(decide(&policy, "/login", client, &[], None), ask("rule cookie"));
        assert_eq!(decide(&policy, "/administrator", client, &[], None).0, Decision::Pass);
    }

    #[test]
    fn refer_all_passes_nothing_and_still_refuses() {
        let policy = Policy::parse(&POLICY.replace(r#""refer_all": []"#, r#""refer_all": ["observe mode"]"#)).unwrap();
        assert_eq!(decide(&policy, "/a", "203.0.113.7", &[], None), (Decision::Ask, "refer_all".to_string()));
        assert_eq!(decide(&policy, "/a", "203.0.113.9", &[], None).0, Decision::Refuse);
        let spaced = Policy::parse(&POLICY.replace("faa668b471eadea47ee3", "faa668b471 eadea47ee3")).unwrap();
        assert_eq!(decide(&spaced, "/a", "203.0.113.7", &[], None), (Decision::Ask, "refer_all".to_string()));
    }

    #[test]
    fn rules_the_edge_cannot_evaluate_are_named() {
        let policy = Policy::parse(POLICY).unwrap();
        assert_eq!(policy.unknown_rules(), ["admin", "cookie"]);
    }

    #[test]
    fn a_policy_that_is_not_understood_is_refused() {
        for broken in [
            "",
            "[]",
            "{}",
            &POLICY.replace(r#""format": 1"#, r#""format": 2"#),
            &POLICY.replace(r#""suspect": ["198.51.100.4"]"#, r#""suspect": [5]"#),
            &POLICY.replace(r#""requests": 60"#, r#""requests": "many""#),
            &POLICY.replace(r#""id": "sqli", "#, ""),
            &POLICY.replace(r#""blocked": {"203.0.113.9": 4102444800.0, "#, r#""blocked": {"203.0.113.9": "later", "#),
            &POLICY.replace(r#""tokens": "#, r#""other": "#),
        ] {
            assert!(Policy::parse(broken).is_err(), "{broken}");
        }
    }
}
