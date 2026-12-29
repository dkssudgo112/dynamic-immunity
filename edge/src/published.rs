//! What the Python side publishes for an engine that judges by itself.
//!
//! `HOME/edge/policy.json` (`dynamic_immunity.edge.snapshot`) carries, next to what the pre-filter
//! reads, the configuration a request is judged with and every rule in force, whole and in the
//! engine's order. What a rule is and whether it may be loaded is decided in Python; this module
//! only reads what was published. `policy.rs` reads the same file for the pre-filter.

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use regex::Regex;

use crate::exact::{Index, Matcher};
use crate::pyjson::{self, Json};

const FORMAT: i64 = 1;
/// Rules the system wrote or received, as opposed to rules that ship with it or that an operator wrote.
const LEARNED_ORIGINS: [&str; 6] = ["learned", "defender", "survey", "vaccine", "cve", "drill"];

/// `RANK` in `engine.py`: how strict an action is.
pub fn rank(action: &str) -> Option<u8> {
    match action {
        "allow" | "tag" => Some(0),
        "ask" => Some(1),
        "deny" | "decoy" => Some(2),
        _ => None,
    }
}

pub fn learned(origin: &str) -> bool {
    LEARNED_ORIGINS.contains(&origin)
}

pub struct Rule {
    pub id: String,
    pub title: String,
    pub action: String,
    pub danger: f64,
    pub origin: String,
    pub learned: bool,
    pub taxonomy: Vec<String>,
    pub observing: bool,
    pub proven: bool,
    /// True once the rule only applies to clients without standing. The engine sets it itself when
    /// enough clients in good standing dispute the rule; the next policy then says the same.
    pub untrusted_only: AtomicBool,
    pub matcher: Matcher,
    /// Why the rule cannot be evaluated here, if that was clear from the rule itself.
    pub not_portable: Option<String>,
}

pub struct Config {
    pub observe: bool,
    pub watch: f64,
    pub quarantine: f64,
    pub blocked: f64,
    pub half_life: f64,
    pub hold: f64,
    pub block: f64,
    pub block_max: f64,
    pub fever_trigger: f64,
    pub fever_window: f64,
    pub fever_duration: f64,
    pub fever_multiplier: f64,
    pub tarpit_ms: i64,
    /// `server.max_inspect_bytes`: how much of a body an adapter that sees bodies hands to the reader.
    pub max_inspect_bytes: usize,
    /// `server.trust_forwarded_for`: a proxy stands in front, and the client is the address it
    /// added to `X-Forwarded-For`.
    pub trust_forwarded_for: bool,
    pub authz_proxy: &'static str,
    /// `server.forwarded_hops`: how many proxies in front each add an address; the client's is that
    /// many from the end. One, unless the configuration names a number of one or more.
    pub forwarded_hops: usize,
    /// `server.owners.mode`: whether the proxy reads answers (`observe`, `enforce`); anything else is off.
    pub owners: String,
    pub burst_requests: f64,
    pub burst_seconds: f64,
    pub probe_misses: f64,
    pub probe_seconds: f64,
    pub touch: f64,
    pub blocked_recorded: i64,
    pub blocked_recheck: f64,
    pub max_wait: f64,
    /// `server.max_wait_ms` and `server.overload` as they were written, for the alert that quotes them.
    pub max_wait_said: Json,
    pub overload_said: Json,
    pub overload_deny: bool,
    pub decoys_enabled: bool,
    pub learning: bool,
    pub corpus_sample: f64,
    pub normal_window: f64,
    pub corpus_size: i64,
    pub corpus_windows: i64,
    pub corpus_per_client: i64,
    pub established_requests: f64,
    pub established_seconds: f64,
    pub standing_recovery: f64,
    pub clean_quorum: i64,
    pub pass_budget: i64,
    pub pass_window: f64,
    pub antibody_ttl: f64,
    pub contain_while_observing: bool,
    /// The lowest stage a change of stage is announced for, as `notify.STAGE_ORDER` counts them.
    pub notify_from: u8,
    pub honeytokens: Vec<String>,
}

/// The decoy credentials in every spelling that is recognised, looked for in one pass.
pub struct Tokens {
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

    /// `any(form in text for form in forms)`.
    pub fn occur_in(&self, text: &str) -> bool {
        match &self.any {
            Some(any) => any.is_match(text),
            None => self.each.iter().any(|token| text.contains(token.as_str())),
        }
    }
}

pub struct Published {
    pub web_profile: Option<crate::web_profile::Model>,
    /// `rules_version` as the policy carries it: what the store said when the rules were read.
    pub version: Json,
    pub config: Config,
    pub rules: Vec<Rule>,
    pub index: Index,
    pub decoy_paths: HashSet<String>,
    pub sensitive: Vec<String>,
    pub tokens: Tokens,
}

/// Reads a value by its path, with messages that name it.
struct At<'a> {
    root: &'a Json,
}

impl<'a> At<'a> {
    fn find(&self, path: &str) -> Option<&'a Json> {
        let mut current = self.root;
        for part in path.split('.') {
            current = current.get(part)?;
        }
        Some(current)
    }

    fn need(&self, path: &str) -> Result<&'a Json, String> {
        self.find(path).ok_or(format!("'{path}' is missing"))
    }

    /// A number the engine compares or computes with as it is.
    fn number(&self, path: &str) -> Result<f64, String> {
        self.need(path)?.number().ok_or(format!("'{path}' is not a number"))
    }

    /// `float(value or 0)` where the key may be missing.
    fn float_or_zero(&self, path: &str) -> Result<f64, String> {
        match self.find(path) {
            Some(value) if value.truthy() => value.float().ok_or(format!("'{path}' is not a number")),
            _ => Ok(0.0),
        }
    }

    /// `int(value or 0)` where the key may be missing.
    fn int_or_zero(&self, path: &str) -> Result<i64, String> {
        match self.find(path) {
            Some(value) if value.truthy() => value.int().ok_or(format!("'{path}' is not a number")),
            _ => Ok(0),
        }
    }

    /// `int(value)`.
    fn int(&self, path: &str) -> Result<i64, String> {
        self.need(path)?.int().ok_or(format!("'{path}' is not a number"))
    }

    fn truthy(&self, path: &str) -> bool {
        self.find(path).is_some_and(Json::truthy)
    }
}

fn strings(value: Option<&Json>, what: &str) -> Result<Vec<String>, String> {
    let items = value.and_then(Json::as_list).ok_or(format!("'{what}' is not a list"))?;
    items.iter().map(|item| item.as_str().map(str::to_string).ok_or(format!("'{what}' has an entry that is not text"))).collect()
}

fn config(policy: &Json) -> Result<Config, String> {
    let at = At { root: policy.get("config").ok_or("there is no 'config'")? };
    let overload_said = at.find("server.overload").cloned().unwrap_or(Json::text("allow"));
    let minimum = at.find("notify").filter(|notify| notify.truthy()).and_then(|notify| notify.get("min_stage"));
    let notify_from = match minimum.map(Json::as_str) {
        None => 2,
        Some(Some("normal")) => 0,
        Some(Some("watch")) => 1,
        Some(Some("blocked")) => 3,
        Some(_) => 2,
    };
    let honeytokens = match at.find("honeytokens") {
        Some(tokens) if tokens.truthy() => strings(Some(tokens), "config.honeytokens")?,
        _ => Vec::new(),
    };
    Ok(Config {
        observe: at.find("mode").and_then(Json::as_str) == Some("observe"),
        watch: at.number("stages.watch")?,
        quarantine: at.number("stages.quarantine")?,
        blocked: at.number("stages.blocked")?,
        half_life: at.number("stages.half_life_seconds")?,
        hold: match at.find("stages.hold_seconds") {
            Some(value) => value.float().ok_or("'stages.hold_seconds' is not a number")?,
            None => 900.0,
        },
        block: at.number("stages.block_seconds")?,
        block_max: at.number("stages.block_max_seconds")?,
        fever_trigger: at.number("fever.trigger")?,
        fever_window: at.number("fever.window_seconds")?,
        fever_duration: at.number("fever.duration_seconds")?,
        fever_multiplier: at.number("fever.multiplier")?,
        tarpit_ms: at.int("server.tarpit_ms")?,
        // What `config.DEFAULTS` says where a policy does not: one written before a proxy read it.
        max_inspect_bytes: match at.find("server.max_inspect_bytes") {
            Some(value) => usize::try_from(value.int().ok_or("'server.max_inspect_bytes' is not a number")?.max(0)).unwrap_or(usize::MAX),
            None => 1_048_576,
        },
        trust_forwarded_for: at.truthy("server.trust_forwarded_for"),
        authz_proxy: match at.find("server.authz_proxy") {
            None => "nginx",
            Some(value) => match value.as_str() {
                Some("nginx") => "nginx",
                Some("traefik") => "traefik",
                Some("envoy") => "envoy",
                _ => return Err("unknown server.authz_proxy".into()),
            },
        },
        // `max(1, int(value or 1))`, and 1 where `int` raises.
        owners: at.find("server.owners.mode").and_then(Json::as_str).unwrap_or("off").to_string(),
        forwarded_hops: match at.find("server.forwarded_hops") {
            Some(Json::Big(digits)) if !digits.starts_with('-') => usize::MAX,
            Some(value) if value.truthy() => value.int().map_or(1, |hops| usize::try_from(hops.max(1)).unwrap_or(usize::MAX)),
            _ => 1,
        },
        burst_requests: at.number("server.burst.requests")?,
        burst_seconds: at.number("server.burst.seconds")?,
        probe_misses: at.number("server.probe.misses")?,
        probe_seconds: at.number("server.probe.seconds")?,
        touch: at.float_or_zero("server.touch_seconds")?,
        blocked_recorded: at.int_or_zero("server.blocked_recorded_per_minute")?,
        blocked_recheck: at.float_or_zero("server.blocked_recheck_seconds")?,
        max_wait: at.float_or_zero("server.max_wait_ms")? / 1000.0,
        max_wait_said: at.find("server.max_wait_ms").cloned().unwrap_or(Json::Int(0)),
        overload_deny: overload_said.as_str() == Some("deny"),
        overload_said,
        decoys_enabled: at.truthy("server.decoys.enabled"),
        learning: at.need("learning.enabled")?.truthy(),
        corpus_sample: at.number("learning.corpus_sample")?,
        normal_window: at.need("learning.normal_window_seconds")?.float().ok_or("'learning.normal_window_seconds' is not a number")?,
        corpus_size: at.int("learning.corpus_size")?,
        corpus_windows: at.int("learning.corpus_windows")?,
        corpus_per_client: at.int("learning.corpus_per_client")?,
        established_requests: at.number("learning.established_requests")?,
        established_seconds: at.number("learning.established_seconds")?,
        standing_recovery: at.number("learning.standing_recovery_seconds")?,
        clean_quorum: at.int("learning.clean_quorum")?,
        pass_budget: at.int("learning.clean_pass_budget")?,
        pass_window: at.number("learning.clean_pass_window_seconds")?,
        antibody_ttl: at.number("learning.antibody_ttl_seconds")?,
        contain_while_observing: at.truthy("learning.contain_while_observing"),
        notify_from,
        honeytokens,
    })
}

fn rule(data: &Json) -> Result<Rule, String> {
    let id = data.get("id").and_then(Json::as_str).ok_or("a rule has no id")?;
    let text = |key: &str, default: &str| match data.get(key) {
        None => Ok(default.to_string()),
        Some(Json::Str(value)) => Ok(value.clone()),
        Some(_) => Err(format!("rule {id}: '{key}' is not text")),
    };
    let action = text("action", "deny")?;
    if rank(&action).is_none() {
        return Err(format!("rule {id}: unknown action '{action}'"));
    }
    let origin = text("origin", "innate")?;
    let danger = match data.get("danger") {
        None => 0.0,
        Some(value) => value.number().ok_or(format!("rule {id}: 'danger' is not a number"))?,
    };
    let taxonomy = match data.get("taxonomy") {
        None => Vec::new(),
        some => strings(some, "taxonomy").map_err(|error| format!("rule {id}: {error}"))?,
    };
    let tree = data.get("match").ok_or(format!("rule {id} has no match"))?.to_serde();
    let matcher = Matcher::compile(&tree);
    let not_portable = matcher.portable().err().map(|unportable| unportable.0);
    Ok(Rule {
        id: id.to_string(),
        title: text("title", "")?,
        action,
        danger,
        learned: learned(&origin),
        origin,
        taxonomy,
        observing: text("state", "active")? == "observing",
        proven: data.get("proven").is_some_and(Json::truthy),
        untrusted_only: AtomicBool::new(text("scope", "all")? == "untrusted"),
        matcher,
        not_portable,
    })
}

impl Published {
    pub fn parse(text: &str) -> Result<Published, String> {
        let policy = pyjson::loads(text)?;
        let format = if policy.get("engine").and_then(|v| v.get("web_profile")).is_some() { 2 } else { FORMAT };
        if policy.get("format").and_then(Json::int) != Some(format) {
            return Err(format!("'format' is not {format}"));
        }
        let engine = policy.get("engine").ok_or("there is no 'engine': the policy was written by an `immunity` that does not publish for an engine at the edge")?;
        let listed = engine.get("rules").and_then(Json::as_list).ok_or("'engine.rules' is not a list")?;
        let rules = listed.iter().map(rule).collect::<Result<Vec<Rule>, String>>()?;
        let trees: Vec<serde_json::Value> = listed.iter().map(|data| data.get("match").map_or(serde_json::Value::Null, Json::to_serde)).collect();
        let index = Index::new(&trees.iter().collect::<Vec<&serde_json::Value>>());
        Ok(Published {
            web_profile: engine.get("web_profile").map(|v| crate::web_profile::Model::parse(v.to_serde())
                .ok_or("invalid web profile")).transpose()?,
            version: policy.get("rules_version").cloned().unwrap_or(Json::Int(0)),
            config: config(&policy)?,
            rules,
            index,
            decoy_paths: strings(engine.get("decoy_paths"), "engine.decoy_paths")?.into_iter().collect(),
            sensitive: strings(engine.get("sensitive"), "engine.sensitive")?,
            tokens: Tokens::new(strings(engine.get("token_forms"), "engine.token_forms")?),
        })
    }

    pub fn read(path: &Path) -> Result<Published, String> {
        let text = std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
        Published::parse(&text).map_err(|error| format!("{}: {error}", path.display()))
    }

    /// The rule with this id now only applies to clients without standing.
    pub fn narrow(&self, id: &str) {
        for rule in self.rules.iter().filter(|rule| rule.id == id) {
            rule.untrusted_only.store(true, Ordering::Release);
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const POLICY: &str = r#"{
        "format": 1, "generated": 1797009031.2, "refer_all": [], "blocked": {}, "suspect": [], "decoys": ["/.env"],
        "tokens": [], "burst": {"requests": 60, "seconds": 10.0}, "rules": [], "legacy_entities": [],
        "secret_headers": [], "secret_params": [], "rules_version": 1797009000.5,
        "config": {
            "mode": "enforce",
            "stages": {"watch": 25, "quarantine": 60, "blocked": 100, "half_life_seconds": 1800, "hold_seconds": 900,
                       "block_seconds": 900, "block_max_seconds": 86400},
            "fever": {"trigger": 5, "window_seconds": 300, "duration_seconds": 900, "multiplier": 1.5},
            "server": {"sensitive_prefixes": ["/admin"], "tarpit_ms": 1500, "burst": {"requests": 60, "seconds": 10},
                       "probe": {"misses": 15, "seconds": 60}, "touch_seconds": 60, "blocked_recorded_per_minute": 30,
                       "blocked_recheck_seconds": 2, "max_wait_ms": 50, "overload": "allow",
                       "decoys": {"enabled": true, "paths": ["/.env"]}},
            "learning": {"enabled": true, "established_seconds": 600, "established_requests": 5,
                         "standing_recovery_seconds": 604800, "clean_quorum": 2, "clean_pass_budget": 5,
                         "clean_pass_window_seconds": 86400, "antibody_ttl_seconds": 2592000, "corpus_size": 5000,
                         "corpus_per_client": 200, "corpus_sample": 1.0, "normal_window_seconds": 7200,
                         "corpus_windows": 12, "contain_while_observing": false},
            "notify": {"min_stage": "quarantine"},
            "honeytokens": ["faa668b471eadea47ee3aaaa", "zmfhnjy4yjq3mwvhbbbb"]
        },
        "engine": {
            "rules": [
                {"id": "innate.srv.sqli", "title": "SQL injection", "match": {"any": [{"field": "target", "op": "regex", "value": "\\bunion\\s+select\\b"}]},
                 "surface": "server", "action": "deny", "danger": 40, "labels": [], "taxonomy": ["CWE-89"], "origin": "innate",
                 "state": "active", "note": "", "scope": "all", "proven": false},
                {"id": "ab_1", "title": "Export in raw format", "match": {"all": [{"field": "route", "value": "/api/export"}, {"field": "args", "op": "has", "value": "fmt=raw"}]},
                 "surface": "server", "action": "deny", "danger": 30.5, "labels": [], "taxonomy": [], "origin": "defender",
                 "state": "observing", "note": "", "scope": "untrusted", "proven": true}
            ],
            "decoy_paths": ["/.env"], "sensitive": ["/admin"], "token_forms": ["faa668b471eadea47ee3aaaa", "zmfhnjy4yjq3mwvhbbbb"]
        }
    }"#;

    #[test]
    fn what_was_published_is_read() {
        let published = Published::parse(POLICY).unwrap();
        assert!(published.version.same(&Json::Float(1797009000.5)));
        let config = &published.config;
        assert!(!config.observe);
        assert_eq!((config.watch, config.quarantine, config.blocked), (25.0, 60.0, 100.0));
        assert_eq!((config.max_wait, config.tarpit_ms, config.blocked_recorded), (0.05, 1500, 30));
        assert_eq!((config.max_inspect_bytes, config.trust_forwarded_for), (1_048_576, false));
        let said = POLICY.replace(r#""tarpit_ms": 1500"#, r#""tarpit_ms": 1500, "max_inspect_bytes": 4096, "trust_forwarded_for": true"#);
        let other = Published::parse(&said).unwrap().config;
        assert_eq!((other.max_inspect_bytes, other.trust_forwarded_for), (4096, true));
        // How many proxies stand in front: one, unless a number of one or more is named.
        assert_eq!(config.forwarded_hops, 1);
        for (said, hops) in [("2", 2), ("3.9", 3), ("\"2\"", 2), ("true", 1), ("0", 1), ("-3", 1), ("null", 1), ("\"x\"", 1), ("[2]", 1), ("\"\"", 1), ("0.5", 1)] {
            let policy = POLICY.replace(r#""tarpit_ms": 1500"#, &format!(r#""tarpit_ms": 1500, "forwarded_hops": {said}"#));
            assert_eq!(Published::parse(&policy).unwrap().config.forwarded_hops, hops, "{said}");
        }
        assert_eq!(pyjson::dumps(&config.max_wait_said, true), "50");
        assert!(!config.overload_deny);
        assert_eq!(config.notify_from, 2);
        assert_eq!(published.rules.len(), 2);
        let (first, second) = (&published.rules[0], &published.rules[1]);
        assert_eq!((first.id.as_str(), first.action.as_str(), first.danger, first.learned, first.observing), ("innate.srv.sqli", "deny", 40.0, false, false));
        assert_eq!((second.danger, second.learned, second.observing, second.proven), (30.5, true, true, true));
        assert!(second.untrusted_only.load(Ordering::Acquire) && !first.untrusted_only.load(Ordering::Acquire));
        assert!(published.tokens.occur_in("x zmfhnjy4yjq3mwvhbbbb y") && !published.tokens.occur_in("zmfhnjy4"));
        assert!(published.decoy_paths.contains("/.env"));
        published.narrow("innate.srv.sqli");
        assert!(first.untrusted_only.load(Ordering::Acquire));
    }

    #[test]
    fn a_policy_that_is_not_understood_is_refused() {
        for broken in [
            String::new(),
            "{}".to_string(),
            POLICY.replace(r#""format": 1"#, r#""format": 2"#),
            POLICY.replace(r#""engine": {"#, r#""other": {"#),
            POLICY.replace(r#""action": "deny", "danger": 40"#, r#""action": "shout", "danger": 40"#),
            POLICY.replace(r#""watch": 25, "#, ""),
            POLICY.replace(r#""half_life_seconds": 1800"#, r#""half_life_seconds": "long""#),
            POLICY.replace(r#""token_forms": ["#, r#""token_forms": [5, "#),
        ] {
            assert!(Published::parse(&broken).is_err(), "{broken}");
        }
        // What may be left out, or be empty.
        let lean = POLICY.replace(r#""max_wait_ms": 50, "#, "").replace(r#""notify": {"min_stage": "quarantine"}"#, r#""notify": null"#);
        let published = Published::parse(&lean).unwrap();
        assert_eq!((published.config.max_wait, published.config.notify_from), (0.0, 2));
    }
}
