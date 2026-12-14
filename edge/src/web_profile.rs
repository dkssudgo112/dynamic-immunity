//! Approved local HTTP models exported by dynamic_immunity.innate.web_profile.
//! Model proposals remain outside this process. The numeric stack program and
//! the fixed input limits below must agree with the Python interpreter.

use crate::locks::locked;
use crate::py::hashlib::sha256;
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;

const NAMES: [&str; 19] = [
    "new_route",
    "new_path",
    "schema",
    "new_field",
    "odd",
    "foreign",
    "broken",
    "wider",
    "uncommon",
    "rarity",
    "marks",
    "depth",
    "imbalance",
    "switches",
    "recent",
    "spread",
    "unusual",
    "variants",
    "repeats",
];
const OPS: [&str; 6] = ["+", "-", "*", "//", "min", "max"];
type Stats = [usize; 19];

enum Step {
    Number(usize),
    Field(usize),
    Operator(usize),
}

pub struct Model {
    kind: String,
    salt: Vec<u8>,
    mapping: [u8; 128],
    bands: Vec<usize>,
    orders: Vec<usize>,
    code: Vec<Step>,
    window: f64,
    timed: bool,
    threshold: usize,
    patterns: HashSet<Vec<u8>>,
    transfer: Option<crate::transfer::Node>,
    catalog: HashSet<String>,
    learned: Value,
}

struct Row {
    t: f64,
    route: String,
    shape: String,
    unusual: bool,
}

#[derive(Default)]
pub struct History {
    salt: Vec<u8>,
    clients: HashMap<String, (u64, VecDeque<Row>)>,
    recency: std::collections::BTreeSet<(u64, String)>,
    sequence: u64,
}

fn bytes(hex: &str) -> Option<Vec<u8>> {
    if !hex.is_ascii() || hex.len() % 2 != 0 {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

fn numbers(value: &Value, count: usize, limit: usize) -> Option<Vec<usize>> {
    let a: Vec<usize> = value
        .as_array()?
        .iter()
        .map(|x| usize::try_from(x.as_u64()?).ok())
        .collect::<Option<_>>()?;
    (!a.is_empty()
        && a.len() <= count
        && a[0] > 0
        && a.last()? <= &limit
        && a.windows(2).all(|w| w[0] < w[1]))
    .then_some(a)
}

fn digest(salt: &[u8], value: &str) -> String {
    short(&[salt, &[0], value.as_bytes()].concat())
}
fn short(value: &[u8]) -> String {
    sha256(value)[..32].to_string()
}

fn schema(args: &[(String, Vec<u8>)]) -> String {
    let mut keys: Vec<&str> = args.iter().map(|(k, _)| k.as_str()).collect();
    keys.sort_unstable();
    short(keys.join("\0").as_bytes())
}
fn contains(seq: &Value, text: &str) -> bool {
    seq.as_array()
        .is_some_and(|v| v.iter().any(|item| item.as_str() == Some(text)))
}
fn skeleton(text: &str, limit: usize) -> Vec<u8> {
    text.chars()
        .take(limit)
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' => b'a',
            '0'..='9' => b'0',
            ' '..='~' => c as u8,
            _ => b'u',
        })
        .collect()
}
fn field<'a>(view: &'a Value, key: &str) -> &'a str {
    view.get(key).and_then(Value::as_str).unwrap_or("")
}
fn shape(value: &[u8], stats: &mut Stats, tokens: &[u8]) {
    stats[13] = stats[13].max(tokens.len().min(64));
    let mut marks = [false; 128];
    let mut stack = Vec::new();
    let mut bad = 0;
    for &ch in value {
        match ch {
            b'0' | b'a' | b'u' | b' ' => continue,
            b'(' | b'[' | b'{' => {
                stack.push(ch);
                stats[11] = stats[11].max(stack.len().min(16));
            }
            b')' | b']' | b'}' => {
                if !matches!(
                    (stack.pop(), ch),
                    (Some(b'('), b')') | (Some(b'['), b']') | (Some(b'{'), b'}')
                ) {
                    bad += 1;
                }
            }
            _ => {}
        }
        marks[ch as usize] = true;
    }
    stats[10] = stats[10].max(marks.iter().filter(|v| **v).count());
    stats[12] = stats[12].max((bad + stack.len()).min(16));
}

impl Model {
    pub fn parse(raw: Value) -> Option<Self> {
        if raw["version"].as_u64()? != 1 {
            return None;
        }
        let salt = bytes(raw["salt"].as_str()?)?;
        if salt.len() != 32 {
            return None;
        }
        let mut model = Model {
            kind: raw["kind"].as_str()?.to_owned(),
            salt,
            mapping: [0; 128],
            bands: vec![],
            orders: vec![],
            code: vec![],
            window: 0.,
            timed: false,
            threshold: 0,
            patterns: HashSet::new(),
            transfer: None,
            catalog: HashSet::new(),
            learned: Value::Null,
        };
        if model.kind == "transfer" {
            model.transfer = Some(crate::transfer::Node::parse(&raw["patterns"])?);
            return Some(model);
        }
        if model.kind == "contract" {
            for s in raw["schemas"].as_array()? {
                model.catalog.insert(s.as_str()?.to_string());
            }
            return (1..=1024).contains(&model.catalog.len()).then_some(model);
        }
        for ch in b"au0 !\"#$%&'()*+,-./:;<=>?@[\\]^_\x60{|}~" {
            let v = raw["mapping"][(*ch as char).to_string()].as_u64()?;
            if v >= 36 {
                return None;
            }
            model.mapping[*ch as usize] = v as u8;
        }
        model.bands = numbers(&raw["bands"], 5, 128)?;
        model.orders = numbers(&raw["orders"], 3, 5)?;
        if model.kind == "patterns" {
            for part in raw["fragments"].as_array()? {
                let literal = bytes(part.as_str()?)?;
                if literal.first() != Some(&b'v') || !(5..=15).contains(&literal.len()) {
                    return None;
                }
                model.patterns.insert(literal[1..].to_vec());
            }
            return (1..=48).contains(&model.patterns.len()).then_some(model);
        }
        if model.kind != "context" {
            return None;
        }
        let mut depth = 0;
        for v in raw["code"].as_array()? {
            if let Some(n) = v.as_u64() {
                if n > 1000 {
                    return None;
                }
                model.code.push(Step::Number(n as usize));
                depth += 1;
            } else if let Some(i) = NAMES.iter().position(|s| Some(*s) == v.as_str()) {
                model.timed |= i >= 14;
                model.code.push(Step::Field(i));
                depth += 1;
            } else {
                if depth < 2 {
                    return None;
                }
                let i = OPS.iter().position(|s| Some(*s) == v.as_str())?;
                model.code.push(Step::Operator(i));
                depth -= 1;
            }
        }
        if depth != 1 || model.code.len() > 96 {
            return None;
        }
        if let Some(value) = raw.get("use_history") {
            model.timed &= value.as_bool()?;
        }
        model.window = raw["window"].as_f64()?;
        model.threshold = usize::try_from(raw["threshold"].as_u64()?).ok()?;
        if !(1.0..=600.0).contains(&model.window) || !(1..=1000001).contains(&model.threshold) {
            return None;
        }
        for key in ["routes", "fields", "path", "vocab"] {
            raw.get("profile")?.get(key)?.as_object()?;
        }
        model.learned = raw["profile"].clone();
        Some(model)
    }

    fn score(&self, stats: &Stats) -> usize {
        let mut stack = Vec::<usize>::new();
        for step in &self.code {
            match *step {
                Step::Number(n) => stack.push(n),
                Step::Field(i) => stack.push(stats[i]),
                Step::Operator(i) => {
                    let b = stack.pop().unwrap();
                    let a = stack.pop().unwrap();
                    stack.push(
                        match i {
                            0 => a + b,
                            1 => a.saturating_sub(b),
                            2 => a.saturating_mul(b),
                            3 => a / b.max(1),
                            4 => a.min(b),
                            _ => a.max(b),
                        }
                        .min(1_000_000),
                    );
                }
            }
        }
        stack[0]
    }

    fn project(&self, value: &[u8]) -> Vec<u8> {
        let mut start = 0;
        let mut result = Vec::new();
        while start < value.len() {
            let class = self.mapping[value[start] as usize];
            let mut end = start + 1;
            while end < value.len() && self.mapping[value[end] as usize] == class {
                end += 1;
            }
            let band = self.bands.partition_point(|&v| v < end - start);
            result.push(6 * class + band as u8);
            start = end;
        }
        result
    }

    fn fragments(&self, tokens: &[u8]) -> HashSet<String> {
        use std::fmt::Write;
        let mut result = HashSet::new();
        let stream = [&[254], tokens, &[255]].concat();
        for &order in &self.orders {
            for slice in stream.windows(order) {
                let mut key = String::with_capacity(order * 2);
                for byte in slice {
                    let _ = write!(key, "{byte:02x}");
                }
                result.insert(key);
            }
        }
        result
    }

    fn measure(&self, slot: &Value, stats: &mut Stats, value: &[u8], tokens: &[u8]) {
        shape(value, stats, tokens);
        if slot["n"].as_u64().unwrap_or(0) < 20 {
            return;
        }
        if !slot["forms"].is_null() && !contains(&slot["forms"], &short(tokens)) {
            stats[4] = 1;
        }
        let known = slot["alphabet"].as_array();
        let missing: HashSet<_> = tokens
            .iter()
            .map(|t| t / 6)
            .filter(|x| !known.is_some_and(|a| a.iter().any(|n| n.as_u64() == Some(*x as u64))))
            .collect();
        stats[5] = stats[5].max(missing.len());
        if !slot["grammar"].is_null() {
            let broken = self
                .fragments(tokens)
                .iter()
                .filter(|s| !contains(&slot["grammar"], s))
                .count();
            stats[6] = stats[6].max(broken.min(32));
        }
        stats[7] = stats[7].max(
            value
                .len()
                .saturating_sub(slot["width"].as_u64().unwrap_or(0) as usize)
                .min(16),
        );
    }

    pub fn matches(
        &self,
        view: &Value,
        principal: &str,
        now: f64,
        history: &Mutex<History>,
    ) -> bool {
        if let Some(matcher) = &self.transfer {
            return matcher.matches(view);
        }
        let mut args = Vec::new();
        if let Some(values) = view.get("args").and_then(Value::as_array) {
            for name_value in values.iter().take(32).filter_map(Value::as_str) {
                let (name, value) = name_value.split_once('=').unwrap_or((name_value, ""));
                args.push((digest(&self.salt, name), skeleton(value, 256)));
            }
        }
        if args.is_empty() {
            for name in ["query", "body"] {
                let value = field(view, name);
                if !value.is_empty() {
                    args.push((name.to_string(), skeleton(value, 256)));
                }
            }
        }
        if self.kind == "patterns" {
            return args.iter().any(|(_, value)| {
                let tokens = self.project(value);
                let stream = [&[254], tokens.as_slice(), &[255]].concat();
                let order = *self.orders.last().unwrap();
                [3, 6, 9]
                    .iter()
                    .any(|d| stream.windows(order + d).any(|s| self.patterns.contains(s)))
            });
        }
        let method: String = field(view, "method").chars().take(32).collect();
        let template: String = field(view, "route").chars().take(512).collect();
        let route = digest(&self.salt, &format!("{method}\0{template}"));
        if self.kind == "contract" {
            return !self.catalog.contains(&format!("{route}/{}", schema(&args)));
        }
        let mut stats = [0; 19];
        let path = skeleton(field(view, "path"), 512);
        let mut tokens = self.project(&path);
        let path_slot = &self.learned["path"];
        if !path_slot["forms"].is_null() && !contains(&path_slot["forms"], &short(&tokens)) {
            stats[1] = 1;
        }
        self.measure(path_slot, &mut stats, &path, &tokens);
        let routes = &self.learned["routes"];
        let entry = &routes[&route];
        if entry.is_null() && routes.as_object().unwrap().len() < 65536 {
            stats[0] = 1;
        }
        let supported = entry["n"].as_u64().unwrap_or(0) >= 20 && !entry["schemas"].is_null();
        if supported && !contains(&entry["schemas"], &schema(&args)) {
            stats[2] = 1;
        }
        let vocab = &self.learned["vocab"];
        for (key, value) in &args {
            let t = self.project(value);
            if self.timed {
                tokens.push(255);
                tokens.extend(&t);
            }
            let slot = &self.learned["fields"][format!("{route}/{key}")];
            self.measure(slot, &mut stats, value, &t);
            if slot.is_null() && supported {
                stats[3] = 1;
            }
            if !vocab.as_object().unwrap().is_empty() {
                let parts = self.fragments(&t);
                let unseen = parts
                    .iter()
                    .filter(|s| vocab.get(s.as_str()).is_none())
                    .count();
                stats[8] = stats[8].max(unseen.min(32));
                stats[9] = stats[9].max(100 * unseen / parts.len().max(1));
            }
        }
        let unusual = stats[..10].iter().any(|v| *v != 0);
        if self.timed && !matches!(principal, "" | "ip:0.0.0.0" | "ip:::" | "ip:") {
            let client = digest(&self.salt, principal);
            let row = Row {
                t: now,
                route,
                shape: short(&tokens),
                unusual,
            };
            locked(history).update(self, client, row, &mut stats);
        }
        unusual && self.score(&stats) >= self.threshold
    }
}

impl History {
    fn update(&mut self, model: &Model, client: String, row: Row, stats: &mut Stats) {
        if self.salt != model.salt {
            self.clients.clear();
            self.recency.clear();
            self.salt = model.salt.clone();
        }
        if let Some((previous, _)) = self.clients.get(&client) {
            self.recency.remove(&(*previous, client.clone()));
        } else if self.clients.len() >= 4096 {
            if let Some((_, old)) = self.recency.pop_first() {
                self.clients.remove(&old);
            }
        }
        self.sequence += 1;
        self.recency.insert((self.sequence, client.clone()));
        let entry = self.clients.entry(client).or_default();
        entry.0 = self.sequence;
        let history = &mut entry.1;
        if history.back().is_some_and(|r| r.t > row.t) {
            history.clear();
        }
        while history.front().is_some_and(|r| r.t < row.t - model.window) {
            history.pop_front();
        }
        let mut routes = HashSet::new();
        let mut shapes = HashSet::new();
        for prior in history.iter().filter(|p| p.t < row.t) {
            stats[14] += 1;
            routes.insert(&prior.route);
            stats[16] += usize::from(prior.unusual);
            if prior.route == row.route {
                shapes.insert(&prior.shape);
                stats[18] += 1;
            }
        }
        stats[15] = routes.len();
        stats[17] = shapes.len();
        if history.len() >= 64 {
            history.pop_front();
        }
        history.push_back(row);
    }
}
