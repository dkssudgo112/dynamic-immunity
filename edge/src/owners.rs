//! Whose records the application hands out and what is only for administrators, learned from its answers: `owners.py`.
//!
//! The proxy reads the JSON answers to signed-in clients when `server.owners.mode` is `observe` or `enforce`. What is learned, how,
//! and what is made of it is described in `owners.py`; this is the same, step by step, on the same two tables of the store
//! (`owner_answers`, `owner_asked`) and with the same key, so that either proxy goes on where the other stopped. What it found is
//! written to `edge/crossings.jsonl`, from which the Python side keeps the list of weak spots (`edge.crossings`).

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::engine::{payload, Event};
use crate::py::{hashlib, json as pyjson_in, text};
use crate::pyjson;
use crate::reader::{self, SECRET_HEADERS};
use crate::store::{Db, Outcome};
use crate::world::World;

/// `owners.MOST`: bytes of an answer that is read.
pub const MOST: usize = 262_144;
const FIELDS: usize = 60;
const LONG: usize = 64;
const DEEP: usize = 4;
const LISTS: usize = 8;
const SEVERAL: usize = 8;
const PEOPLE: usize = 3;
const ANSWERS: i64 = 8;
const AGREE: f64 = 0.8;
const OFTEN: i64 = 3;
const CROSSES: f64 = 0.3;
const FRESH: Duration = Duration::from_secs(60);
const AGAIN: f64 = 600.0;
const ROWS: i64 = 100_000;
const PLENTY: usize = 10_000;
const MIXED: &str = "*";
const MANY: &str = "!";
const USE: &str = "#";
const SENT: &str = "header:";
const TOGETHER: &str = "~";
const SERVED: &str = "served";
const TURNED: &str = "turned away";
const SETTLED: i64 = 30;
const ROLE: [&str; 12] = [
    "role", "roles", "user_role", "userrole", "usertype", "user_type", "account_type", "accounttype", "access_level", "is_admin", "isadmin", "admin",
];
const RANK: [&str; 8] = ["admin", "administrator", "administrators", "superadmin", "superuser", "root", "sysadmin", "true"];
const RESERVED: [&str; 9] = ["admin", "admins", "administrator", "administrators", "administration", "superadmin", "superuser", "sysadmin", "backoffice"];
const CLAIM: [&str; 21] = [
    "role", "roles", "admin", "user", "username", "userid", "uid", "group", "groups", "identity", "principal", "permission", "permissions", "privilege",
    "privileges", "office", "tenant", "account", "subject", "impersonate", "sudo",
];
/// `events._USUAL_HEADERS`: headers that browsers, clients and proxies send by themselves.
const USUAL: [&str; 49] = [
    "host", "user-agent", "accept", "accept-language", "accept-encoding", "accept-charset", "content-type", "content-length", "content-encoding",
    "content-language", "transfer-encoding", "connection", "keep-alive", "upgrade", "upgrade-insecure-requests", "referer", "origin", "cache-control",
    "pragma", "range", "if-range", "if-match", "if-none-match", "if-modified-since", "if-unmodified-since", "expect", "te", "trailer", "dnt", "via",
    "forwarded", "priority", "save-data", "date", "from", "x-requested-with", "x-real-ip", "x-request-id", "x-correlation-id", "x-amzn-trace-id",
    "traceparent", "tracestate", "x-csrf-token", "x-xsrf-token", "x-user-agent", "x-grpc-web", "content-disposition", "idempotency-key", "proxy-connection",
];
const USUAL_STARTS: [&str; 5] = ["sec-", "x-forwarded-", "cf-", "x-b3-", "access-control-"];
/// The file starts again at this size, as `edge/shadow.jsonl` does: the other side has read it long before.
const MAX_CROSSINGS: u64 = 4 * 1024 * 1024;
/// How long learning waits for the store. The answer waits with it, and a lesson that is lost comes again.
const PATIENCE: Duration = Duration::from_millis(250);

/// The short values in an answer by where they stand, in the order they were found (`fields`).
pub type Found = Vec<(String, HashSet<String>)>;
/// A question to the application in the client's name, and its answer.
pub type Ask<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Something that is not for the client: `Owners._report`.
#[derive(Debug, PartialEq)]
pub struct Crossing {
    pub why: String,
    pub kind: &'static str,
    pub title: &'static str,
    pub answer: usize,
}

/// A `Counter` that remembers the order its keys came in, which decides between two that are equally common.
#[derive(Default, Clone)]
struct Tally(Vec<(String, i64)>, HashMap<String, usize>);

impl Tally {
    fn add(&mut self, value: &str, n: i64) {
        match self.1.get(value) {
            Some(&at) => self.0[at].1 += n,
            None => {
                self.1.insert(value.to_string(), self.0.len());
                self.0.push((value.to_string(), n));
            }
        }
    }

    fn of(&self, value: &str) -> i64 {
        self.1.get(value).map_or(0, |&at| self.0[at].1)
    }

    fn sum(&self) -> i64 {
        self.0.iter().map(|(_, n)| n).sum()
    }

    /// `most_common(1)` among the values that `counts` lets through.
    fn most(&self, counts: impl Fn(&str) -> bool) -> Option<(&str, i64)> {
        let mut best: Option<(&str, i64)> = None;
        for (value, n) in self.0.iter().filter(|(value, _)| counts(value)) {
            if best.is_none_or(|(_, most)| *n > most) {
                best = Some((value, *n));
            }
        }
        best
    }
}

/// A `dict` in the order its keys came in.
struct Ordered<K, V>(Vec<(K, V)>, HashMap<K, usize>);

impl<K, V> Default for Ordered<K, V> {
    fn default() -> Self {
        Ordered(Vec::new(), HashMap::new())
    }
}

impl<K: Clone + Eq + std::hash::Hash, V: Default> Ordered<K, V> {
    fn at(&mut self, key: &K) -> &mut V {
        let place = match self.1.get(key) {
            Some(&place) => place,
            None => {
                self.1.insert(key.clone(), self.0.len());
                self.0.push((key.clone(), V::default()));
                self.0.len() - 1
            }
        };
        &mut self.0[place].1
    }

    fn get(&self, key: &K) -> Option<&V> {
        self.1.get(key).map(|&place| &self.0[place].1)
    }
}

type Homes = HashMap<String, HashMap<String, String>>;
/// What each question got whom, by the words of the question and the field of the answer.
type Asked = Ordered<(String, String), Ordered<String, String>>;

#[derive(Default)]
struct State {
    homes: Homes,
    owned: HashMap<String, Vec<(String, HashSet<String>)>>,
    belong: HashMap<String, HashSet<String>>,
    introduced: HashMap<(String, String), f64>,
    told: Homes,
    fair: HashMap<String, Vec<(String, String)>>,
    read_at: Option<Instant>,
    roles: Vec<(String, String)>,
    served: HashMap<String, HashMap<String, HashSet<String>>>,
    headers: HashSet<String>,
    answers: i64,
    lofty: HashMap<(String, String), HashSet<String>>,
}

pub struct Owners {
    pub enforces: bool,
    key: Vec<u8>,
    ranks: HashMap<&'static str, HashSet<String>>,
    world: Arc<dyn World>,
    store: Mutex<Db>,
    state: Mutex<State>,
    crossings: Mutex<Option<File>>,
    path: PathBuf,
}

fn locked<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// `owners.name`: what a field is called, wherever it stands.
pub fn name(field: &str) -> String {
    let last = field.rsplit('.').next().unwrap_or("");
    text::lower(last.strip_suffix("[]").unwrap_or(last)).into_owned()
}

/// `owners.fields`.
pub fn fields(answer: &[u8]) -> Found {
    let Ok(text) = std::str::from_utf8(answer) else { return Vec::new() };
    let Some(tree) = pyjson_in::loads(text.strip_prefix('\u{feff}').unwrap_or(text), DEEP + 1 + LISTS + 1) else { return Vec::new() };
    let mut out = Vec::new();
    walk(&tree, "", 0, &mut out);
    out
}

fn walk(node: &pyjson_in::Tree, path: &str, depth: usize, out: &mut Found) {
    use pyjson_in::Tree;
    let value = match node {
        Tree::List(items) => {
            if path.matches("[]").count() < LISTS {
                let below = format!("{path}[]");
                items.iter().take(500).for_each(|one| walk(one, &below, depth, out));
            }
            return;
        }
        Tree::Object(members) => {
            if depth <= DEEP {
                members.iter().take(FIELDS).for_each(|(key, value)| walk(value, &format!("{path}.{}", text::prefix(key, LONG)), depth + 1, out));
            }
            return;
        }
        Tree::Bool(is) if is_role(&name(path)) => if *is { "true" } else { "false" }.to_string(),
        Tree::Text(said) | Tree::Integer(said) => said.clone(),
        _ => return,
    };
    if value.is_empty() || text::len(&value) > LONG {
        return;
    }
    match out.iter().position(|(known, _)| known == path) {
        Some(at) => {
            out[at].1.insert(value);
        }
        None if out.len() < FIELDS => out.push((path.to_string(), HashSet::from([value]))),
        None => {}
    }
}

/// `owners.identity`: whom the application takes the client for, as a digest of the credentials.
pub fn identity(view: &Value) -> &str {
    let headers = view.get("headers");
    ["authorization", "cookie", "x-api-key"].iter().filter_map(|name| headers?.get(name)?.as_str()).find(|value| !value.is_empty()).unwrap_or("")
}

/// The names of `events.unusual_headers(view)`.
fn unusual(view: &Value) -> impl Iterator<Item = &str> {
    view.get("headers").and_then(Value::as_object).into_iter().flat_map(|headers| headers.keys()).map(String::as_str).filter(|name| {
        !USUAL.contains(name) && !SECRET_HEADERS.contains(name) && !USUAL_STARTS.iter().any(|start| name.starts_with(start))
    })
}

fn says(text: &str, ends: &[char], words: &[&str]) -> bool {
    text.split(ends).any(|part| words.contains(&part))
}

fn hmac(key: &[u8], message: &[u8]) -> String {
    let bytes = |hex: String| (0..hex.len() / 2).map(|at| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).unwrap_or(0)).collect::<Vec<u8>>();
    let mut block = [0u8; 64];
    block[..key.len().min(64)].copy_from_slice(&key[..key.len().min(64)]);
    let inner: Vec<u8> = block.iter().map(|byte| byte ^ 0x36).chain(message.iter().copied()).collect();
    let outer: Vec<u8> = block.iter().map(|byte| byte ^ 0x5c).chain(bytes(hashlib::sha256(&inner))).collect();
    hashlib::sha256(&outer)
}

impl Owners {
    /// `home` is that of the installation. The key is made by the Python side, before it starts this program.
    pub fn open(home: &Path, enforces: bool, world: Arc<dyn World>) -> Result<Owners, String> {
        let file = home.join("immunity.db.users-key");
        let plain = std::fs::symlink_metadata(&file).is_ok_and(|data| data.is_file());
        let key = std::fs::read(&file).ok().filter(|key| plain && key.len() == 32).ok_or_else(|| {
            format!("server.owners.mode is on and {} is not there or not whole; write it with: immunity edge policy --write", file.display())
        })?;
        let store = Db::open(&home.join("immunity.db"), &world)?;
        store.wait_at_most(Some(PATIENCE));
        store.owner_values("", "", "").map_err(|fault| format!("the store keeps no answers: {}", fault.0))?;
        let mut owners = Owners {
            enforces,
            key,
            ranks: HashMap::new(),
            world,
            store: Mutex::new(store),
            state: Mutex::new(State::default()),
            crossings: Mutex::new(None),
            path: home.join("edge").join("crossings.jsonl"),
        };
        for called in ROLE {
            let spelled = RANK.iter().flat_map(|word| [word.to_string(), word.to_uppercase(), word[..1].to_uppercase() + &word[1..]]);
            let ranks = spelled.map(|word| owners.digest(called, &word)).collect();
            owners.ranks.insert(called, ranks);
        }
        Ok(owners)
    }

    /// `digest(called, value)`, and `client` for the one value a client is known by.
    fn digest(&self, called: &str, value: &str) -> String {
        self.mac(&[called, value])
    }

    fn client(&self, view: &Value) -> String {
        self.mac(&[identity(view)])
    }

    fn mac(&self, values: &[&str]) -> String {
        let mut raw = String::from("[");
        for (at, value) in values.iter().enumerate() {
            if at > 0 {
                raw.push(',');
            }
            pyjson::write_str(&mut raw, value, true);
        }
        raw.push(']');
        hmac(&self.key, raw.as_bytes())[..16].to_string()
    }

    // ── learning ──────────────────────────────────────────
    /// One answer to an ordinary request. `query` is the query as it was sent.
    fn learn(&self, event: &Event, query: &str, found: &Found) -> Outcome<()> {
        let view = &event.view;
        let (who, page, now) = (self.client(view), route(view), self.world.now());
        let path = view.get("path").and_then(Value::as_str).unwrap_or("");
        let ask = if query.is_empty() { path.to_string() } else { format!("{path}?{query}") };
        let asks = view.get("method").and_then(Value::as_str) == Some("GET") && view.get("_kept").is_none() && !ask.is_empty() && text::len(&ask) <= 300;
        let store = locked(&self.store);
        store.begin()?;
        let done = (|| {
            store.owner_answer(page, USE, &who, SERVED, now)?;
            for header in unusual(view) {
                store.owner_answer("", &format!("{SENT}{}", text::prefix(header, LONG)), &who, SERVED, now)?;
            }
            if asks {
                for (field, values) in found.iter().filter(|(_, values)| values.len() <= SEVERAL) {
                    let mut all: Vec<String> = values.iter().map(|value| self.digest(&name(field), value)).collect();
                    all.sort_unstable();
                    store.owner_asked(&ask, &format!("{field}{TOGETHER}"), &who, &all.join(","), now)?;
                }
            }
            for (field, values) in found {
                let mut value = match (values.len(), values.iter().next()) {
                    (1, Some(only)) => self.digest(&name(field), only),
                    _ => MIXED.to_string(),
                };
                let have = store.owner_values(page, field, &who)?;
                if have.iter().any(|known| known == MANY) {
                    continue;
                }
                if !have.contains(&value) && have.len() >= SEVERAL {
                    store.owner_forget(page, field, &who)?;
                    value = MANY.to_string();
                }
                store.owner_answer(page, field, &who, &value, now)?;
                if asks && value != MIXED && value != MANY {
                    store.owner_asked(&ask, field, &who, &value, now)?;
                }
            }
            Ok(())
        })();
        match done {
            Ok(()) => store.commit(),
            Err(fault) => {
                store.rollback();
                Err(fault)
            }
        }
    }

    /// The application itself refused an ordinary request of a signed-in client.
    pub fn turned_away(&self, event: &Event) {
        if !identity(&event.view).is_empty() {
            let _ = locked(&self.store).owner_answer(route(&event.view), USE, &self.client(&event.view), TURNED, self.world.now());
        }
    }

    /// Work out homes and owners from the record, once a minute.
    fn read(&self, state: &mut State) -> Outcome<()> {
        if state.read_at.is_some_and(|at| at.elapsed() < FRESH) {
            return Ok(());
        }
        let (rows, questions) = {
            let store = locked(&self.store);
            (store.owner_answers(ROWS)?, store.owner_questions(ROWS)?)
        };
        let mut by_name: Ordered<(String, String), Tally> = Ordered::default();
        let mut by_page: Ordered<(String, String), Ordered<String, Tally>> = Ordered::default();
        let (mut served, mut headers, mut answers): (HashMap<String, HashMap<String, HashSet<String>>>, _, _) = (HashMap::new(), HashSet::new(), 0);
        for (page, field, who, value, n) in rows {
            if field == USE {
                served.entry(page).or_default().entry(value).or_default().insert(who);
                answers += n;
            } else if let Some(header) = field.strip_prefix(SENT) {
                headers.insert(header.to_string());
            } else {
                by_name.at(&(who.clone(), name(&field))).add(&value, n);
                by_page.at(&(page, field)).at(&who).add(&value, n);
            }
        }
        let mut homes: Homes = HashMap::new();
        for ((who, called), seen) in &by_name.0 {
            // A page that shows everybody's records to everybody says nothing about where anybody belongs.
            if seen.of(MANY) > 0 {
                continue;
            }
            let single = seen.sum() - seen.of(MIXED);
            if let Some((value, times)) = seen.most(|value| value != MIXED && value != MANY) {
                if times >= OFTEN && times as f64 >= AGREE * single as f64 {
                    homes.entry(who.clone()).or_default().insert(called.clone(), value.to_string());
                }
            }
        }
        // What the same question got different people says most about where each belongs.
        let mut asked: Asked = Ordered::default();
        for (target, field, who, value) in questions {
            *asked.at(&(target, field)).at(&who) = value;
        }
        let mut votes: Ordered<(String, String), Tally> = Ordered::default();
        for ((_, field), values) in &asked.0 {
            if !field.ends_with(TOGETHER) && values.0.iter().map(|(_, value)| value).collect::<HashSet<_>>().len() > 1 {
                for (who, value) in &values.0 {
                    votes.at(&(who.clone(), name(field))).add(value, 1);
                }
            }
        }
        for (key, seen) in &votes.0 {
            if let Some((value, times)) = seen.most(|_| true) {
                if times as f64 >= AGREE * seen.sum() as f64 && by_name.get(key).map_or(0, |known| known.of(value)) >= OFTEN {
                    homes.entry(key.0.clone()).or_default().insert(key.1.clone(), value.to_string());
                }
            }
        }
        state.fair = fair(&homes, &asked);
        let personal: HashSet<String> = state.fair.values().flatten().map(|(_, field)| name(field)).collect();
        let mut roles: Vec<(i64, usize, &str, &str)> = asked.0.iter()
            .filter(|((_, field), values)| !field.contains("[]") && values.0.len() > 1 && is_role(&name(field)))
            .map(|((target, field), values)| (-(values.0.len() as i64), text::len(target), target.as_str(), field.as_str())).collect();
        roles.sort_unstable();
        state.roles = roles.into_iter().take(3).map(|(_, _, target, field)| (target.to_string(), field.to_string())).collect();
        state.owned.clear();
        for ((page, field), people) in &by_page.0 {
            let called = name(field);
            if !personal.contains(&called) {
                continue;
            }
            let at_home: HashMap<&str, i64> = people.0.iter().filter_map(|(who, seen)| Some((who.as_str(), seen.of(homes.get(who)?.get(&called)?)))).collect();
            let total: i64 = people.0.iter().filter(|(who, _)| at_home.contains_key(who.as_str())).map(|(_, seen)| seen.sum()).sum();
            let several_homes = at_home.keys().map(|who| &homes[*who][&called]).collect::<HashSet<_>>().len() > 1;
            if at_home.len() >= PEOPLE && several_homes && total >= ANSWERS && at_home.values().sum::<i64>() as f64 >= AGREE * total as f64 {
                let crossing = people.0.iter().filter(|(who, seen)| {
                    seen.sum() >= OFTEN && at_home.get(who.as_str()).is_none_or(|n| (*n as f64) < (1.0 - CROSSES) * seen.sum() as f64)
                });
                state.owned.entry(page.clone()).or_default().push((field.clone(), crossing.map(|(who, _)| who.clone()).collect()));
            }
        }
        for (who, known) in &state.told {
            // An introduction says more than what a client has asked for since.
            homes.entry(who.clone()).or_default().extend(known.clone());
        }
        state.belong.clear();
        for (called, value) in homes.values().flatten() {
            state.belong.entry(called.clone()).or_default().insert(value.clone());
        }
        (state.homes, state.served, state.headers, state.answers, state.read_at) = (homes, served, headers, answers, Some(Instant::now()));
        state.lofty.clear();
        for ((target, field), values) in &asked.0 {
            let Some(field) = field.strip_suffix(TOGETHER) else { continue };
            let sets = |rank: bool| -> Vec<HashSet<&str>> {
                values.0.iter().filter(|(who, _)| self.rank(&state.homes, who) == Some(rank)).map(|(_, value)| value.split(',').collect()).collect()
            };
            let (above, below) = (sets(true).into_iter().reduce(|a, b| a.intersection(&b).copied().collect()), sets(false));
            let Some(above) = above.filter(|_| below.len() > 1) else { continue };
            let only: Vec<String> = above.into_iter().filter(|value| !below.iter().any(|seen| seen.contains(value))).map(str::to_string).collect();
            if !only.is_empty() {
                let page = reader::route_of(&text::lower(target.split('?').next().unwrap_or("")));
                state.lofty.entry((page, field.to_string())).or_default().extend(only);
            }
        }
        Ok(())
    }

    // ── administrators ────────────────────────────────────
    /// Whether a client is an administrator, as far as the application has said.
    fn rank(&self, homes: &Homes, who: &str) -> Option<bool> {
        let mut known = homes.get(who)?.iter().filter(|(called, _)| is_role(called)).peekable();
        known.peek()?;
        Some(known.any(|(called, value)| self.ranks.get(called.as_str()).is_some_and(|ranks| ranks.contains(value))))
    }

    /// The same, and the application is asked if it has not said so yet.
    fn ranked(&self, who: &str, ask: Ask) -> Option<bool> {
        let questions = {
            let mut state = locked(&self.state);
            let (known, now) = (self.rank(&state.homes, who), self.world.now());
            let key = (who.to_string(), USE.to_string());
            if known.is_some() || state.roles.is_empty() || state.introduced.get(&key).is_some_and(|at| now - at < AGAIN) {
                return known;
            }
            state.introduced.insert(key, now);
            state.roles.clone()
        };
        for (target, field) in questions {
            if let Some(value) = self.only(&target, &field, &name(&field), ask) {
                let mut state = locked(&self.state);
                tell(&mut state, who, &name(&field), value);
                return self.rank(&state.homes, who);
            }
        }
        None
    }

    /// The one value that an answer has in a field, as it is kept.
    fn only(&self, target: &str, field: &str, called: &str, ask: Ask) -> Option<String> {
        let found = fields(ask(target)?.as_bytes());
        let (_, values) = found.iter().find(|(known, _)| known == field)?;
        values.iter().next().filter(|_| values.len() == 1).map(|value| self.digest(called, value))
    }

    /// How many clients who are known to be no administrators were served on a page, or turned away.
    fn others_like(&self, state: &State, page: &str, how: &str) -> usize {
        state.served.get(page).and_then(|found| found.get(how)).map_or(0, |people| people.iter().filter(|who| self.rank(&state.homes, who) == Some(false)).count())
    }

    /// Why a request should not reach the application at all.
    pub fn entry(&self, event: &Event, ask: Ask) -> Outcome<Option<String>> {
        let view = &event.view;
        if identity(view).is_empty() {
            return Ok(None);
        }
        let (page, who) = (route(view), self.client(view));
        let (strange, reserved) = {
            let mut state = locked(&self.state);
            self.read(&mut state)?;
            let strange = unusual(view).find(|header| says(header, &['_', '-'], &CLAIM) && !state.headers.contains(*header)).filter(|_| state.answers >= SETTLED);
            (strange, says(page, &['/', '_', '.', '-'], &RESERVED) && self.others_like(&state, page, SERVED) == 0)
        };
        if let Some(header) = strange {
            return Ok(Some(format!("the header {} says who the client is, and nobody here ordinarily sends it", text::prefix(header, 60))));
        }
        Ok((reserved && self.ranked(&who, ask) == Some(false)).then(|| "the page is for administrators, and the application says that the client is none".to_string()))
    }

    /// Why an answer is only for administrators, for a client who is none.
    fn above(&self, view: &Value, found: &Found, ask: Ask) -> Option<String> {
        let (page, who) = (route(view), self.client(view));
        let (turned, lofty) = {
            let state = locked(&self.state);
            let turned = self.others_like(&state, page, TURNED) > 1 && self.others_like(&state, page, SERVED) == 0;
            let lofty = found.iter().find(|(field, values)| {
                state.lofty.get(&(page.to_string(), field.clone())).is_some_and(|only| values.iter().any(|value| only.contains(&self.digest(&name(field), value))))
            });
            (turned, lofty.map(|(field, _)| name(field)))
        };
        if (!turned && lofty.is_none()) || self.ranked(&who, ask) != Some(false) {
            return None;
        }
        Some(match lofty {
            Some(called) if !turned => format!("the answer holds a {called} that the same question gets administrators only"),
            _ => "the application turned everybody like this client away here".to_string(),
        })
    }

    // ── judging ───────────────────────────────────────────
    /// Let the application say who a new client is: a question that others asked in the same words and got their own from.
    fn introduce(&self, who: &str, called: &str, ask: Ask) {
        let questions: Vec<(String, String)> = {
            let mut state = locked(&self.state);
            let (key, now) = ((who.to_string(), called.to_string()), self.world.now());
            if state.introduced.get(&key).is_some_and(|at| now - at < AGAIN) {
                return;
            }
            if state.introduced.len() >= PLENTY {
                state.introduced.clear();
                state.told.clear();
            }
            state.introduced.insert(key, now);
            state.fair.get(called).map_or_else(Vec::new, |known| known.iter().take(3).cloned().collect())
        };
        for (target, field) in questions {
            if let Some(value) = self.only(&target, &field, called, ask) {
                tell(&mut locked(&self.state), who, called, value);
                return;
            }
        }
    }

    /// The field that gives somebody else's records away.
    fn crossing(&self, view: &Value, found: &Found, ask: Ask) -> Outcome<Option<String>> {
        let who = self.client(view);
        let here: Vec<String> = {
            let mut state = locked(&self.state);
            self.read(&mut state)?;
            let owned = state.owned.get(route(view)).into_iter().flatten();
            owned.filter(|(field, several)| !several.contains(&who) && found.iter().any(|(known, _)| known == field)).map(|(field, _)| field.clone()).collect()
        };
        for field in here {
            let called = name(&field);
            let Some((_, values)) = found.iter().find(|(known, _)| *known == field) else { continue };
            let home = |state: &State| state.homes.get(&who).and_then(|known| known.get(&called)).cloned();
            let (others, mut mine) = {
                let state = locked(&self.state);
                let belong = state.belong.get(&called);
                let others: Vec<String> = values.iter().map(|value| self.digest(&called, value)).filter(|value| belong.is_some_and(|known| known.contains(value))).collect();
                (others, home(&state))
            };
            if !others.is_empty() && mine.is_none() {
                // The application may take its time to answer, and other clients do not wait for that.
                self.introduce(&who, &called, ask);
                mine = home(&locked(&self.state));
            }
            if mine.is_some_and(|mine| others.iter().any(|other| *other != mine)) {
                return Ok(Some(field));
            }
        }
        Ok(None)
    }

    /// What an answer holds that is not for the client, if anything. Learns from one to an `ordinary` request.
    pub fn judge(&self, event: &Event, target: &str, ordinary: bool, answer: &[u8], ask: Ask) -> Outcome<Option<Crossing>> {
        if identity(&event.view).is_empty() {
            return Ok(None);
        }
        let found = fields(answer);
        if found.is_empty() {
            return Ok(None);
        }
        if let Some(field) = self.crossing(&event.view, &found, ask)? {
            let why = format!("the answer holds records of another {} than the client's own", name(&field));
            return Ok(Some(Crossing { why, kind: "owner", title: "records of others in the answer", answer: answer.len() }));
        }
        if let Some(why) = self.above(&event.view, &found, ask) {
            return Ok(Some(Crossing { why, kind: "role", title: "what is only for administrators", answer: answer.len() }));
        }
        if ordinary {
            self.learn(event, &reader::split_target(target).1, &found)?;
        }
        Ok(None)
    }

    /// Write down what was found, for the list of weak spots.
    pub fn note(&self, event: &Event, found: &Crossing, passed: bool) {
        let head = json!({"id": event.id, "ts": self.world.now(), "why": found.why, "kind": found.kind, "title": found.title, "answer": found.answer,
                          "passed": passed, "withheld": self.enforces}).to_string();
        let line = format!("{}, \"event\": {}}}\n", &head[..head.len() - 1], payload(event));
        let mut file = locked(&self.crossings);
        if file.is_none() {
            let _ = self.path.parent().map(std::fs::create_dir_all);
            *file = OpenOptions::new().create(true).append(true).open(&self.path).ok();
        }
        if let Some(file) = file.as_mut() {
            if file.metadata().map_or(0, |data| data.len()) > MAX_CROSSINGS {
                let _ = file.set_len(0);
            }
            let _ = file.write_all(line.as_bytes());
        }
    }
}

fn is_role(called: &str) -> bool {
    ROLE.contains(&called)
}

fn route(view: &Value) -> &str {
    view.get("route").and_then(Value::as_str).unwrap_or("")
}

fn tell(state: &mut State, who: &str, called: &str, value: String) {
    state.told.entry(who.to_string()).or_default().insert(called.to_string(), value.clone());
    state.homes.entry(who.to_string()).or_default().insert(called.to_string(), value);
}

/// `Owners._fair`: for each name the questions that several clients asked in the same words and that got each of them their own
/// value, the best known first. One that got people of different homes the same value speaks against that page.
fn fair(homes: &Homes, asked: &Asked) -> HashMap<String, Vec<(String, String)>> {
    type Row = (i64, usize, String, String);
    let mut good: HashMap<(String, String), Vec<Row>> = HashMap::new();
    let mut against: HashMap<(String, String), usize> = HashMap::new();
    for ((target, field), found) in asked.0.iter().filter(|((_, field), _)| !field.ends_with(TOGETHER)) {
        let called = name(field);
        let known: Vec<(&String, &String)> = found.0.iter().filter_map(|(who, value)| Some((homes.get(who)?.get(&called)?, value))).collect();
        if known.iter().map(|(home, _)| home).collect::<HashSet<_>>().len() > 1 {
            let place = (target.split('?').next().unwrap_or("").to_string(), field.clone());
            if known.iter().all(|(home, value)| home == value) {
                good.entry(place).or_default().push((-(known.len() as i64), text::len(target), target.clone(), field.clone()));
            } else if known.iter().map(|(_, value)| value).collect::<HashSet<_>>().len() == 1 {
                *against.entry(place).or_default() += 1;
            }
        }
    }
    let mut out: HashMap<String, Vec<Row>> = HashMap::new();
    for (place, rows) in good {
        if rows.len() >= against.get(&place).copied().unwrap_or(0) {
            out.entry(name(&place.1)).or_default().extend(rows);
        }
    }
    out.into_iter()
        .map(|(called, mut rows)| {
            rows.sort_unstable();
            (called, rows.into_iter().map(|(_, _, target, field)| (target, field)).collect())
        })
        .collect()
}

/// Whether a question can be asked as it stands. `http.client` refuses one with a space or a letter beyond ASCII in it.
pub fn askable(target: &str) -> bool {
    target.starts_with('/') && target.bytes().all(|byte| (0x21..0x7f).contains(&byte))
}

/// `http_proxy._JSON.fullmatch(content_type)`.
pub fn is_json(content_type: &str) -> bool {
    let kind = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let Some(kind) = kind.strip_prefix("application/") else { return false };
    kind == "json" || kind.strip_suffix("+json").is_some_and(|kind| !kind.is_empty() && kind.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-')))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_is_used_as_python_uses_it() {
        // hmac.digest(b"k" * 32, b'["office","north"]', "sha256").hex()
        assert_eq!(hmac(&[b'k'; 32], br#"["office","north"]"#), "43b1a8f8999bd6b842a7e7e7c8d758be8d0f78c106e109e549ed8d62905752ca");
        assert_eq!(hmac(b"key", b"The quick brown fox jumps over the lazy dog"), "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8");
    }

    #[test]
    fn which_answers_are_read() {
        for yes in ["application/json", " Application/JSON ; charset=utf-8", "application/problem+json", "application/vnd.api+json;x"] {
            assert!(is_json(yes), "{yes}");
        }
        for no in ["", "text/json", "application/jsonp", "application/+json", "application/json, text/html", "application/a/b+json"] {
            assert!(!is_json(no), "{no}");
        }
    }

    #[test]
    fn values_by_where_they_stand() {
        let mut found = fields(br#"{"rows": [{"id": 1, "office": "north"}, {"id": 2, "office": "south"}], "ok": true, "long": 1.5, "me": {"is_admin": true}}"#);
        found.sort_by(|a, b| a.0.cmp(&b.0));
        let set = |values: &[&str]| values.iter().map(|value| value.to_string()).collect::<HashSet<String>>();
        assert_eq!(found, vec![(".me.is_admin".to_string(), set(&["true"])), (".rows[].id".to_string(), set(&["1", "2"])), (".rows[].office".to_string(), set(&["north", "south"]))]);
        assert_eq!(name(".rows[].office"), "office");
        assert!(fields(b"<html>").is_empty() && fields(&[b'['; 100_000]).is_empty() && fields(b"\xff{}").is_empty());
    }

    #[test]
    fn words_of_a_path_and_of_a_header() {
        assert!(says("/admin/memo", &['/', '_', '.', '-'], &RESERVED) && says("/site-admin", &['/', '_', '.', '-'], &RESERVED));
        assert!(!says("/administer", &['/', '_', '.', '-'], &RESERVED));
        assert!(says("x-user-role", &['_', '-'], &CLAIM) && !says("x-userland", &['_', '-'], &CLAIM));
        assert!(askable("/list?all=yes") && !askable("/a b") && !askable("list") && !askable("/\u{e9}"));
    }
}
