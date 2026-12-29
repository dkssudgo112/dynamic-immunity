//! immunity-edge: a pre-filter between the front proxy and the Dynamic Immunity engine.
//!
//! It refuses blocked clients, passes the requests the engine would have nothing to say about,
//! and hands everything else to the engine. The contract is `docs/edge.md`.

#![forbid(unsafe_code)]

mod decoy;
mod engine;
mod exact;
mod exact_lines;
mod front;
mod locks;
mod owners;
mod plain;
mod policy;
mod proxy;
mod published;
mod pyjson;
mod replay;
mod py;
mod pyglob;
mod pyre_parse;
mod pyre_set;
mod pyre_vm;
mod pyregex;
mod pyrepr;
mod reader;
mod rule_tables;
mod rules;
mod server;
mod spool;
mod store;
mod transfer;
#[cfg(test)]
mod trials;
mod world;
mod waf;
mod web_profile;

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

use plain::{Request, View};
use policy::Policy;

const USAGE: &str = "\
usage:
  immunity-edge serve --listen ADDR:PORT --engine ADDR:PORT --dir DIR [--sample 50] [--max-connections 512]
      Answer the front proxy's check requests. DIR is the engine's edge directory: policy.json is
      read from it, passed.jsonl is written to it.
  immunity-edge check --listen ADDR:PORT --home DIR [--max-connections 2048] [--shadow 1000]
      Answer the front proxy's check requests by judging them here: the engine itself, on every
      core, working on the store in DIR (the home of the installation) with the rules of
      DIR/edge/policy.json (written by: immunity edge policy --write). One judged request in
      --shadow is written to DIR/edge/shadow.jsonl for the Python engine to check; 0 writes none.
  immunity-edge proxy --listen ADDR:PORT --home DIR --upstream http://HOST:PORT [--max-connections 2048] [--shadow 1000]
                      [--idle-upstream 64]
      Stand in front of the application as a reverse proxy: every request is read whole, its body
      included, and judged here before the application sees it, on the store in DIR with the rules
      of DIR/edge/policy.json. Plain HTTP on both sides (no TLS: put what terminates it in front).
      A request that two servers could read differently is answered 400; one that takes longer
      than a request may (15 s for its head, 30 s and a second for every 16 kB for its body), 408.
      --idle-upstream is how
      many idle connections to the application are kept for the next request (0: a new one for
      every request). One judged request without a body in --shadow is written to
      DIR/edge/shadow.jsonl. From this machine, `GET immunity:edge` (the request target, not a
      path: curl --request-target immunity:edge http://ADDR:PORT) answers with the counters.
  immunity-edge explain --policy FILE
      Read requests from standard input, one JSON object a line
      ({\"method\": \"GET\", \"target\": \"/x?y=1\", \"headers\": [[\"Host\", \"a\"]], \"ip\": \"203.0.113.7\"}),
      and say for each what the edge would do and how it reads the request.
  immunity-edge replay --home DIR [--check]
      Run the decision engine on a script of requests and outcomes read from standard input, one
      JSON object a line, with a scripted clock. For comparing it with the Python engine.
  immunity-edge view
      Read requests from standard input, one JSON object a line (as for explain, with \"body_b64\" for a body),
      and print for each the principals and the view the engine's http_event gives, as Python prints them.
  immunity-edge match
      Evaluate rules exactly as the engine does. Standard input, one JSON object a line:
      {\"match\": tree, \"view\": {...}} gives {\"result\": true} or {\"unportable\": \"why\"};
      {\"pattern\": \"a+\", \"text\": \"caab\"} the same for a regular expression;
      {\"candidates\": [tree, ...], \"view\": {...}} gives the positions of the rules that can match.
";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let outcome = match arguments.first().map(String::as_str) {
        Some("serve") => serve(&arguments[1..]),
        Some("check") => check(owned_listener(&arguments[1..])),
        Some("proxy") => proxy(owned_listener(&arguments[1..])),
        Some("explain") => explain(&arguments[1..]),
        Some("replay") => replay::run(&arguments[1..]),
        Some("view") => reader::view_command(&arguments[1..]),
        Some("match") if arguments.len() == 1 => exact_lines::answer_lines().map_err(|error| error.to_string()),
        Some("--help" | "-h" | "help") => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => Err(String::new()),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error.is_empty() => {
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
        Err(error) => {
            eprintln!("immunity-edge: {error}");
            ExitCode::from(2)
        }
    }
}

/// The supervising CLI owns the pipe's only writer. EOF also arrives on
/// forced termination, even if the parent never ran its cleanup handlers.
/// Standalone listeners and the replay protocol keep their original stdin.
fn owned_listener(arguments: &[String]) -> &[String] {
    if arguments.first().map(String::as_str) != Some("--parent-stdin") {
        return arguments;
    }
    std::thread::spawn(|| {
        let mut pipe = io::stdin().lock();
        let mut bytes = [0; 64];
        loop {
            match pipe.read(&mut bytes) {
                Ok(0) => std::process::exit(0),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => std::process::exit(1),
                Ok(_) => {}
            }
        }
    });
    &arguments[1..]
}

/// `--name value` and `--name=value`, for the names given.
fn options(arguments: &[String], known: &[&str]) -> Result<HashMap<String, String>, String> {
    let mut found = HashMap::new();
    let mut rest = arguments.iter();
    while let Some(argument) = rest.next() {
        let (name, value) = match argument.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (argument.as_str(), None),
        };
        if !known.contains(&name) {
            return Err(format!("unknown argument {argument}"));
        }
        let value = value.or_else(|| rest.next().cloned()).ok_or(format!("{name} needs a value"))?;
        found.insert(name.to_string(), value);
    }
    Ok(found)
}

fn check(arguments: &[String]) -> Result<(), String> {
    let given = options(arguments, &["--listen", "--home", "--max-connections", "--shadow"])?;
    let required = |name: &str| given.get(name).cloned().ok_or(format!("{name} is required"));
    let number = |name: &str, default: u64| match given.get(name) {
        None => Ok(default),
        Some(text) => text.parse::<u64>().map_err(|_| format!("{name} needs a number")),
    };
    let options = front::Options {
        listen: required("--listen")?,
        home: PathBuf::from(required("--home")?),
        max_connections: number("--max-connections", 2048)? as usize,
        shadow: number("--shadow", 1000)?,
    };
    front::check(options).map_err(|error| error.to_string())
}

fn proxy(arguments: &[String]) -> Result<(), String> {
    let given = options(arguments, &["--listen", "--home", "--upstream", "--max-connections", "--shadow", "--idle-upstream", "--waf-pin", "--waf-approval"])?;
    let required = |name: &str| given.get(name).cloned().ok_or(format!("{name} is required"));
    let number = |name: &str, default: u64| match given.get(name) {
        None => Ok(default),
        Some(text) => text.parse::<u64>().map_err(|_| format!("{name} needs a number")),
    };
    let options = proxy::Options {
        listen: required("--listen")?,
        home: PathBuf::from(required("--home")?),
        upstream: required("--upstream")?,
        max_connections: number("--max-connections", 2048)? as usize,
        shadow: number("--shadow", 1000)?,
        idle_upstream: number("--idle-upstream", 64)? as usize,
        waf_pin: given.get("--waf-pin").cloned(),
        waf_approval: given.get("--waf-approval").cloned(),
    };
    proxy::proxy(options).map_err(|error| error.to_string())
}

fn serve(arguments: &[String]) -> Result<(), String> {
    let given = options(arguments, &["--listen", "--engine", "--dir", "--sample", "--max-connections"])?;
    let required = |name: &str| given.get(name).cloned().ok_or(format!("{name} is required"));
    let number = |name: &str, default: u64| match given.get(name) {
        None => Ok(default),
        Some(text) => text.parse::<u64>().map_err(|_| format!("{name} needs a number")),
    };
    let options = server::Options {
        listen: required("--listen")?,
        engine: required("--engine")?,
        dir: PathBuf::from(required("--dir")?),
        sample: number("--sample", 50)?,
        max_connections: number("--max-connections", 512)? as usize,
    };
    server::serve(options).map_err(|error| error.to_string())
}

fn explain(arguments: &[String]) -> Result<(), String> {
    let given = options(arguments, &["--policy"])?;
    let path = given.get("--policy").ok_or("--policy is required")?;
    let text = std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?;
    let policy = Policy::parse(&text).map_err(|error| format!("{path}: {error}"))?;
    explain_lines(&policy).map_err(|error| error.to_string())
}

fn explain_lines(policy: &Policy) -> io::Result<()> {
    let mut input = BufReader::with_capacity(1 << 16, io::stdin());
    let mut output = BufWriter::with_capacity(1 << 16, io::stdout());
    let mut line = Vec::new();
    loop {
        line.clear();
        if input.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        let answer = catch_unwind(AssertUnwindSafe(|| explain_line(policy, &line)));
        let answer = answer.unwrap_or_else(|_| told("ask", "internal error"));
        output.write_all(answer.to_string().as_bytes())?;
        output.write_all(b"\n")?;
        // Someone who sends one line and waits for the answer gets it; a file is answered in bulk.
        if input.buffer().is_empty() {
            output.flush()?;
        }
    }
    output.flush()
}

fn told(decision: &str, why: &str) -> Value {
    let mut answer = Map::new();
    answer.insert("decision".to_string(), Value::from(decision));
    answer.insert("why".to_string(), Value::from(why));
    Value::Object(answer)
}

/// The decision for one request, with the same function `serve` uses, and the edge's reading of it.
fn explain_line(policy: &Policy, line: &[u8]) -> Value {
    let bad = || told("ask", "bad input");
    let Ok(Value::Object(input)) = serde_json::from_slice::<Value>(line) else { return bad() };
    let text = |key: &str| input.get(key).and_then(Value::as_str);
    let (Some(method), Some(target), Some(ip)) = (text("method"), text("target"), text("ip")) else { return bad() };
    let mut headers = Vec::new();
    match input.get("headers") {
        None => {}
        Some(Value::Array(pairs)) => {
            for pair in pairs {
                match pair.as_array().map(Vec::as_slice) {
                    Some([Value::String(name), Value::String(value)]) => headers.push((name.as_bytes(), value.as_bytes())),
                    _ => return bad(),
                }
            }
        }
        Some(_) => return bad(),
    }
    let request = Request { method: method.as_bytes(), target: target.as_bytes(), ip: ip.as_bytes(), headers, irregular: false };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |since| since.as_secs_f64());
    // No count of the address's requests here: the burst step needs a server that has seen them.
    let (decision, why) = policy.decide(&request, now, None);
    let mut answer = told(decision.name(), &why.to_string());
    let view = plain::read(&request, &policy.reading).ok();
    if let Value::Object(answer) = &mut answer {
        answer.insert("plain".to_string(), Value::from(view.is_some()));
        answer.insert("rules".to_string(), Value::from(view.as_ref().map(|view| policy.matching(view)).unwrap_or_default()));
        if let Some(view) = &view {
            answer.insert("view".to_string(), view_json(view));
        }
    }
    answer.sort_all_objects(); // with serde_json's "preserve_order" keys stay as inserted; this output has them sorted
    answer
}

fn view_json(view: &View) -> Value {
    let mut fields = Map::new();
    let texts = [
        ("method", view.method.as_str()),
        ("path", view.path.as_str()),
        ("path_clean", view.path.as_str()),
        ("path_template", view.path_template.as_str()),
        ("route", view.route.as_str()),
        ("query", view.query.as_str()),
        ("target", view.target.as_str()),
        ("ua", view.ua.as_str()),
        ("host", view.host),
        ("content_type", view.content_type.as_str()),
        ("ip", view.ip),
    ];
    for (name, value) in texts {
        fields.insert(name.to_string(), Value::from(value));
    }
    fields.insert("param_names".to_string(), Value::from(view.param_names.clone()));
    fields.insert("args".to_string(), Value::from(view.args.clone()));
    Value::Object(fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn explained(line: &str) -> Value {
        explain_line(&Policy::parse(policy::tests::POLICY).unwrap(), line.as_bytes())
    }

    #[test]
    fn explains_a_plain_request() {
        let answer = explained(r#"{"method":"get","target":"/Shop/42?Tab=1","headers":[["Host","a"],["User-Agent","B  c"]],"ip":"203.0.113.7"}"#);
        assert_eq!(answer["decision"], "pass");
        assert_eq!(answer["why"], "clear");
        assert_eq!(answer["plain"], true);
        assert_eq!(answer["rules"], Value::Array(vec![]));
        let view = answer["view"].as_object().unwrap();
        let keys: Vec<&str> = view.keys().map(String::as_str).collect();
        assert_eq!(keys, ["args", "content_type", "host", "ip", "method", "param_names", "path", "path_clean", "path_template", "query", "route", "target", "ua"]);
        assert_eq!(view["method"], "GET");
        assert_eq!(view["path"], "/shop/42");
        assert_eq!(view["path_clean"], "/shop/42");
        assert_eq!(view["route"], "/shop/{n}");
        assert_eq!(view["target"], "/shop/42?tab=1");
        assert_eq!(view["ua"], "b c");
        assert_eq!(view["args"], Value::from(vec!["tab=1"]));
        assert_eq!(view["param_names"], Value::from(vec!["tab"]));
    }

    #[test]
    fn explains_why_the_engine_is_asked() {
        let answer = explained(r#"{"method":"GET","target":"/a%27","headers":[],"ip":"203.0.113.7"}"#);
        assert_eq!((answer["decision"].as_str(), answer["why"].as_str()), (Some("ask"), Some("not plain: percent")));
        assert_eq!(answer["plain"], false);
        assert!(answer.get("view").is_none());

        // Blocked and plain: the decision is made first, the reading is reported all the same.
        let answer = explained(r#"{"method":"GET","target":"/admin?q=union+select","ip":"203.0.113.9"}"#);
        assert_eq!((answer["decision"].as_str(), answer["why"].as_str()), (Some("refuse"), Some("blocked")));
        assert_eq!(answer["plain"], true);
        assert_eq!(answer["rules"], Value::from(vec!["sqli", "admin"]));
        assert_eq!(answer["view"]["query"], "q=union select");
    }

    #[test]
    fn bad_lines_are_answered_too() {
        for line in ["", "\n", "{", "[]", "5", r#"{"method":"GET"}"#, r#"{"method":"GET","target":"/","ip":5}"#,
            r#"{"method":"GET","target":"/","ip":"a","headers":{"a":"b"}}"#, r#"{"method":"GET","target":"/","ip":"a","headers":[["a"]]}"#,
            r#"{"method":"GET","target":"/","ip":"a","headers":[["a",1]]}"#, "\u{feff}{}"] {
            assert_eq!(explained(line), told("ask", "bad input"), "{line:?}");
        }
        assert_eq!(explain_line(&Policy::parse(policy::tests::POLICY).unwrap(), b"\xff\xfe"), told("ask", "bad input"));
    }
}
