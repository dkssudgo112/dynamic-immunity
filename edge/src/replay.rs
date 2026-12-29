//! `immunity-edge replay --home DIR`: the engine on a script.
//!
//! One JSON object a line on standard input, one answer a line on standard output, written at
//! once. The clock is the `t` of the line; identifiers and random numbers are fixed sequences
//! (`world::Scripted`). The Python engine can be put under the same script, and the two are then
//! compared decision by decision and row by row: `tests/test_edge_engine.py`.
//!
//!   {"op": "evaluate", "t": 1797009031.2, "id": "…", "principals": ["ip:…", "fp:…"], "view": {…}}
//!       -> {"decision": {…}}        every field of the decision, not rounded
//!   {"op": "not_judged", …}         the same fields as "evaluate"; the answer a server gives for a
//!       -> {"decision": {…}}        request it has no time to ask about
//!   {"op": "feedback", "t": …, "id": "…", "status": 404, "ok": null}
//!   {"op": "not_forwarded", "t": …, "id": "…"}
//!       -> {"ok": true}
//!   {"op": "reload", "t": …}        read the policy again
//!       -> {"ok": true}
//!   {"op": "counters"}
//!       -> {"counters": {…}}
//!
//! A line that cannot be used is answered with {"error": "…"}. The engine is opened when the
//! first line arrives, at that line's time. With `--check` the engine reads every record of a
//! client from the store even where it kept it in memory, and a request for which the two differ
//! fails.

use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{Map, Value};

use crate::engine::{Decision, Engine, Event};
use crate::pyjson::{self, Json};
use crate::world::{Scripted, World};

pub fn run(arguments: &[String]) -> Result<(), String> {
    let (arguments, check): (Vec<String>, bool) = {
        let rest: Vec<String> = arguments.iter().filter(|argument| *argument != "--check").cloned().collect();
        let check = rest.len() != arguments.len();
        (rest, check)
    };
    let given = crate::options(&arguments, &["--home"])?;
    let home = PathBuf::from(given.get("--home").ok_or("--home is required")?);
    let world = Arc::new(Scripted::new(0.0));
    let mut engine: Option<Engine> = None;
    let mut input = BufReader::with_capacity(1 << 16, io::stdin());
    let mut output = io::stdout().lock();
    let mut line = String::new();
    loop {
        line.clear();
        match input.read_line(&mut line) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(error) => return Err(error.to_string()),
        }
        if line.trim().is_empty() {
            continue;
        }
        let answer = match pyjson::loads(&line) {
            Err(error) => told("error", Value::from(format!("not JSON: {error}"))),
            Ok(request) => {
                if let Some(now) = request.get("t").and_then(Json::number) {
                    world.set(now);
                }
                if engine.is_none() {
                    let scripted: Arc<dyn World> = world.clone();
                    let opened = Engine::open(&home, scripted)?;
                    engine = Some(if check { opened.checking_records() } else { opened });
                }
                match &engine {
                    Some(engine) => answer(engine, &request).unwrap_or_else(|error| told("error", Value::from(error))),
                    None => told("error", Value::from("the engine is not open")),
                }
            }
        };
        let written = writeln!(output, "{answer}").and_then(|()| output.flush());
        if written.is_err() {
            // Nobody is reading any more.
            return Ok(());
        }
    }
}

fn told(key: &str, value: Value) -> Value {
    let mut answer = Map::new();
    answer.insert(key.to_string(), value);
    Value::Object(answer)
}

fn answer(engine: &Engine, request: &Json) -> Result<Value, String> {
    match request.get("op").and_then(Json::as_str) {
        Some("evaluate") => {
            let event = event(request)?;
            // "busy": the request finds its client's lock held, as it would while another request
            // of that client is being judged, and waits for it as long as the configuration allows.
            let _held = match (request.get("busy"), event.principals.first()) {
                (Some(Json::Bool(true)), Some(client)) => {
                    if engine.published().config.max_wait <= 0.0 {
                        return Err("a busy engine and no limit to the wait: this would wait for ever".to_string());
                    }
                    Some(engine.hold_client(client))
                }
                _ => None,
            };
            Ok(told("decision", decision(&engine.evaluate(&event))))
        }
        Some("not_judged") => Ok(told("decision", decision(&engine.not_judged(&event(request)?)))),
        Some("feedback") => {
            let id = request.get("id").and_then(Json::as_str).ok_or("'id' is not text")?;
            let status = match request.get("status") {
                None | Some(Json::Null) => None,
                Some(Json::Int(status)) => Some(u16::try_from(*status).map_err(|_| "'status' is not a status")?),
                Some(_) => return Err("'status' is not a number".to_string()),
            };
            let ok = match request.get("ok") {
                None | Some(Json::Null) => None,
                Some(Json::Bool(ok)) => Some(*ok),
                Some(_) => return Err("'ok' is not true or false".to_string()),
            };
            let size = match request.get("size") {
                None | Some(Json::Null) => None,
                Some(Json::Int(size)) => Some(u64::try_from(*size).map_err(|_| "'size' is not a length")?),
                Some(_) => return Err("'size' is not a number".to_string()),
            };
            engine.feedback(id, status, ok, size);
            Ok(told("ok", Value::Bool(true)))
        }
        Some("not_forwarded") => {
            engine.not_forwarded(request.get("id").and_then(Json::as_str).ok_or("'id' is not text")?);
            Ok(told("ok", Value::Bool(true)))
        }
        Some("reload") => engine.reload().map(|()| told("ok", Value::Bool(true))),
        Some("counters") => {
            let counters = engine.counters();
            let mut counts = Map::new();
            for (name, count) in [
                ("judged", counters.judged),
                ("refused", counters.refused),
                ("refused_from_memory", counters.refused_from_memory),
                ("not_judged", counters.not_judged),
                ("not_recorded", counters.not_recorded),
                ("failed", counters.failed),
                ("rules_not_portable", counters.rules_not_portable),
                ("records_read", counters.records_read),
                ("records_kept", counters.records_kept),
            ] {
                counts.insert(name.to_string(), Value::from(count));
            }
            Ok(told("counters", Value::Object(counts)))
        }
        _ => Err("unknown 'op'".to_string()),
    }
}

fn event(request: &Json) -> Result<Event, String> {
    let id = request.get("id").and_then(Json::as_str).ok_or("'id' is not text")?;
    let principals = request.get("principals").and_then(Json::as_list).ok_or("'principals' is not a list")?;
    let texts = |list: &[Json], wrong: &'static str| list.iter().map(|item| item.as_str().map(str::to_string).ok_or(wrong)).collect::<Result<Vec<String>, &str>>();
    let principals = texts(principals, "'principals' has an entry that is not text")?;
    let view = request.get("view").ok_or("there is no 'view'")?;
    // The view keeps the order its fields have on the line: the stored payload is written in it.
    let named = |key: &str, wrong: &'static str| request.get(key).map_or(Ok(Vec::new()), |names| texts(names.as_list().ok_or(wrong)?, wrong));
    let (respelled, more) = (named("respelled", "'respelled' is not a list of texts")?, named("more", "'more' is not a list of texts")?);
    Ok(Event::new(id.to_string(), principals, view.to_serde()).beside(respelled, more))
}

fn decision(decision: &Decision) -> Value {
    let texts = |items: &[String]| Value::Array(items.iter().map(|item| Value::from(item.as_str())).collect());
    let mut fields = Map::new();
    fields.insert("action".to_string(), Value::from(decision.action.as_str()));
    fields.insert("stage".to_string(), Value::from(decision.stage.as_str()));
    fields.insert("principal".to_string(), Value::from(decision.principal.as_str()));
    fields.insert("event_id".to_string(), Value::from(decision.event_id.as_str()));
    let reasons = decision.reasons.iter().map(|reason| {
        let mut fields = Map::new();
        fields.insert("rule".to_string(), Value::from(reason.rule.as_str()));
        fields.insert("title".to_string(), Value::from(reason.title.as_str()));
        fields.insert("action".to_string(), Value::from(reason.action.as_str()));
        fields.insert("danger".to_string(), Value::from(reason.danger));
        fields.insert("origin".to_string(), Value::from(reason.origin.as_str()));
        fields.insert("taxonomy".to_string(), texts(&reason.taxonomy));
        Value::Object(fields)
    });
    fields.insert("reasons".to_string(), Value::Array(reasons.collect()));
    fields.insert("danger".to_string(), Value::from(decision.danger));
    fields.insert("total".to_string(), Value::from(decision.total));
    fields.insert("delay_ms".to_string(), Value::from(decision.delay_ms));
    fields.insert("decoy".to_string(), decision.decoy.clone().unwrap_or(Value::Null));
    fields.insert("observed".to_string(), texts(&decision.observed));
    fields.insert("spared".to_string(), texts(&decision.spared));
    fields.insert("disputed".to_string(), texts(&decision.disputed));
    fields.insert("incident".to_string(), Value::from(decision.incident.as_str()));
    fields.insert("fever".to_string(), Value::Bool(decision.fever));
    fields.insert("enforced".to_string(), Value::Bool(decision.enforced));
    fields.insert("shed".to_string(), Value::Bool(decision.shed));
    Value::Object(fields)
}
