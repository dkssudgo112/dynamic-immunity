//! Bounded token matching for site-validated transfer models. Implements
//! dynamic_immunity.innate.web_transfer without reading training records.
use crate::py::hashlib::sha256;
use serde_json::Value;
use std::collections::HashMap;

#[derive(Default)]
pub struct Node {
    next: HashMap<String, Node>,
    hit: Option<usize>,
}

fn literal(word: &str) -> bool {
    if let Some(hash) = word.strip_prefix('w') {
        return hash.len() == 24
            && hash
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    }
    word.len() == 1
        && (b"ADSU".contains(&word.as_bytes()[0]) || word.as_bytes()[0].is_ascii_punctuation())
}

fn category(ch: char) -> u8 {
    match ch {
        'a'..='z' => b'A',
        '0'..='9' => b'D',
        ' ' | '\t' | '\r' | '\n' | '\x0c' | '\x0b' => b'S',
        _ => 0,
    }
}

fn tokens(value: &str, limit: usize) -> Vec<String> {
    let mut input = value.chars().take(limit).peekable();
    let mut words = Vec::new();
    while words.len() < 96 {
        let Some(ch) = input.next() else { break };
        let group = category(ch);
        if group == 0 {
            let token = if ch.is_ascii_punctuation() { ch } else { 'U' };
            words.push(token.to_string());
        } else {
            let mut part = vec![ch as u8];
            while input.peek().is_some_and(|c| category(*c) == group) {
                part.push(input.next().unwrap() as u8);
            }
            words.push(if group == b'A' && (3..=32).contains(&part.len()) {
                format!("w{}", &sha256(&part)[..24])
            } else {
                (group as char).to_string()
            });
        }
    }
    words
}

impl Node {
    pub fn parse(records: &Value) -> Option<Node> {
        let rows = records.as_array()?;
        if !(1..=384).contains(&rows.len()) {
            return None;
        }
        let mut root = Node::default();
        for (id, item) in rows.iter().enumerate() {
            let row = item.as_array()?;
            match row.first()?.as_str()? {
                "p" | "v" if (3..=5).contains(&row.len()) => {}
                "P" | "V" if matches!(row.len(), 6 | 9) => {}
                _ => return None,
            }
            let mut node = &mut root;
            for (i, token) in row.iter().enumerate() {
                let word = token.as_str()?;
                if i != 0 && !literal(word) {
                    return None;
                }
                node = node.next.entry(word.to_string()).or_default();
            }
            if node.hit.replace(id).is_some() {
                return None;
            }
        }
        Some(root)
    }

    fn field(&self, value: &str, limit: usize, path: bool) -> bool {
        if value.is_empty() {
            return false;
        }
        let words = tokens(value, limit);
        let mut first = None;
        let mut lex = false;
        for key in if path { ["p", "P"] } else { ["v", "V"] } {
            let Some(root) = self.next.get(key) else {
                continue;
            };
            let shape = key.as_bytes()[0].is_ascii_uppercase();
            for i in 0..words.len() {
                let mut node = root;
                let mut previous_word = None;
                let mut two_words = false;
                for part in words[i..].iter().take(8) {
                    let word = if shape && part.starts_with('w') {
                        "A"
                    } else {
                        part.as_str()
                    };
                    let Some(child) = node.next.get(word) else {
                        break;
                    };
                    node = child;
                    if word.starts_with('w') {
                        if previous_word.is_some_and(|v| v != word) {
                            two_words = true;
                        }
                        previous_word = Some(word);
                    }
                    if let Some(id) = node.hit {
                        if path {
                            if shape && lex {
                                return true;
                            }
                            if !shape {
                                lex = true;
                            }
                        } else if two_words || first.is_some_and(|v| v != id) {
                            return true;
                        } else {
                            first = Some(id);
                        }
                    }
                }
            }
        }
        false
    }

    pub fn matches(&self, view: &Value) -> bool {
        for (key, limit) in [("path", 512), ("query", 1024), ("body", 1024)] {
            if self.field(view[key].as_str().unwrap_or(""), limit, key == "path") {
                return true;
            }
        }
        view["args"].as_array().is_some_and(|args| {
            args.iter()
                .take(16)
                .filter_map(Value::as_str)
                .filter_map(|s| s.split_once('=').map(|p| p.1))
                .any(|text| self.field(text, 200, false))
        })
    }
}
