//! Decoy paths and what is served for them: `decoys.normalize_path` and `decoys.render`.
//!
//! The spellings of a decoy credential (`decoys.token_forms`) are not worked out here; the policy
//! carries them. SHA-512, which one decoy's body needs and nothing else here does, is below, so
//! that it does not bring a dependency with it.

use serde_json::{Map, Value};

use crate::py;
use crate::pyjson;

/// `(path or "/").lower().rstrip("/") or "/"`.
pub fn normalize_path(path: &str) -> String {
    let lowered = py::text::lower(if path.is_empty() { "/" } else { path });
    let trimmed = lowered.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

/// `{"status", "headers", "body"}` for a decoy path.
pub fn render(path: &str, honeytokens: &[String]) -> Value {
    let first = honeytokens.first().map_or("unset", String::as_str);
    let second = honeytokens.get(1).map_or(first, String::as_str);
    let p = normalize_path(path);
    const PLAIN: &str = "text/plain; charset=utf-8";
    if p.ends_with(".sql") {
        let body = format!(
            "-- backup\nCREATE TABLE users (id INT, email TEXT, api_key TEXT);\nINSERT INTO users VALUES (1, 'admin@example.invalid', '{first}');\n"
        );
        return answer(body, "application/sql");
    }
    if p.ends_with(".git/config") {
        let body = format!(
            "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://deploy:{first}@git.example.invalid/app.git\n"
        );
        return answer(body, PLAIN);
    }
    if p.ends_with("credentials") {
        return answer(format!("[default]\naccess_key = {first}\nsecret_key = {second}\n"), PLAIN);
    }
    if p.ends_with("id_rsa") {
        let digest = sha512(first.as_bytes());
        let filler = base64(&digest.repeat(4));
        let lines: Vec<&str> = (0..4).map(|line| &filler[line * 64..line * 64 + 64]).collect();
        let body = format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n", lines.join("\n"));
        return answer(body, PLAIN);
    }
    if p.ends_with(".json") || p.ends_with("/env") || p.ends_with("server-status") {
        // json.dumps(payload, indent=2)
        let mut body = String::from("{\n  \"status\": \"UP\",\n  \"profile\": \"production\",\n  \"datasource\": {\n    \"username\": \"app\",\n    \"password\": ");
        pyjson::write_str(&mut body, first, true);
        body.push_str("\n  },\n  \"apiKey\": ");
        pyjson::write_str(&mut body, second, true);
        body.push_str("\n}");
        return answer(body, "application/json");
    }
    if p.ends_with(".php") || p.contains("phpmyadmin") || p.ends_with("login") {
        let body = format!(
            "<!doctype html><title>Sign in</title><form method=\"post\"><input name=\"log\" placeholder=\"Username\"><input name=\"pwd\" type=\"password\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button>Log In</button></form>",
            stable(first, &p)
        );
        return answer(body, "text/html; charset=utf-8");
    }
    let body = format!(
        "APP_ENV=production\nAPP_DEBUG=false\nDB_HOST=db.internal.invalid\nDB_USERNAME=app\nDB_PASSWORD={first}\nAPI_KEY={second}\n"
    );
    answer(body, PLAIN)
}

fn answer(body: String, content_type: &str) -> Value {
    let mut headers = Map::new();
    headers.insert("Content-Type".to_string(), Value::from(content_type));
    let mut answer = Map::new();
    answer.insert("status".to_string(), Value::from(200));
    answer.insert("headers".to_string(), Value::Object(headers));
    answer.insert("body".to_string(), Value::from(body));
    Value::Object(answer)
}

/// `hashlib.sha256(f"{token}:{salt}".encode()).hexdigest()[:24]`.
fn stable(token: &str, salt: &str) -> String {
    let mut hex = py::hashlib::sha256(format!("{token}:{salt}").as_bytes());
    hex.truncate(24);
    hex
}

pub(crate) fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let group = u32::from(chunk[0]) << 16 | u32::from(*chunk.get(1).unwrap_or(&0)) << 8 | u32::from(*chunk.get(2).unwrap_or(&0));
        for place in 0..4 {
            if place <= chunk.len() {
                out.push(ALPHABET[(group >> (18 - 6 * place) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

// ── SHA-512 (FIPS 180-4) ──────────────────────────────────

const K512: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538, 0x59f111f1b605d019,
    0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65, 0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725,
    0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b, 0xa2bfe8a14cf10364, 0xa81a664bbc423001,
    0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b, 0xca273eceea26619c, 0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

/// The message with its padding: a one bit, zeros, and the length in bits in `tail` bytes.
fn padded(message: &[u8], block: usize, tail: usize) -> Vec<u8> {
    let mut data = message.to_vec();
    data.push(0x80);
    while data.len() % block != block - tail {
        data.push(0);
    }
    let bits = (message.len() as u128) * 8;
    data.extend_from_slice(&bits.to_be_bytes()[16 - tail..]);
    data
}

fn sha512(message: &[u8]) -> [u8; 64] {
    let mut state: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];
    for block in padded(message, 128, 16).chunks_exact(128) {
        let mut w = [0u64; 80];
        for (word, bytes) in w.iter_mut().zip(block.chunks_exact(8)) {
            *word = u64::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]);
        }
        for t in 16..80 {
            let s0 = w[t - 15].rotate_right(1) ^ w[t - 15].rotate_right(8) ^ (w[t - 15] >> 7);
            let s1 = w[t - 2].rotate_right(19) ^ w[t - 2].rotate_right(61) ^ (w[t - 2] >> 6);
            w[t] = w[t - 16].wrapping_add(s0).wrapping_add(w[t - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for t in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let choice = (e & f) ^ (!e & g);
            let t1 = h.wrapping_add(s1).wrapping_add(choice).wrapping_add(K512[t]).wrapping_add(w[t]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(majority);
            (h, g, f, e, d, c, b, a) = (g, f, e, d.wrapping_add(t1), c, b, a, t1.wrapping_add(t2));
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut out = [0u8; 64];
    for (bytes, word) in out.chunks_exact_mut(8).zip(state) {
        bytes.copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn digests_of_the_standard_messages() {
        assert_eq!(
            hex(&sha512(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            hex(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        // Longer than one block, and a length that needs a block of padding to itself.
        assert_eq!(hex(&sha512(&[b'a'; 239]))[..32], *"52c853cb8d907f3d4d6b889beb027985");
        assert_eq!(hex(&sha512(&[b'a'; 111]))[..32], *"fa9121c7b32b9e01733d034cfc78cbf6");
        assert_eq!(hex(&sha512(&[b'a'; 112]))[..32], *"c01d080efd492776a1c43bd23dd99d0a");
        assert_eq!(stable("token", "/wp-login.php"), "b874d5bed9f09535afda11e1");
    }

    #[test]
    fn base64_with_and_without_padding() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn paths_are_compared_in_lower_case_without_trailing_slashes() {
        assert_eq!(normalize_path(""), "/");
        assert_eq!(normalize_path("///"), "/");
        assert_eq!(normalize_path("/PhpMyAdmin/"), "/phpmyadmin");
        assert_eq!(normalize_path("/.ENV"), "/.env");
    }

    #[test]
    fn bodies_carry_the_decoy_credentials() {
        let tokens = vec!["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(), "bbbb\"bbbbbbbbbbbbbbb".to_string()];
        let env = render("/.env", &tokens);
        assert_eq!(env["status"], 200);
        assert_eq!(env["headers"]["Content-Type"], "text/plain; charset=utf-8");
        assert!(env["body"].as_str().unwrap().ends_with("DB_PASSWORD=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nAPI_KEY=bbbb\"bbbbbbbbbbbbbbb\n"));
        let status = render("/actuator/env", &tokens);
        assert_eq!(status["headers"]["Content-Type"], "application/json");
        let parsed: Value = serde_json::from_str(status["body"].as_str().unwrap()).unwrap();
        assert_eq!(parsed["apiKey"], "bbbb\"bbbbbbbbbbbbbbb");
        assert_eq!(render("/x", &[])["body"].as_str().unwrap().matches("unset").count(), 2);
        let key = render("/.ssh/id_rsa", &tokens);
        assert_eq!(key["body"].as_str().unwrap().lines().count(), 6);
    }
}
