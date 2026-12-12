//! Python, as far as the engine's reader uses it, reproduced exactly.
//!
//! The engine (`src/dynamic_immunity/`) reads a request with `str.lower()`, `unicodedata.normalize`,
//! `urllib.parse`, `html.unescape`, `posixpath.normpath`, `json` and `hashlib`. A reader in Rust gives
//! the same view only if each of these gives the same answer for every input, including the ones
//! nobody sends by accident. The reference is CPython 3.14 with Unicode 16.0.0; each module here is
//! named after the Python module it stands for and says what it leaves out.
//!
//! `tables.rs` is generated from the reference interpreter by `edge/tools/gen_tables.py`.
//! Nothing here uses Rust's own Unicode data (`char::to_lowercase`, `char::is_whitespace`, ...):
//! it is the data of the toolchain that built the program, not of the interpreter being matched.

pub mod hashlib;
pub mod html;
pub mod json;
pub mod posixpath;
#[rustfmt::skip]
pub mod tables;
pub mod text;
pub mod unicodedata;
pub mod urllib;

/// The same against the reference interpreter itself. These tests need Python 3.14 and are ignored
/// unless asked for: `cargo test --release -- --ignored`.
#[cfg(test)]
pub mod reference;
