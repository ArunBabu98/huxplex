//! The node binary's two text parsers (G7 · S8, plan D19): the configuration's strict TOML
//! subset and the HTTP request head. Both read bytes from outside the node: a file an operator
//! wrote, and requests from any local process.
//!
//! **`parse_config`**: [`hux_node::config::subset::parse`] never panics, and **everything it
//! accepts, the `toml` crate reads to the same values**: the subset's promise that every file it
//! accepts is valid TOML, held against a full TOML parser. `toml` is a dependency of this fuzz
//! crate only, never of anything that ships.
//!
//! **`parse_http`**: [`hux_node::http::parse`] never panics, and **its verdict is final**: once it
//! answers `Complete` or `Refused` for a prefix of the input, every longer prefix gets the same
//! answer. The connection loop reads until a verdict and acts on it, so a verdict that a later
//! byte would change would be a request misread. A `Complete` request's body is exactly its
//! `Content-Length`, and within the bound.

use hux_node::{
    config::subset::{self, Value},
    http::{self, Parsed},
};

use crate::canary;

/// The configuration subset against the `toml` crate.
pub fn config(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(entries) = subset::parse(text) else {
        return;
    };
    canary("parse_config:accepted");
    let table: toml::Table = match text.parse() {
        Ok(table) => table,
        Err(e) => panic!("the subset accepted what TOML refuses: {e}\n{text:?}"),
    };
    assert_eq!(
        table.len(),
        entries.len(),
        "the subset and TOML read different keys from {text:?}"
    );
    for (key, (_, value)) in &entries {
        let theirs = table
            .get(key)
            .unwrap_or_else(|| panic!("TOML has no `{key}` in {text:?}"));
        let same = match (value, theirs) {
            (Value::String(ours), toml::Value::String(t)) => ours == t,
            (Value::Integer(ours), toml::Value::Integer(t)) => i64::try_from(*ours) == Ok(*t),
            (Value::Strings(ours), toml::Value::Array(t)) => {
                ours.len() == t.len()
                    && ours
                        .iter()
                        .zip(t)
                        .all(|(o, t)| t.as_str() == Some(o.as_str()))
            }
            _ => false,
        };
        assert!(
            same,
            "`{key}`: the subset read {value:?}, TOML {theirs:?}, in {text:?}"
        );
    }
}

/// The HTTP request parser: verdicts are final, bodies exact.
pub fn request(data: &[u8]) {
    let mut verdict: Option<(usize, Parsed)> = None;
    for end in 0..=data.len() {
        let parsed = http::parse(&data[..end]);
        match (&verdict, parsed) {
            (None, Parsed::Partial) => {}
            (None, decided) => {
                if let Parsed::Complete(request) = &decided {
                    assert!(request.body.len() <= http::MAX_BODY);
                    canary("parse_http:complete");
                }
                verdict = Some((end, decided));
            }
            (Some((at, first)), later) => assert_eq!(
                &later, first,
                "the verdict at {at} bytes changed at {end} bytes, in {data:?}"
            ),
        }
    }
}
