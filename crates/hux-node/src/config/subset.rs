//! The strict subset of TOML a node's configuration is written in (G7 · S8, plan D19; the
//! owner's decision, after `basic-toml` was found unmaintained, RUSTSEC-2026-0374).
//!
//! A configuration needs flat keys with strings, numbers and lists of strings, nothing more, so
//! that is all this reads. No dependency enters the trusted base for it. Every file it accepts is
//! valid TOML that a full TOML parser reads to the same values (checked by the `parse_config`
//! fuzz target against the `toml` crate), so moving to one later changes nothing for operators.
//!
//! **Accepted**, one item per line, lines ending in LF or CRLF:
//!
//! - blank lines, and comments from `#` to the end of the line;
//! - `key = value`, with spaces or tabs around the `=` and an optional comment after the value;
//!   `key` is a TOML bare key (`A–Z a–z 0–9 _ -`), each at most once;
//! - a value is a **basic string** (`"…"`, with `\"` and `\\` its only escapes), a **decimal
//!   integer** (digits, no sign, no leading zero, no `_`, at most `i64::MAX`), or an **array of
//!   basic strings** on the same line (`["a", "b"]`, a trailing comma allowed).
//!
//! **Refused, naming the line:** tables, dotted or quoted keys, other value types, other escapes,
//! multi-line arrays, a repeated key, and any control character other than tab.

use std::collections::BTreeMap;

/// A value the subset reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    String(String),
    Integer(u64),
    Strings(Vec<String>),
}

/// A configuration's entries, by key, each with the line it was on (from 1).
pub type Entries = BTreeMap<String, (usize, Value)>;

/// Why a text is not in the subset: the line, and what is wrong there.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {why}")]
pub struct SubsetError {
    pub line: usize,
    pub why: String,
}

/// Reads `text`, or names the first line that is not in the subset.
pub fn parse(text: &str) -> Result<Entries, SubsetError> {
    let mut entries = Entries::new();
    let lines = text.split('\n').count();
    for (index, raw) in text.split('\n').enumerate() {
        let line = index + 1;
        let fail = |why: &str| SubsetError {
            line,
            why: why.to_string(),
        };
        // A CR ends a line only before an LF: every piece but the last was followed by one. A CR
        // anywhere else, the end of the file included, is a control character, as in TOML.
        let content = match raw.strip_suffix('\r') {
            Some(content) if line < lines => content,
            _ => raw,
        };
        if let Some(c) = content.chars().find(|&c| is_control(c)) {
            return Err(fail(&format!("control character U+{:04X}", u32::from(c))));
        }
        let mut cursor = Cursor::new(content);
        cursor.skip_space();
        if cursor.at_end_or_comment() {
            continue;
        }
        let key = cursor.bare_key().map_err(|why| fail(&why))?;
        cursor.skip_space();
        if !cursor.eat('=') {
            return Err(fail("expected `=` after the key"));
        }
        cursor.skip_space();
        let value = cursor.value().map_err(|why| fail(&why))?;
        cursor.skip_space();
        if !cursor.at_end_or_comment() {
            return Err(fail("unexpected text after the value"));
        }
        if entries.insert(key.clone(), (line, value)).is_some() {
            return Err(fail(&format!("`{key}` is given twice")));
        }
    }
    Ok(entries)
}

/// The control characters TOML refuses outside strings and comments, and this subset refuses
/// everywhere: all but tab.
fn is_control(c: char) -> bool {
    (c.is_control() && c != '\t') || c == '\u{7f}'
}

/// A position in one line.
struct Cursor<'a> {
    rest: &'a str,
}

impl<'a> Cursor<'a> {
    fn new(line: &'a str) -> Cursor<'a> {
        Cursor { rest: line }
    }

    fn peek(&self) -> Option<char> {
        self.rest.chars().next()
    }

    fn eat(&mut self, c: char) -> bool {
        match self.rest.strip_prefix(c) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn skip_space(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t']);
    }

    fn at_end_or_comment(&self) -> bool {
        self.rest.is_empty() || self.rest.starts_with('#')
    }

    fn bare_key(&mut self) -> Result<String, String> {
        let end = self
            .rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .unwrap_or(self.rest.len());
        if end == 0 {
            return Err(match self.peek() {
                Some('[') => "tables are not read; every key is at the top level".into(),
                Some('"' | '\'') => "quoted keys are not read; use a bare key".into(),
                _ => "expected a key".into(),
            });
        }
        let (key, rest) = self.rest.split_at(end);
        if rest.starts_with('.') {
            return Err("dotted keys are not read; every key is at the top level".into());
        }
        self.rest = rest;
        Ok(key.to_string())
    }

    fn value(&mut self) -> Result<Value, String> {
        match self.peek() {
            Some('"') => self.string().map(Value::String),
            Some('[') => self.strings().map(Value::Strings),
            Some('0'..='9') => self.integer().map(Value::Integer),
            Some('\'') => Err("literal strings are not read; use \"…\"".into()),
            Some(_) => Err("expected a string, a number or a list of strings".into()),
            None => Err("expected a value after `=`".into()),
        }
    }

    /// A basic string, from its opening quote.
    fn string(&mut self) -> Result<String, String> {
        if self.rest.starts_with("\"\"\"") {
            return Err("multi-line strings are not read".into());
        }
        self.eat('"');
        let mut out = String::new();
        let mut chars = self.rest.char_indices();
        while let Some((i, c)) = chars.next() {
            match c {
                '"' => {
                    self.rest = &self.rest[i + 1..];
                    return Ok(out);
                }
                '\\' => match chars.next() {
                    Some((_, '"')) => out.push('"'),
                    Some((_, '\\')) => out.push('\\'),
                    _ => return Err("only \\\" and \\\\ are read as escapes".into()),
                },
                c => out.push(c),
            }
        }
        Err("a string is not closed on its line".into())
    }

    /// An array of basic strings on one line, from its opening bracket.
    fn strings(&mut self) -> Result<Vec<String>, String> {
        self.eat('[');
        let mut out = Vec::new();
        loop {
            self.skip_space();
            match self.peek() {
                Some(']') => {
                    self.eat(']');
                    return Ok(out);
                }
                Some('"') => out.push(self.string()?),
                None => return Err("a list is not closed on its line".into()),
                Some(_) => return Err("a list holds strings only".into()),
            }
            self.skip_space();
            if !self.eat(',') && self.peek() != Some(']') {
                return Err("expected `,` or `]` after a list's string".into());
            }
        }
    }

    /// A decimal integer: digits, no leading zero, at most `i64::MAX` (TOML's integers).
    fn integer(&mut self) -> Result<u64, String> {
        let end = self
            .rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(self.rest.len());
        let (digits, rest) = self.rest.split_at(end);
        if rest.starts_with(['_', '.', 'e', 'E', 'x', 'o', 'b', ':', '-']) {
            return Err("only plain decimal integers are read".into());
        }
        if digits.len() > 1 && digits.starts_with('0') {
            return Err("an integer has no leading zero".into());
        }
        let value: u64 = digits
            .parse()
            .ok()
            .filter(|&v| v <= i64::MAX as u64)
            .ok_or("an integer is at most 9223372036854775807")?;
        self.rest = rest;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Entries {
        parse(text).unwrap_or_else(|e| panic!("{text:?}: {e}"))
    }

    fn refused(text: &str, line: usize, why: &str) {
        let error = parse(text).expect_err(text);
        assert_eq!(error.line, line, "{text:?}: {error}");
        assert!(error.why.contains(why), "{text:?}: {error}");
    }

    #[test]
    fn the_subset_reads_flat_strings_numbers_and_lists() {
        let entries = read(
            "# a comment\n\nname = \"a \\\"q\\\" b\\\\c\"  # after\r\n\
             \tcount=12\nlist = [ \"x\" , \"y\", ]\nnone = []\nzero = 0\n",
        );
        let value = |k: &str| entries[k].1.clone();
        assert_eq!(value("name"), Value::String("a \"q\" b\\c".into()));
        assert_eq!(value("count"), Value::Integer(12));
        assert_eq!(value("list"), Value::Strings(vec!["x".into(), "y".into()]));
        assert_eq!(value("none"), Value::Strings(vec![]));
        assert_eq!(value("zero"), Value::Integer(0));
        assert_eq!(entries["count"].0, 4, "each entry keeps its line");
        assert_eq!(read("").len(), 0);
        assert_eq!(
            read("max = 9223372036854775807")["max"].1,
            Value::Integer(i64::MAX as u64)
        );
    }

    #[test]
    fn what_is_not_in_the_subset_is_refused_by_line() {
        refused("a = 1\n[table]\n", 2, "tables");
        refused("a.b = 1", 1, "dotted");
        refused("\"a\" = 1", 1, "quoted keys");
        refused("a = 'x'", 1, "literal strings");
        refused("a = \"\"\"x\"\"\"", 1, "multi-line strings");
        refused("a = \"x\\n\"", 1, "escapes");
        refused("a = \"x", 1, "not closed");
        refused("a = [\"x\",\n\"y\"]", 1, "not closed");
        refused("a = [1]", 1, "strings only");
        refused("a = [\"x\" \"y\"]", 1, "`,` or `]`");
        refused("a = true", 1, "expected a string");
        refused("a = 1.5", 1, "plain decimal");
        refused("a = 1_000", 1, "plain decimal");
        refused("a = 0x10", 1, "plain decimal");
        refused("a = 1979-05-27", 1, "plain decimal");
        refused("a = 01", 1, "leading zero");
        refused("a = 9223372036854775808", 1, "at most");
        refused("a = -1", 1, "expected a string");
        refused("a = 1 b", 1, "after the value");
        refused("a 1", 1, "`=`");
        refused("a =", 1, "expected a value");
        refused("a = 1\na = 2", 2, "twice");
        refused("a = \"x\u{0}\"", 1, "control character");
        refused("a = 1\r\r\n", 1, "control character");
        refused("a = 1\r", 1, "control character"); // a CR at the end of the file ends no line
        refused("a = 1 # \u{7f}", 1, "control character");
    }
}
