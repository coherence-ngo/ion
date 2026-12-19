use std::collections::HashSet;

use serde::Serialize;
use serde_json::Value;

use crate::error::{AdapterError, Result};

const MAX_JSON_NESTING: usize = 64;
const MAX_JSON_OBJECT_MEMBERS: usize = 128;
const MAX_JSON_MEMBER_NAME_BYTES: usize = 256;

pub(crate) fn parse_canonical<T>(bytes: &[u8], label: &str) -> Result<T>
where
    T: serde::de::DeserializeOwned,
{
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err(AdapterError::new(format!(
            "{label}: UTF-8 BOM is forbidden"
        )));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|error| AdapterError::context(&format!("{label}: invalid UTF-8"), error))?;
    DuplicateScanner::new(text.as_bytes(), label).scan()?;
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|error| AdapterError::context(&format!("{label}: invalid JSON"), error))?;
    let canonical = canonical_json_bytes(&value)?;
    if canonical != bytes {
        return Err(AdapterError::new(format!(
            "{label}: bytes are not deterministic canonical JSON"
        )));
    }
    serde_json::from_value(value)
        .map_err(|error| AdapterError::context(&format!("{label}: invalid JSON"), error))
}

pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let value = serde_json::to_value(value)
        .map_err(|error| AdapterError::context("canonical JSON projection failed", error))?;
    let mut output = Vec::new();
    write_canonical_value(&mut output, &value)?;
    Ok(output)
}

fn write_canonical_value(output: &mut Vec<u8>, value: &Value) -> Result<()> {
    match value {
        Value::Null => output.extend_from_slice(b"null"),
        Value::Bool(true) => output.extend_from_slice(b"true"),
        Value::Bool(false) => output.extend_from_slice(b"false"),
        Value::Number(number) => output.extend_from_slice(number.to_string().as_bytes()),
        Value::String(string) => serde_json::to_writer(output, string)
            .map_err(|error| AdapterError::context("canonical JSON string failed", error))?,
        Value::Array(values) => {
            output.push(b'[');
            for (index, item) in values.iter().enumerate() {
                if index > 0 {
                    output.push(b',');
                }
                write_canonical_value(output, item)?;
            }
            output.push(b']');
        }
        Value::Object(object) => {
            output.push(b'{');
            let mut keys: Vec<_> = object.keys().collect();
            // UTF-8 lexicographic order is Unicode scalar-value order for valid strings.
            keys.sort_unstable();
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    output.push(b',');
                }
                serde_json::to_writer(&mut *output, key).map_err(|error| {
                    AdapterError::context("canonical JSON member name failed", error)
                })?;
                output.push(b':');
                write_canonical_value(output, &object[key])?;
            }
            output.push(b'}');
        }
    }
    Ok(())
}

struct DuplicateScanner<'a> {
    bytes: &'a [u8],
    cursor: usize,
    tokens: usize,
    label: &'a str,
}

impl<'a> DuplicateScanner<'a> {
    const fn new(bytes: &'a [u8], label: &'a str) -> Self {
        Self {
            bytes,
            cursor: 0,
            tokens: 0,
            label,
        }
    }

    fn scan(mut self) -> Result<()> {
        self.scan_value(0)?;
        self.skip_whitespace();
        if self.cursor != self.bytes.len() {
            return self.fail("trailing bytes after JSON value");
        }
        Ok(())
    }

    fn fail<T>(&self, message: &str) -> Result<T> {
        Err(AdapterError::new(format!(
            "{}: {message} at byte {}",
            self.label, self.cursor
        )))
    }

    fn bump_token(&mut self) -> Result<()> {
        self.tokens = self
            .tokens
            .checked_add(1)
            .ok_or_else(|| AdapterError::new(format!("{}: JSON token overflow", self.label)))?;
        // The sealed byte ceiling is the shared admission bound. Every counted
        // JSON token consumes at least one source byte, so this check retains
        // overflow/logic defence without silently narrowing a schema-valid
        // request through a Rust-only token limit.
        if self.tokens > self.bytes.len() {
            return Err(AdapterError::new(format!(
                "{}: JSON token count exceeds source length",
                self.label
            )));
        }
        Ok(())
    }

    fn skip_whitespace(&mut self) {
        while self
            .bytes
            .get(self.cursor)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
        {
            self.cursor += 1;
        }
    }

    fn scan_value(&mut self, depth: usize) -> Result<()> {
        if depth > MAX_JSON_NESTING {
            return Err(AdapterError::new(format!(
                "{}: JSON nesting bound exceeded",
                self.label
            )));
        }
        self.bump_token()?;
        self.skip_whitespace();
        match self.bytes.get(self.cursor).copied() {
            Some(b'"') => {
                self.scan_string()?;
                Ok(())
            }
            Some(b'{') => self.scan_object(depth + 1),
            Some(b'[') => self.scan_array(depth + 1),
            Some(b't') => self.scan_literal(b"true"),
            Some(b'f') => self.scan_literal(b"false"),
            Some(b'n') => self.scan_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.scan_number(),
            Some(_) => self.fail("invalid JSON value"),
            None => self.fail("truncated JSON value"),
        }
    }

    fn scan_object(&mut self, depth: usize) -> Result<()> {
        self.cursor += 1;
        self.skip_whitespace();
        let mut keys = HashSet::new();
        if self.bytes.get(self.cursor) == Some(&b'}') {
            self.cursor += 1;
            return Ok(());
        }
        loop {
            if keys.len() >= MAX_JSON_OBJECT_MEMBERS {
                return Err(AdapterError::new(format!(
                    "{}: JSON object member bound exceeded",
                    self.label
                )));
            }
            if self.bytes.get(self.cursor) != Some(&b'"') {
                return self.fail("object member name is not a string");
            }
            self.bump_token()?;
            let key = self.scan_string()?;
            if key.len() > MAX_JSON_MEMBER_NAME_BYTES {
                return Err(AdapterError::new(format!(
                    "{}: JSON member name bound exceeded",
                    self.label
                )));
            }
            if !keys.insert(key.clone()) {
                return Err(AdapterError::new(format!(
                    "{}: duplicate JSON member {:?}",
                    self.label, key
                )));
            }
            self.skip_whitespace();
            if self.bytes.get(self.cursor) != Some(&b':') {
                return self.fail("missing colon after object member");
            }
            self.cursor += 1;
            self.scan_value(depth)?;
            self.skip_whitespace();
            match self.bytes.get(self.cursor) {
                Some(b'}') => {
                    self.cursor += 1;
                    return Ok(());
                }
                Some(b',') => {
                    self.cursor += 1;
                    self.skip_whitespace();
                }
                _ => return self.fail("missing comma between object members"),
            }
        }
    }

    fn scan_array(&mut self, depth: usize) -> Result<()> {
        self.cursor += 1;
        self.skip_whitespace();
        if self.bytes.get(self.cursor) == Some(&b']') {
            self.cursor += 1;
            return Ok(());
        }
        loop {
            self.scan_value(depth)?;
            self.skip_whitespace();
            match self.bytes.get(self.cursor) {
                Some(b']') => {
                    self.cursor += 1;
                    return Ok(());
                }
                Some(b',') => {
                    self.cursor += 1;
                    self.skip_whitespace();
                }
                _ => return self.fail("missing comma between array items"),
            }
        }
    }

    fn scan_string(&mut self) -> Result<String> {
        let start = self.cursor;
        self.cursor += 1;
        while let Some(byte) = self.bytes.get(self.cursor).copied() {
            match byte {
                b'"' => {
                    self.cursor += 1;
                    return serde_json::from_slice(&self.bytes[start..self.cursor]).map_err(
                        |error| {
                            AdapterError::context(
                                &format!("{}: invalid JSON string", self.label),
                                error,
                            )
                        },
                    );
                }
                b'\\' => {
                    self.cursor += 1;
                    let Some(escape) = self.bytes.get(self.cursor).copied() else {
                        return self.fail("truncated JSON escape");
                    };
                    if escape == b'u' {
                        let end = self.cursor.saturating_add(5);
                        let Some(digits) = self.bytes.get(self.cursor + 1..end) else {
                            return self.fail("truncated Unicode escape");
                        };
                        if !digits.iter().all(u8::is_ascii_hexdigit) {
                            return self.fail("invalid Unicode escape");
                        }
                        self.cursor = end;
                        continue;
                    }
                    if !matches!(
                        escape,
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't'
                    ) {
                        return self.fail("invalid JSON escape");
                    }
                    self.cursor += 1;
                }
                0x00..=0x1f => return self.fail("unescaped control character in JSON string"),
                _ => self.cursor += 1,
            }
        }
        self.fail("unterminated JSON string")
    }

    fn scan_literal(&mut self, literal: &[u8]) -> Result<()> {
        if self.bytes.get(self.cursor..self.cursor + literal.len()) != Some(literal) {
            return self.fail("invalid JSON literal");
        }
        self.cursor += literal.len();
        Ok(())
    }

    fn scan_number(&mut self) -> Result<()> {
        if self.bytes.get(self.cursor) == Some(&b'-') {
            self.cursor += 1;
        }
        match self.bytes.get(self.cursor).copied() {
            Some(b'0') => self.cursor += 1,
            Some(b'1'..=b'9') => {
                self.cursor += 1;
                while self.bytes.get(self.cursor).is_some_and(u8::is_ascii_digit) {
                    self.cursor += 1;
                }
            }
            _ => return self.fail("invalid JSON number"),
        }
        if self.bytes.get(self.cursor) == Some(&b'.') {
            self.cursor += 1;
            let start = self.cursor;
            while self.bytes.get(self.cursor).is_some_and(u8::is_ascii_digit) {
                self.cursor += 1;
            }
            if self.cursor == start {
                return self.fail("fraction has no digit");
            }
        }
        if self
            .bytes
            .get(self.cursor)
            .is_some_and(|byte| matches!(byte, b'e' | b'E'))
        {
            self.cursor += 1;
            if self
                .bytes
                .get(self.cursor)
                .is_some_and(|byte| matches!(byte, b'+' | b'-'))
            {
                self.cursor += 1;
            }
            let start = self.cursor;
            while self.bytes.get(self.cursor).is_some_and(u8::is_ascii_digit) {
                self.cursor += 1;
            }
            if self.cursor == start {
                return self.fail("exponent has no digit");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use super::*;

    #[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Tiny {
        a: u64,
        nested: Nested,
    }

    #[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Nested {
        value: String,
    }

    #[test]
    fn strict_parser_rejects_ambiguous_or_noncanonical_json() {
        let canonical = br#"{"a":1,"nested":{"value":"ok"}}"#;
        let parsed: Tiny = parse_canonical(canonical, "tiny").expect("canonical JSON parses");
        assert_eq!(parsed.a, 1);

        for invalid in [
            br#"{"a":1,"a":2,"nested":{"value":"ok"}}"#.as_slice(),
            br#"{"a":1,"nested":{"value":"ok","\u0076alue":"again"}}"#.as_slice(),
            br#"{ "a":1,"nested":{"value":"ok"}}"#.as_slice(),
            br#"{"nested":{"value":"ok"},"a":1}"#.as_slice(),
            br#"{"a":1,"nested":{"value":"ok"}} trailing"#.as_slice(),
            br#"{"a":1,"nested":{"value":"ok"},"unknown":true}"#.as_slice(),
        ] {
            assert!(parse_canonical::<Tiny>(invalid, "tiny").is_err());
        }
        assert!(parse_canonical::<Tiny>(b"\xef\xbb\xbf{}", "tiny").is_err());
        assert!(parse_canonical::<Tiny>(&[0xff], "tiny").is_err());
    }
}
