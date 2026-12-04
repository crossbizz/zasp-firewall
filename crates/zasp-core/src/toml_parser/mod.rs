//! Pure-Rust, panic-free, zero-dependency TOML 1.0 parser for `zasp-firewall.toml`.

mod strings;
mod tree;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use tree::{ensure_table, insert_dotted_key, push_array_table, resolve_table_mut};

/// Parsed TOML table mapping key names to values.
pub type TomlTable = BTreeMap<String, TomlValue>;

/// Dynamic value tree produced by `parse_toml`.
#[derive(Debug, Clone, PartialEq)]
pub enum TomlValue {
    String(String),
    Integer(i64),
    Float(f64),
    Bool(bool),
    Array(Vec<TomlValue>),
    Table(TomlTable),
}

/// Syntax or structure error returned by `parse_toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TomlParseError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for TomlParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TOML syntax error at line {}: {}",
            self.line, self.message
        )
    }
}

impl std::error::Error for TomlParseError {}

const MAX_NESTING_DEPTH: usize = 16;

/// Parse a TOML document into a root `TomlTable`.
pub fn parse_toml(input: &str) -> Result<TomlTable, TomlParseError> {
    let mut parser = Parser {
        src: input,
        bytes: input.as_bytes(),
        pos: 0,
        line: 1,
    };
    parser.parse_document()
}

pub(crate) struct Parser<'a> {
    pub(crate) src: &'a str,
    pub(crate) bytes: &'a [u8],
    pub(crate) pos: usize,
    pub(crate) line: usize,
}

impl<'a> Parser<'a> {
    pub(crate) fn err(&self, message: impl Into<String>) -> TomlParseError {
        TomlParseError {
            line: self.line,
            message: message.into(),
        }
    }

    pub(crate) fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    pub(crate) fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos.saturating_add(offset)).copied()
    }

    pub(crate) fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
        }
        Some(b)
    }

    pub(crate) fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                    let _ = self.bump();
                } else {
                    break;
                }
            }
            if self.peek() == Some(b'#') {
                while let Some(b) = self.peek() {
                    if b == b'\n' {
                        break;
                    }
                    self.pos += 1;
                }
                continue;
            }
            break;
        }
    }

    fn expect_line_end(&mut self) -> Result<(), TomlParseError> {
        self.skip_ws();
        match self.peek() {
            None => Ok(()),
            Some(b'#') => {
                while let Some(b) = self.peek() {
                    let _ = self.bump();
                    if b == b'\n' {
                        break;
                    }
                }
                Ok(())
            }
            Some(b'\r') => {
                let _ = self.bump();
                if self.peek() == Some(b'\n') {
                    let _ = self.bump();
                }
                Ok(())
            }
            Some(b'\n') => {
                let _ = self.bump();
                Ok(())
            }
            Some(other) => {
                Err(self.err(format!("unexpected trailing character '{}'", other as char)))
            }
        }
    }

    fn parse_document(&mut self) -> Result<TomlTable, TomlParseError> {
        if self.bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            self.pos = 3;
        }
        let mut root = TomlTable::new();
        let mut current_path: Vec<String> = Vec::new();
        let mut explicit_tables: BTreeSet<Vec<String>> = BTreeSet::new();

        loop {
            self.skip_ws_and_comments();
            let Some(b) = self.peek() else {
                break;
            };
            if b == b'[' {
                current_path = self.parse_header(&mut root, &mut explicit_tables)?;
            } else {
                self.parse_assignment(&mut root, &current_path)?;
            }
        }
        Ok(root)
    }

    fn parse_header(
        &mut self,
        root: &mut TomlTable,
        explicit_tables: &mut BTreeSet<Vec<String>>,
    ) -> Result<Vec<String>, TomlParseError> {
        if self.peek_at(1) == Some(b'[') {
            let _ = self.bump();
            let _ = self.bump();
            self.skip_ws();
            let path = self.parse_key_path()?;
            self.skip_ws();
            if self.peek() != Some(b']') || self.peek_at(1) != Some(b']') {
                return Err(self.err("expected ']]' to close array-of-tables header"));
            }
            let _ = self.bump();
            let _ = self.bump();
            self.expect_line_end()?;
            push_array_table(root, &path).map_err(|m| self.err(m))?;
            return Ok(path);
        }
        let _ = self.bump();
        self.skip_ws();
        let path = self.parse_key_path()?;
        self.skip_ws();
        if self.peek() != Some(b']') {
            return Err(self.err("expected ']' to close table header"));
        }
        let _ = self.bump();
        self.expect_line_end()?;
        if !explicit_tables.insert(path.clone()) {
            return Err(self.err(format!("duplicate table header '[{}]'", path.join("."))));
        }
        ensure_table(root, &path).map_err(|m| self.err(m))?;
        Ok(path)
    }

    fn parse_assignment(
        &mut self,
        root: &mut TomlTable,
        current_path: &[String],
    ) -> Result<(), TomlParseError> {
        let key_path = self.parse_key_path()?;
        self.skip_ws();
        if self.peek() != Some(b'=') {
            return Err(self.err("expected '=' after key"));
        }
        let _ = self.bump();
        self.skip_ws();
        let value = self.parse_value(0)?;
        self.expect_line_end()?;
        let target = resolve_table_mut(root, current_path).map_err(|m| self.err(m))?;
        insert_dotted_key(target, &key_path, value).map_err(|m| self.err(m))
    }

    pub(crate) fn parse_key_path(&mut self) -> Result<Vec<String>, TomlParseError> {
        let mut parts = Vec::new();
        loop {
            self.skip_ws();
            parts.push(self.parse_single_key()?);
            self.skip_ws();
            if self.peek() == Some(b'.') {
                let _ = self.bump();
            } else {
                break;
            }
        }
        if parts.is_empty() {
            return Err(self.err("expected key name"));
        }
        Ok(parts)
    }

    fn parse_single_key(&mut self) -> Result<String, TomlParseError> {
        match self.peek() {
            Some(b'"') => self.parse_basic_string(),
            Some(b'\'') => self.parse_literal_string(),
            Some(b) if is_bare_key_byte(b) => {
                let start = self.pos;
                while let Some(ch) = self.peek() {
                    if is_bare_key_byte(ch) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                self.src
                    .get(start..self.pos)
                    .map(str::to_string)
                    .ok_or_else(|| self.err("invalid UTF-8 in key"))
            }
            Some(other) => {
                Err(self.err(format!("unexpected character '{}' in key", other as char)))
            }
            None => Err(self.err("unexpected end of input while reading key")),
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<TomlValue, TomlParseError> {
        if depth > MAX_NESTING_DEPTH {
            return Err(self.err("maximum TOML nesting depth exceeded"));
        }
        match self.peek() {
            Some(b'"') => {
                if self.peek_at(1) == Some(b'"') && self.peek_at(2) == Some(b'"') {
                    self.parse_multiline_basic_string().map(TomlValue::String)
                } else {
                    self.parse_basic_string().map(TomlValue::String)
                }
            }
            Some(b'\'') => {
                if self.peek_at(1) == Some(b'\'') && self.peek_at(2) == Some(b'\'') {
                    self.parse_multiline_literal_string().map(TomlValue::String)
                } else {
                    self.parse_literal_string().map(TomlValue::String)
                }
            }
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'{') => self.parse_inline_table(depth + 1),
            Some(_) => self.parse_scalar(),
            None => Err(self.err("expected value")),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<TomlValue, TomlParseError> {
        let _ = self.bump();
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                let _ = self.bump();
                return Ok(TomlValue::Array(items));
            }
            items.push(self.parse_value(depth)?);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => {
                    let _ = self.bump();
                }
                Some(b']') => {
                    let _ = self.bump();
                    return Ok(TomlValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_inline_table(&mut self, depth: usize) -> Result<TomlValue, TomlParseError> {
        let _ = self.bump();
        let mut table = TomlTable::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            let _ = self.bump();
            return Ok(TomlValue::Table(table));
        }
        loop {
            self.skip_ws();
            let key_path = self.parse_key_path()?;
            self.skip_ws();
            if self.peek() != Some(b'=') {
                return Err(self.err("expected '=' in inline table"));
            }
            let _ = self.bump();
            self.skip_ws();
            let val = self.parse_value(depth)?;
            insert_dotted_key(&mut table, &key_path, val).map_err(|m| self.err(m))?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    let _ = self.bump();
                }
                Some(b'}') => {
                    let _ = self.bump();
                    return Ok(TomlValue::Table(table));
                }
                _ => return Err(self.err("expected ',' or '}' in inline table")),
            }
        }
    }
}

fn is_bare_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}
