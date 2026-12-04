//! String and scalar value lexers for the panic-free TOML parser.

use super::{Parser, TomlParseError, TomlValue};

impl<'a> Parser<'a> {
    pub(crate) fn parse_basic_string(&mut self) -> Result<String, TomlParseError> {
        if self.bump() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        let mut out = String::new();
        while let Some(b) = self.peek() {
            if b == b'"' {
                let _ = self.bump();
                return Ok(out);
            }
            if b == b'\n' || b == b'\r' {
                return Err(self.err("unterminated basic string"));
            }
            if b == b'\\' {
                let _ = self.bump();
                out.push(self.parse_escape()?);
                continue;
            }
            out.push(self.bump_char()?);
        }
        Err(self.err("unterminated basic string"))
    }

    pub(crate) fn parse_multiline_basic_string(&mut self) -> Result<String, TomlParseError> {
        for _ in 0..3 {
            let _ = self.bump();
        }
        self.strip_leading_newline();
        let mut out = String::new();
        while let Some(b) = self.peek() {
            if b == b'"' && self.peek_at(1) == Some(b'"') && self.peek_at(2) == Some(b'"') {
                for _ in 0..3 {
                    let _ = self.bump();
                }
                return Ok(out);
            }
            if b == b'\\' {
                let _ = self.bump();
                out.push(self.parse_escape()?);
                continue;
            }
            out.push(self.bump_char()?);
        }
        Err(self.err("unterminated multiline basic string"))
    }

    pub(crate) fn parse_literal_string(&mut self) -> Result<String, TomlParseError> {
        if self.bump() != Some(b'\'') {
            return Err(self.err("expected '\\''"));
        }
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'\'' {
                let text = self
                    .src
                    .get(start..self.pos)
                    .ok_or_else(|| self.err("invalid UTF-8 in literal string"))?;
                let _ = self.bump();
                return Ok(text.to_string());
            }
            if b == b'\n' || b == b'\r' {
                return Err(self.err("unterminated literal string"));
            }
            self.pos += 1;
        }
        Err(self.err("unterminated literal string"))
    }

    pub(crate) fn parse_multiline_literal_string(&mut self) -> Result<String, TomlParseError> {
        for _ in 0..3 {
            let _ = self.bump();
        }
        self.strip_leading_newline();
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'\'' && self.peek_at(1) == Some(b'\'') && self.peek_at(2) == Some(b'\'') {
                let text = self
                    .src
                    .get(start..self.pos)
                    .ok_or_else(|| self.err("invalid UTF-8 in multiline literal string"))?;
                for _ in 0..3 {
                    let _ = self.bump();
                }
                return Ok(text.to_string());
            }
            let _ = self.bump();
        }
        Err(self.err("unterminated multiline literal string"))
    }

    pub(crate) fn parse_scalar(&mut self) -> Result<TomlValue, TomlParseError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'}' | b'#') {
                break;
            }
            self.pos += 1;
        }
        let raw = self
            .src
            .get(start..self.pos)
            .ok_or_else(|| self.err("invalid UTF-8 scalar"))?;
        if raw.is_empty() {
            return Err(self.err("expected value"));
        }
        if raw == "true" {
            return Ok(TomlValue::Bool(true));
        }
        if raw == "false" {
            return Ok(TomlValue::Bool(false));
        }
        let cleaned = raw.replace('_', "");
        if !cleaned.contains('.') && !cleaned.contains('e') && !cleaned.contains('E') {
            if let Ok(n) = cleaned.parse::<i64>() {
                return Ok(TomlValue::Integer(n));
            }
        }
        if let Ok(f) = cleaned.parse::<f64>() {
            if f.is_finite() {
                return Ok(TomlValue::Float(f));
            }
        }
        Err(self.err(format!("invalid value '{raw}'")))
    }

    fn strip_leading_newline(&mut self) {
        if self.peek() == Some(b'\r') && self.peek_at(1) == Some(b'\n') {
            let _ = self.bump();
            let _ = self.bump();
        } else if self.peek() == Some(b'\n') {
            let _ = self.bump();
        }
    }

    fn parse_escape(&mut self) -> Result<char, TomlParseError> {
        match self.bump() {
            Some(b'"') => Ok('"'),
            Some(b'\\') => Ok('\\'),
            Some(b'n') => Ok('\n'),
            Some(b'r') => Ok('\r'),
            Some(b't') => Ok('\t'),
            Some(b'b') => Ok('\u{0008}'),
            Some(b'f') => Ok('\u{000C}'),
            Some(b'u') => self.parse_unicode_escape(4),
            Some(b'U') => self.parse_unicode_escape(8),
            Some(other) => Err(self.err(format!("invalid escape sequence '\\{}'", other as char))),
            None => Err(self.err("unterminated escape sequence")),
        }
    }

    fn parse_unicode_escape(&mut self, digits: usize) -> Result<char, TomlParseError> {
        let start = self.pos;
        let end = start.saturating_add(digits);
        let hex = self
            .src
            .get(start..end)
            .ok_or_else(|| self.err("truncated unicode escape"))?;
        let code =
            u32::from_str_radix(hex, 16).map_err(|_| self.err("invalid hex in unicode escape"))?;
        let ch = char::from_u32(code).ok_or_else(|| self.err("invalid unicode scalar value"))?;
        self.pos = end;
        Ok(ch)
    }

    fn bump_char(&mut self) -> Result<char, TomlParseError> {
        let rest = self
            .src
            .get(self.pos..)
            .ok_or_else(|| self.err("invalid UTF-8 boundary"))?;
        let ch = rest
            .chars()
            .next()
            .ok_or_else(|| self.err("unexpected end of input"))?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
        }
        Ok(ch)
    }
}
