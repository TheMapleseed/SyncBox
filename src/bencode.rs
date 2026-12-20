//! Strict bencode codec for BEP 44 release payloads.

use crate::error::{Error, Result};
use std::collections::BTreeMap;

/// Maximum encoded BEP 44 value size accepted by storing nodes.
pub const MAX_BENCODE_VALUE: usize = 1000;

/// Maximum bencode nesting depth accepted by this crate.
const MAX_DEPTH: usize = 8;

/// A bencode value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Byte string.
    Bytes(Vec<u8>),
    /// Signed integer.
    Int(i64),
    /// Ordered list.
    List(Vec<Self>),
    /// Dictionary with unique, sorted keys.
    Dict(BTreeMap<Vec<u8>, Self>),
}

impl Value {
    /// Encode this value to bencode bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_into(self, &mut out);
        out
    }

    /// Decode a complete bencode buffer, rejecting trailing bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Bencode`] when the input is truncated, oversized, or invalid.
    pub fn decode(input: &[u8]) -> Result<Self> {
        if input.len() > MAX_BENCODE_VALUE {
            return Err(Error::Bencode(format!(
                "value exceeds {MAX_BENCODE_VALUE} bytes"
            )));
        }
        let mut cursor = Cursor { input, pos: 0 };
        let value = decode_value(&mut cursor, 0)?;
        if cursor.pos != input.len() {
            return Err(Error::Bencode("trailing bytes after bencode value".into()));
        }
        Ok(value)
    }

    /// Borrow this value as a dictionary.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Bencode`] when the value is not a dictionary.
    pub fn as_dict(&self) -> Result<&BTreeMap<Vec<u8>, Self>> {
        match self {
            Self::Dict(map) => Ok(map),
            _ => Err(Error::Bencode("expected dictionary".into())),
        }
    }

    /// Borrow this value as bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Bencode`] when the value is not a byte string.
    pub fn as_bytes(&self) -> Result<&[u8]> {
        match self {
            Self::Bytes(bytes) => Ok(bytes),
            _ => Err(Error::Bencode("expected byte string".into())),
        }
    }

    /// Borrow this value as UTF-8 text.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Bencode`] when the value is not valid UTF-8 text.
    pub fn as_str(&self) -> Result<&str> {
        std::str::from_utf8(self.as_bytes()?)
            .map_err(|_| Error::Bencode("expected UTF-8 string".into()))
    }

    /// Borrow this value as an integer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Bencode`] when the value is not an integer.
    pub fn as_int(&self) -> Result<i64> {
        match self {
            Self::Int(value) => Ok(*value),
            _ => Err(Error::Bencode("expected integer".into())),
        }
    }

    /// Borrow this value as a list.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Bencode`] when the value is not a list.
    pub fn as_list(&self) -> Result<&[Self]> {
        match self {
            Self::List(items) => Ok(items),
            _ => Err(Error::Bencode("expected list".into())),
        }
    }
}

fn encode_into(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Bytes(bytes) => {
            out.extend_from_slice(bytes.len().to_string().as_bytes());
            out.push(b':');
            out.extend_from_slice(bytes);
        }
        Value::Int(number) => {
            out.push(b'i');
            out.extend_from_slice(number.to_string().as_bytes());
            out.push(b'e');
        }
        Value::List(items) => {
            out.push(b'l');
            for item in items {
                encode_into(item, out);
            }
            out.push(b'e');
        }
        Value::Dict(map) => {
            out.push(b'd');
            for (key, item) in map {
                encode_into(&Value::Bytes(key.clone()), out);
                encode_into(item, out);
            }
            out.push(b'e');
        }
    }
}

struct Cursor<'a> {
    input: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Result<u8> {
        self.input
            .get(self.pos)
            .copied()
            .ok_or_else(|| Error::Bencode("unexpected end of input".into()))
    }

    fn bump(&mut self) -> Result<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Ok(byte)
    }

    fn take(&mut self, len: usize) -> Result<&[u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| Error::Bencode("length overflow".into()))?;
        let slice = self
            .input
            .get(self.pos..end)
            .ok_or_else(|| Error::Bencode("truncated byte string".into()))?;
        self.pos = end;
        Ok(slice)
    }
}

fn decode_value(cursor: &mut Cursor<'_>, depth: usize) -> Result<Value> {
    if depth > MAX_DEPTH {
        return Err(Error::Bencode("nesting too deep".into()));
    }
    match cursor.peek()? {
        b'i' => decode_int(cursor),
        b'l' => decode_list(cursor, depth),
        b'd' => decode_dict(cursor, depth),
        b'0'..=b'9' => decode_bytes(cursor),
        other => Err(Error::Bencode(format!("unexpected byte {other}"))),
    }
}

fn decode_int(cursor: &mut Cursor<'_>) -> Result<Value> {
    cursor.bump()?;
    let start = cursor.pos;
    if cursor.peek()? == b'-' {
        cursor.bump()?;
    }
    let digits_start = cursor.pos;
    while cursor.pos < cursor.input.len() && cursor.input[cursor.pos].is_ascii_digit() {
        cursor.pos += 1;
    }
    if cursor.pos == digits_start {
        return Err(Error::Bencode("integer missing digits".into()));
    }
    if cursor.bump()? != b'e' {
        return Err(Error::Bencode("integer missing terminator".into()));
    }
    let text = std::str::from_utf8(&cursor.input[start..cursor.pos - 1])
        .map_err(|_| Error::Bencode("integer is not ASCII".into()))?;
    if text == "-0" || (text.starts_with('0') && text.len() > 1) || text.starts_with("-0") {
        return Err(Error::Bencode("integer has invalid leading zeros".into()));
    }
    let value = text
        .parse::<i64>()
        .map_err(|_| Error::Bencode("integer out of range".into()))?;
    Ok(Value::Int(value))
}

fn decode_bytes(cursor: &mut Cursor<'_>) -> Result<Value> {
    let start = cursor.pos;
    while cursor.pos < cursor.input.len() && cursor.input[cursor.pos].is_ascii_digit() {
        cursor.pos += 1;
    }
    if cursor.pos == start {
        return Err(Error::Bencode("byte string missing length".into()));
    }
    if cursor.input[start] == b'0' && cursor.pos - start > 1 {
        return Err(Error::Bencode(
            "byte string length has leading zeros".into(),
        ));
    }
    let len_text = std::str::from_utf8(&cursor.input[start..cursor.pos])
        .map_err(|_| Error::Bencode("byte string length is not ASCII".into()))?;
    let len = len_text
        .parse::<usize>()
        .map_err(|_| Error::Bencode("byte string length out of range".into()))?;
    if cursor.bump()? != b':' {
        return Err(Error::Bencode("byte string missing colon".into()));
    }
    Ok(Value::Bytes(cursor.take(len)?.to_vec()))
}

fn decode_list(cursor: &mut Cursor<'_>, depth: usize) -> Result<Value> {
    cursor.bump()?;
    let mut items = Vec::new();
    while cursor.peek()? != b'e' {
        items.push(decode_value(cursor, depth + 1)?);
    }
    cursor.bump()?;
    Ok(Value::List(items))
}

fn decode_dict(cursor: &mut Cursor<'_>, depth: usize) -> Result<Value> {
    cursor.bump()?;
    let mut map = BTreeMap::new();
    let mut previous: Option<Vec<u8>> = None;
    while cursor.peek()? != b'e' {
        let Value::Bytes(key) = decode_bytes(cursor)? else {
            return Err(Error::Bencode("dictionary key must be a string".into()));
        };
        if let Some(prev) = &previous
            && prev >= &key
        {
            return Err(Error::Bencode(
                "dictionary keys must be unique and sorted".into(),
            ));
        }
        previous = Some(key.clone());
        let value = decode_value(cursor, depth + 1)?;
        map.insert(key, value);
    }
    cursor.bump()?;
    Ok(Value::Dict(map))
}

/// Encode a dictionary from string keys.
#[must_use]
pub fn dict(entries: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
    let mut map = BTreeMap::new();
    for (key, value) in entries {
        map.insert(key.as_bytes().to_vec(), value);
    }
    Value::Dict(map)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_nested_dict() {
        let value = dict([
            ("ch", Value::Bytes(b"stable".to_vec())),
            ("sz", Value::Int(42)),
            (
                "url",
                Value::List(vec![Value::Bytes(b"https://cdn.example/a".to_vec())]),
            ),
        ]);
        let encoded = value.encode();
        assert_eq!(Value::decode(&encoded).unwrap(), value);
    }

    #[test]
    fn rejects_unsorted_keys() {
        let err = Value::decode(b"d1:b1:x1:a1:ye").unwrap_err();
        assert!(matches!(err, Error::Bencode(_)));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let err = Value::decode(b"i1ei2e").unwrap_err();
        assert!(matches!(err, Error::Bencode(_)));
    }
}
