//! Validate the number-free subset of RFC 8785 used by the proposed profile.
//! Check canonical encoding directly, before materializing any JSON tree.
//! String decoding/encoding uses serde_json; this is not a general JCS engine.
//! No application schema or authenticity is established by this module.

use std::fmt;
use zeroize::Zeroizing;

pub const MAX_JSON_BYTES: usize = 8 * 1024 * 1024;
const MAX_STRING_BYTES: usize = 4096;
const MAX_STRING_WIRE: usize = 6 * MAX_STRING_BYTES + 2;
const MAX_DEPTH: usize = 32;
const MAX_NODES: usize = 1_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Size,
    Syntax,
    StringLimit,
    NoncanonicalString,
    KeyOrderOrDuplicate,
    NumberForbidden,
    Depth,
    Nodes,
    NotObject,
    Trailing,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error {
    pub kind: Kind,
    pub offset: usize,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Canonical JSON at byte {}: {:?}", self.offset, self.kind)
    }
}
impl std::error::Error for Error {}

/// Validate one canonical JSON object. No whitespace outside strings,
/// duplicate names, JSON numbers, BOM, trailing bytes or noncanonical escapes.
/// Root object depth is one; count every value and member name in node budget.
/// All strings in manifest/payload JSON covered here are limited to 4 KiB.
/// The separate enrollment wrapper (with longer JWS strings) will need its
/// own bounded decoder. An error never contains the input string or key name.
pub fn validate_object(input: &[u8]) -> Result<(), Error> {
    validate_and_profile(input).map(drop)
}

/// Validate the entire object and return the exact JSON value bytes of its
/// top-level profile member, if present. No JSON value tree is constructed.
pub(crate) fn validate_and_profile(input: &[u8]) -> Result<Option<&[u8]>, Error> {
    let mut p = Parser { input, pos: 0, nodes: 0, profile_range: None };
    if input.len() > MAX_JSON_BYTES {
        return Err(p.err(Kind::Size));
    }
    if p.peek() != Some(b'{') {
        return Err(p.err(Kind::NotObject));
    }
    p.value(1)?;
    if p.pos != input.len() {
        return Err(p.err(Kind::Trailing));
    }
    Ok(p.profile_range.map(|(start, end)| &input[start..end]))
}

struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
    nodes: usize,
    profile_range: Option<(usize, usize)>,
}
impl Parser<'_> {
    fn err(&self, kind: Kind) -> Error {
        Error { kind, offset: self.pos }
    }
    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }
    fn take(&mut self, expected: u8) -> Result<(), Error> {
        if self.peek() != Some(expected) {
            return Err(self.err(Kind::Syntax));
        }
        self.pos += 1;
        Ok(())
    }
    fn count(&mut self) -> Result<(), Error> {
        if self.nodes == MAX_NODES {
            return Err(self.err(Kind::Nodes));
        }
        self.nodes += 1;
        Ok(())
    }
    fn literal(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if !self.input[self.pos..].starts_with(bytes) {
            return Err(self.err(Kind::Syntax));
        }
        self.pos += bytes.len();
        Ok(())
    }
    fn string(&mut self) -> Result<Zeroizing<String>, Error> {
        let start = self.pos;
        self.take(b'"')?;
        loop {
            if self.pos - start >= MAX_STRING_WIRE {
                return Err(self.err(Kind::StringLimit));
            }
            match self.peek() {
                Some(b'"') => {
                    self.pos += 1;
                    break;
                }
                Some(b'\\') => {
                    self.pos += 1;
                    // Skip the escaped byte for finding the closing quote;
                    // the standard decoder validates the complete escape.
                    if self.peek().is_none() {
                        return Err(self.err(Kind::Syntax));
                    }
                    self.pos += 1;
                }
                Some(0..=0x1f) | None => return Err(self.err(Kind::Syntax)),
                Some(_) => self.pos += 1,
            }
        }
        let raw = &self.input[start..self.pos];
        let value = Zeroizing::new(serde_json::from_slice::<String>(raw).map_err(|_| self.err(Kind::Syntax))?);
        if value.len() > MAX_STRING_BYTES {
            return Err(self.err(Kind::StringLimit));
        }
        // serde_json uses the required JSON string escapes (including lower
        // case hex for control escapes). Test RFC 8785 string vectors below.
        let encoded = Zeroizing::new(serde_json::to_vec(value.as_str()).map_err(|_| self.err(Kind::Syntax))?);
        if encoded.as_slice() != raw {
            return Err(self.err(Kind::NoncanonicalString));
        }
        Ok(value)
    }

    fn value(&mut self, depth: usize) -> Result<(), Error> {
        if depth > MAX_DEPTH {
            return Err(self.err(Kind::Depth));
        }
        self.count()?;
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string().map(drop),
            Some(b't') => self.literal(b"true"),
            Some(b'f') => self.literal(b"false"),
            Some(b'n') => self.literal(b"null"),
            Some(b'-' | b'0'..=b'9') => Err(self.err(Kind::NumberForbidden)),
            _ => Err(self.err(Kind::Syntax)),
        }
    }

    fn object(&mut self, depth: usize) -> Result<(), Error> {
        self.take(b'{')?;
        if self.peek() == Some(b'}') {
            return self.take(b'}');
        }
        let mut previous: Option<Zeroizing<String>> = None;
        loop {
            self.count()?;
            let key = self.string()?;
            // RFC 8785 uses UTF-16 code unit order, not UTF-8 byte order.
            // Strict increase rejects duplicate names as well as wrong order.
            if previous.as_ref().is_some_and(|p| p.encode_utf16().cmp(key.encode_utf16()).is_ge()) {
                return Err(self.err(Kind::KeyOrderOrDuplicate));
            }
            let is_profile = depth == 1 && key.as_str() == "profile";
            previous = Some(key);
            self.take(b':')?;
            let start = self.pos;
            self.value(depth + 1)?;
            if is_profile { self.profile_range = Some((start, self.pos)); }
            match self.peek() {
                Some(b',') => self.take(b',')?,
                Some(b'}') => return self.take(b'}'),
                _ => return Err(self.err(Kind::Syntax)),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<(), Error> {
        self.take(b'[')?;
        if self.peek() == Some(b']') {
            return self.take(b']');
        }
        loop {
            self.value(depth + 1)?;
            match self.peek() {
                Some(b',') => self.take(b',')?,
                Some(b']') => return self.take(b']'),
                _ => return Err(self.err(Kind::Syntax)),
            }
        }
    }
}

// Test builder for fixture objects with ASCII field names, independent of
// serde_json's preserve_order feature. This is not a general JCS serializer.
// Recursively insert object names in sorted order before serialization.
#[cfg(test)]
pub(crate) fn test_encode(value: &serde_json::Value) -> Vec<u8> {
    use serde_json::Value;
    fn sorted(value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                assert!(map.keys().all(|key| key.is_ascii()));
                let mut entries: Vec<_> = map.iter().collect();
                entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
                Value::Object(entries.into_iter().map(|(k, v)| (k.clone(), sorted(v))).collect())
            }
            Value::Array(values) => Value::Array(values.iter().map(sorted).collect()),
            _ => value.clone(),
        }
    }
    serde_json::to_vec(&sorted(value)).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_subset_and_unicode_order() {
        for input in [
            r#"{}"#,
            r#"{"a":["0",true,false,null],"b":{"c":"a/b\"\\\b\t\n\f\r\u000b"}}"#,
            r#"{"\r":"cr","1":"one","ö":"latin","€":"euro","😀":"supplementary","דּ":"hebrew"}"#,
            r#"{"a":"18446744073709551615"}"#,
        ] {
            assert!(validate_object(input.as_bytes()).is_ok(), "{input}");
        }
        let correct = "{\"😀\":\"one\",\"\u{e000}\":\"two\"}";
        let wrong = "{\"\u{e000}\":\"two\",\"😀\":\"one\"}";
        assert!(validate_object(correct.as_bytes()).is_ok());
        assert_eq!(validate_object(wrong.as_bytes()).unwrap_err().kind, Kind::KeyOrderOrDuplicate);
    }

    #[test]
    fn invalid_and_noncanonical() {
        for input in [
            r#"{"a":"1","a":"2"}"#, r#"{"b":null,"a":null}"#,
            r#"{"a":{"x":null,"x":null}}"#, r#"{"a":1}"#, r#"{"a":-0}"#,
            r#"{"a":1.0}"#, r#"{"a":"\u0061"}"#, r#"{"a":"\/"}"#,
            r#"{"a":"\u000B"}"#, r#"{"a":"\ud800"}"#, r#"{"a":"\uD83D\uDE00"}"#,
            r#"{"a":null,}"#, r#"{"a":[null,]}"#, r#"{"a": null}"#,
            r#"{"a":null} "#, r#"[]"#, "\u{feff}{}",
        ] {
            assert!(validate_object(input.as_bytes()).is_err(), "{input}");
        }
        assert!(validate_object(b"{\"a\":\"\xff\"}").is_err());
        assert!(!validate_object(b"{\"secret\":\"unterminated").unwrap_err().to_string().contains("secret"));
    }

    #[test]
    fn exact_string_and_depth_bounds() {
        let ok = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_STRING_BYTES));
        assert!(validate_object(ok.as_bytes()).is_ok());
        let bad = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_STRING_BYTES + 1));
        assert_eq!(validate_object(bad.as_bytes()).unwrap_err().kind, Kind::StringLimit);
        let depth = |n: usize| format!("{{\"a\":{}null{}}}", "[".repeat(n), "]".repeat(n));
        assert!(validate_object(depth(MAX_DEPTH - 2).as_bytes()).is_ok());
        assert_eq!(validate_object(depth(MAX_DEPTH - 1).as_bytes()).unwrap_err().kind, Kind::Depth);
    }

    #[test]
    fn node_and_byte_limits() {
        let input = format!("{{\"a\":[{}null]}}", "null,".repeat(MAX_NODES));
        assert_eq!(validate_object(input.as_bytes()).unwrap_err().kind, Kind::Nodes);
        let huge = vec![b' '; MAX_JSON_BYTES + 1];
        assert_eq!(validate_object(&huge).unwrap_err().kind, Kind::Size);
    }
}
