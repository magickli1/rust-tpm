//! §2 primitive codecs from TCG TSS JSON Policy v0.7 r08.

use serde_json::{Number, Value};

use super::error::{Error, Result};

/// Encode bytes as BASE16 hex without `0x` (simple TPM2B normal form).
pub(crate) fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Parse BASE16 hex; optional `0x`/`0X` prefix. Empty string → empty vec.
pub(crate) fn hex_to_bytes(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    let hex = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if hex.is_empty() {
        return Ok(Vec::new());
    }
    if !hex.len().is_multiple_of(2) {
        return Err(Error::new("hex string must have even length"));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = from_hex_digit(bytes[i])?;
        let lo = from_hex_digit(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn from_hex_digit(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Error::new("invalid hex digit")),
    }
}

/// BOOL normal form used by TPMS examples (`"yes"` / `"no"`).
pub(crate) fn bool_to_json(v: bool) -> Value {
    Value::String(if v { "yes" } else { "no" }.to_string())
}

/// Accept `"yes"`/`"no"`, booleans, and 0/1 integers (case-insensitive strings).
pub(crate) fn bool_from_json(v: &Value) -> Result<bool> {
    match v {
        Value::Bool(b) => Ok(*b),
        Value::Number(n) => match n.as_u64() {
            Some(0) => Ok(false),
            Some(1) => Ok(true),
            _ => Err(Error::new("BOOL number must be 0 or 1")),
        },
        Value::String(s) => {
            let t = s.trim();
            if t.eq_ignore_ascii_case("yes")
                || t.eq_ignore_ascii_case("set")
                || t.eq_ignore_ascii_case("true")
                || t == "1"
            {
                Ok(true)
            } else if t.eq_ignore_ascii_case("no")
                || t.eq_ignore_ascii_case("clear")
                || t.eq_ignore_ascii_case("false")
                || t == "0"
            {
                Ok(false)
            } else {
                Err(Error::new(format!("invalid BOOL string: {s}")))
            }
        }
        _ => Err(Error::new("BOOL expects string, bool, or 0/1")),
    }
}

/// UINT8..=UINT32 / small UINT64 normal form: JSON integer.
pub(crate) fn u64_to_json(v: u64) -> Value {
    const MAX_JSON_SAFE: u64 = (1u64 << 53) - 1; // signed 54-bit magnitude per §2.1.2
    if v <= MAX_JSON_SAFE {
        Value::Number(Number::from(v))
    } else {
        let hi = (v >> 32) as u32;
        let lo = v as u32;
        Value::Array(vec![
            Value::Number(Number::from(hi)),
            Value::Number(Number::from(lo)),
        ])
    }
}

/// Parse UINT/INT base types: number, decimal/`0x` string, or `[hi, lo]` for UINT64.
pub(crate) fn u64_from_json(v: &Value) -> Result<u64> {
    match v {
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| Error::new("integer out of u64 range")),
        Value::String(s) => parse_int_string(s),
        Value::Array(a) if a.len() == 2 => {
            let hi = u64_from_json(&a[0])?;
            let lo = u64_from_json(&a[1])?;
            if hi > u64::from(u32::MAX) || lo > u64::from(u32::MAX) {
                return Err(Error::new("UINT64 hi/lo parts must fit in u32"));
            }
            Ok((hi << 32) | lo)
        }
        _ => Err(Error::new("expected integer, hex string, or [hi, lo]")),
    }
}

fn parse_int_string(s: &str) -> Result<u64> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|e| Error::new(e.to_string()))
    } else {
        s.parse::<u64>().map_err(|e| Error::new(e.to_string()))
    }
}

/// Require a JSON object field.
pub(crate) fn obj_get<'a>(map: &'a serde_json::Map<String, Value>, key: &str) -> Result<&'a Value> {
    map.get(key)
        .ok_or_else(|| Error::new(format!("missing field `{key}`")))
}

/// Redacted marker for sensitive material (never emit raw secrets by default).
pub(crate) const REDACTED: &str = "[REDACTED]";
