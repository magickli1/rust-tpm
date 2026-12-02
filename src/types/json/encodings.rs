//! TCG JSON Policy encodings for in-scope TPM types (§2).

use serde_json::{json, Map, Value};

use crate::types::ac::AcOutput;
use crate::types::interface_types::HashingAlgorithm;
use crate::types::object::{EncryptedSecret, Private, Sensitive, SensitiveData};
use crate::types::structures::{Auth, ClockInfo, Digest, PcrSelection, PcrSlot, SymmetricKey};

use super::error::{Error, Result};
use super::primitives::{
    bool_from_json, bool_to_json, bytes_to_hex, hex_to_bytes, obj_get, u64_from_json, u64_to_json,
    REDACTED,
};
use super::TpmJson;

impl TpmJson for Digest {
    fn to_json_value(&self) -> Result<Value> {
        Ok(Value::String(bytes_to_hex(self.as_bytes())))
    }

    fn from_json_value(v: &Value) -> Result<Self> {
        let s = v
            .as_str()
            .ok_or_else(|| Error::new("TPM2B_DIGEST expects hex string"))?;
        let bytes = hex_to_bytes(s)?;
        Digest::try_from(bytes).map_err(|e| Error::new(e.to_string()))
    }
}

impl TpmJson for HashingAlgorithm {
    fn to_json_value(&self) -> Result<Value> {
        Ok(Value::String(hash_normal_form(*self)))
    }

    fn from_json_value(v: &Value) -> Result<Self> {
        match v {
            Value::String(s) => parse_hashing_algorithm(s),
            Value::Number(_) => {
                let raw = u64_from_json(v)? as u16;
                HashingAlgorithm::try_from(raw).map_err(|e| Error::new(e.to_string()))
            }
            _ => Err(Error::new("TPMI_ALG_HASH expects string or integer")),
        }
    }
}

fn hash_normal_form(h: HashingAlgorithm) -> String {
    match h {
        HashingAlgorithm::Sha1 => "SHA1".to_string(),
        HashingAlgorithm::Sha256 => "SHA256".to_string(),
        HashingAlgorithm::Sha384 => "SHA384".to_string(),
        HashingAlgorithm::Sha512 => "SHA512".to_string(),
        HashingAlgorithm::Sm3_256 => "SM3_256".to_string(),
        HashingAlgorithm::Sha3_256 => "SHA3_256".to_string(),
        HashingAlgorithm::Sha3_384 => "SHA3_384".to_string(),
        HashingAlgorithm::Sha3_512 => "SHA3_512".to_string(),
        HashingAlgorithm::Null => "NULL".to_string(),
        HashingAlgorithm::Unknown(id) => format!("0x{:04X}", id.value()),
    }
}

fn parse_hashing_algorithm(s: &str) -> Result<HashingAlgorithm> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        if let Ok(raw) = u16::from_str_radix(hex, 16) {
            if let Ok(h) = HashingAlgorithm::try_from(raw) {
                return Ok(h);
            }
        }
    } else if let Ok(raw) = t.parse::<u16>() {
        if let Ok(h) = HashingAlgorithm::try_from(raw) {
            return Ok(h);
        }
    }
    let upper = t.to_ascii_uppercase().replace('-', "_");
    let n = upper
        .strip_prefix("TPM2_ALG_")
        .or_else(|| upper.strip_prefix("TPM_ALG_"))
        .or_else(|| upper.strip_prefix("ALG_"))
        .unwrap_or(upper.as_str());
    Ok(match n {
        "SHA1" => HashingAlgorithm::Sha1,
        "SHA256" => HashingAlgorithm::Sha256,
        "SHA384" => HashingAlgorithm::Sha384,
        "SHA512" => HashingAlgorithm::Sha512,
        "SM3_256" | "SM3" => HashingAlgorithm::Sm3_256,
        "SHA3_256" => HashingAlgorithm::Sha3_256,
        "SHA3_384" => HashingAlgorithm::Sha3_384,
        "SHA3_512" => HashingAlgorithm::Sha3_512,
        "NULL" => HashingAlgorithm::Null,
        _ => return Err(Error::new(format!("unknown hash algorithm: {s}"))),
    })
}

impl TpmJson for ClockInfo {
    fn to_json_value(&self) -> Result<Value> {
        // Spec example: { "clock": 12345, "resetCount": 20, "restartCount": 0, "safe": "no" }
        Ok(json!({
            "clock": u64_to_json(self.clock),
            "resetCount": self.reset_count,
            "restartCount": self.restart_count,
            "safe": bool_to_json(self.safe),
        }))
    }

    fn from_json_value(v: &Value) -> Result<Self> {
        let obj = v
            .as_object()
            .ok_or_else(|| Error::new("TPMS_CLOCK_INFO expects object"))?;
        Ok(Self {
            clock: u64_from_json(obj_get(obj, "clock")?)?,
            reset_count: u64_from_json(obj_get(obj, "resetCount")?)? as u32,
            restart_count: u64_from_json(obj_get(obj, "restartCount")?)? as u32,
            safe: bool_from_json(obj_get(obj, "safe")?)?,
        })
    }
}

impl TpmJson for PcrSelection {
    fn to_json_value(&self) -> Result<Value> {
        // Spec: { "hash": "sha1", "pcrSelect": [ 0, 2, 4, 6 ] } — bit indices, no sizeofSelect.
        let mut pcr_select = Vec::new();
        for i in self.indices() {
            pcr_select.push(Value::Number(i.into()));
        }
        let mut map = Map::new();
        map.insert("hash".into(), self.hash().to_json_value()?);
        map.insert("pcrSelect".into(), Value::Array(pcr_select));
        Ok(Value::Object(map))
    }

    fn from_json_value(v: &Value) -> Result<Self> {
        let obj = v
            .as_object()
            .ok_or_else(|| Error::new("TPMS_PCR_SELECTION expects object"))?;
        let hash = HashingAlgorithm::from_json_value(obj_get(obj, "hash")?)?;
        let arr = obj_get(obj, "pcrSelect")?
            .as_array()
            .ok_or_else(|| Error::new("pcrSelect expects array of bit indices"))?;
        let mut slots = Vec::with_capacity(arr.len());
        for item in arr {
            let idx = u64_from_json(item)?;
            if idx > 255 {
                return Err(Error::new("PCR index out of range"));
            }
            slots.push(PcrSlot::try_from(idx as u8).map_err(|e| Error::new(e.to_string()))?);
        }
        Ok(PcrSelection::new(hash, &slots))
    }
}

impl TpmJson for AcOutput {
    fn to_json_value(&self) -> Result<Value> {
        Ok(json!({
            "tag": u64_to_json(u64::from(self.tag)),
            "data": u64_to_json(u64::from(self.data)),
        }))
    }

    fn from_json_value(v: &Value) -> Result<Self> {
        let obj = v
            .as_object()
            .ok_or_else(|| Error::new("TPMS_AC_OUTPUT expects object"))?;
        Ok(Self {
            tag: u64_from_json(obj_get(obj, "tag")?)? as u32,
            data: u64_from_json(obj_get(obj, "data")?)? as u32,
        })
    }
}

macro_rules! redact_sensitive_tpm2b {
    ($($t:ty),* $(,)?) => {$(
        impl TpmJson for $t {
            fn to_json_value(&self) -> Result<Value> {
                // Default: never emit raw secrets. Policy fields that need hex
                // auth digests are separate document-level keys (§3/§4), not this path.
                let _ = self.as_bytes();
                Ok(Value::String(REDACTED.to_string()))
            }

            fn from_json_value(v: &Value) -> Result<Self> {
                let s = v
                    .as_str()
                    .ok_or_else(|| Error::new(concat!(stringify!($t), " expects hex string")))?;
                if s == REDACTED {
                    return Err(Error::new(concat!(
                        stringify!($t),
                        " cannot be reconstructed from redacted JSON"
                    )));
                }
                let bytes = hex_to_bytes(s)?;
                <$t>::try_from(bytes).map_err(|e| Error::new(e.to_string()))
            }
        }
    )*};
}

redact_sensitive_tpm2b!(
    Auth,
    SymmetricKey,
    Sensitive,
    SensitiveData,
    Private,
    EncryptedSecret
);
