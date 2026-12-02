//! TCG PC Client binary, CEL, and IMA measurement log parsing and PCR replay.

mod alg;
mod cel;
mod detect;
mod display;
mod error;
mod ima;
mod replay;
mod tcg;

pub use cel::{synthetic_cel, CelContent, CelDigest, CelEntry, CelLog, CelOpaqueTlv, CEL_MAGIC};
pub use detect::detect_format;
pub use display::{log_to_human_lines, log_to_json};
pub use error::EventLogError;
pub use ima::{ima_ng_template_hash, synthetic_ima, ImaEntry, ImaLog, ImaNgMeasurement};
pub use replay::{
    replay, verify_against, verify_pcr_read, ExpectedPcrs, PcrMatch, PcrReadView, ReplayOptions,
    VerifyReport,
};
pub use tcg::{
    synthetic_spec_id_and_event, TcgBinaryLog, TcgDigest, TcgDigestSize, TcgEvent, EV_NO_ACTION,
};

/// Wire format discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventLogFormat {
    /// TCG PC Client crypto-agile binary log.
    TcgBinary,
    /// TCG Canonical Event Log.
    Cel,
    /// Linux IMA ascii (or binary) measurement list.
    Ima,
}

/// Parsed event log (one of three codecs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventLog {
    /// TCG PC Client binary.
    TcgBinary(TcgBinaryLog),
    /// CEL TLV stream.
    Cel(CelLog),
    /// IMA measurements.
    Ima(ImaLog),
}

impl EventLog {
    /// Which codec owns this value.
    pub fn format(&self) -> EventLogFormat {
        match self {
            Self::TcgBinary(_) => EventLogFormat::TcgBinary,
            Self::Cel(_) => EventLogFormat::Cel,
            Self::Ima(_) => EventLogFormat::Ima,
        }
    }

    /// Serialize back to wire bytes (round-trip where supported).
    pub fn to_bytes(&self) -> Result<Vec<u8>, EventLogError> {
        match self {
            Self::TcgBinary(l) => tcg::serialize(l),
            Self::Cel(l) => cel::serialize(l),
            Self::Ima(l) => ima::serialize(l),
        }
    }
}

/// Parse with optional format override (`None` = auto-detect).
pub fn parse(bytes: &[u8], format: Option<EventLogFormat>) -> Result<EventLog, EventLogError> {
    let fmt = match format {
        Some(f) => f,
        None => detect_format(bytes)?,
    };
    match fmt {
        EventLogFormat::TcgBinary => Ok(EventLog::TcgBinary(tcg::parse(bytes)?)),
        EventLogFormat::Cel => Ok(EventLog::Cel(cel::parse(bytes)?)),
        EventLogFormat::Ima => Ok(EventLog::Ima(ima::parse(bytes)?)),
    }
}
