//! PCR extend replay.
//!
//! Each digest extends its own bank: `PCR = Hash(PCR || digest)`, starting
//! from zeros. `EV_NO_ACTION` (including the Spec ID event) is not extended.
//! A StartupLocality event with locality greater than 0 writes that locality
//! into the last byte of PCR 0 for each bank and is not extended. Locality 0
//! leaves the bank all-zero.
//! SHA-256 is not a stand-in for another algorithm the log actually carries.
//!
//! Live `PCR_Read` stays in the CLI (`Context::pcr_read`). [`verify_pcr_read`]
//! only compares those digests to the replay result.

use std::collections::BTreeMap;

use crate::eventlog::alg;
use crate::eventlog::cel::{CelContent, CelLog};
use crate::eventlog::error::EventLogError;
use crate::eventlog::ima::ImaLog;
use crate::eventlog::tcg::{TcgBinaryLog, EV_NO_ACTION};
use crate::eventlog::EventLog;

/// Which PCR indexes to return. Every algorithm present in the log is replayed.
#[derive(Debug, Clone, Default)]
pub struct ReplayOptions {
    /// When set, only these PCR indexes are returned.
    pub pcr_filter: Option<Vec<u8>>,
}

/// Expected digest per (pcr, algorithm).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpectedPcrs {
    /// Map (pcr index, algorithm id) → digest.
    pub digests: BTreeMap<(u8, u16), Vec<u8>>,
}

/// Digests a caller obtained from `PCR_Read` (this crate does not open a TCTI).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PcrReadView {
    /// `(pcr, algorithm id) → digest` in TPM algorithm-id order from the read.
    pub digests: BTreeMap<(u8, u16), Vec<u8>>,
}

/// Per-PCR comparison outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PcrMatch {
    /// Digests equal.
    Match,
    /// Mismatch with both sides.
    Mismatch {
        /// From replay.
        expected: Vec<u8>,
        /// Supplied actual.
        actual: Vec<u8>,
    },
    /// PCR not present in the supplied map.
    Missing,
}

/// Aggregate verify report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyReport {
    /// Per (pcr, alg).
    pub results: BTreeMap<(u8, u16), PcrMatch>,
}

fn pcr_index(pcr: u32) -> Result<u8, EventLogError> {
    u8::try_from(pcr).map_err(|_| EventLogError::InvalidData {
        reason: "pcr index",
    })
}

fn extend_bank(
    state: &mut BTreeMap<(u8, u16), Vec<u8>>,
    pcr: u8,
    alg_id: u16,
    digest: &[u8],
) -> Result<(), EventLogError> {
    let prev = state
        .get(&(pcr, alg_id))
        .cloned()
        .unwrap_or_else(|| vec![0u8; digest.len()]);
    let next = alg::extend(alg_id, &prev, digest)?;
    state.insert((pcr, alg_id), next);
    Ok(())
}

fn finish(state: BTreeMap<(u8, u16), Vec<u8>>, opts: &ReplayOptions) -> ExpectedPcrs {
    let mut digests = BTreeMap::new();
    for (key, val) in state {
        if let Some(ref filter) = opts.pcr_filter {
            if !filter.contains(&key.0) {
                continue;
            }
        }
        digests.insert(key, val);
    }
    ExpectedPcrs { digests }
}

/// `TCG_EfiStartupLocalityEvent`: 16-byte `StartupLocality\0` plus locality.
const STARTUP_LOCALITY_SIG: &[u8] = b"StartupLocality\0";

fn startup_locality(pcr_index: u32, event_data: &[u8]) -> Option<u8> {
    if pcr_index != 0 || event_data.len() < STARTUP_LOCALITY_SIG.len() + 1 {
        return None;
    }
    if &event_data[..STARTUP_LOCALITY_SIG.len()] != STARTUP_LOCALITY_SIG {
        return None;
    }
    Some(event_data[STARTUP_LOCALITY_SIG.len()])
}

fn seed_startup_locality(
    state: &mut BTreeMap<(u8, u16), Vec<u8>>,
    locality: u8,
    banks: impl Iterator<Item = (u16, usize)>,
) {
    if locality == 0 {
        return;
    }
    for (alg_id, len) in banks {
        if len == 0 {
            continue;
        }
        let value = state.entry((0, alg_id)).or_insert_with(|| vec![0; len]);
        if value.len() != len {
            *value = vec![0; len];
        }
        value[len - 1] = locality;
    }
}

fn replay_tcg(log: &TcgBinaryLog, opts: &ReplayOptions) -> Result<ExpectedPcrs, EventLogError> {
    let mut state = BTreeMap::new();
    for ev in &log.events {
        if ev.event_type == EV_NO_ACTION {
            if let Some(locality) = startup_locality(ev.pcr_index, &ev.event_data) {
                seed_startup_locality(
                    &mut state,
                    locality,
                    ev.digests.iter().map(|d| (d.algorithm, d.digest.len())),
                );
            }
            continue;
        }
        let idx = pcr_index(ev.pcr_index)?;
        for d in &ev.digests {
            extend_bank(&mut state, idx, d.algorithm, &d.digest)?;
        }
    }
    Ok(finish(state, opts))
}

fn replay_ima(log: &ImaLog, opts: &ReplayOptions) -> Result<ExpectedPcrs, EventLogError> {
    let mut state = BTreeMap::new();
    for e in &log.entries {
        let alg_id =
            alg::alg_for_digest_len(e.template_hash.len()).ok_or(EventLogError::InvalidData {
                reason: "ima hash len",
            })?;
        extend_bank(&mut state, e.pcr_index, alg_id, &e.template_hash)?;
    }
    Ok(finish(state, opts))
}

fn replay_cel(log: &CelLog, opts: &ReplayOptions) -> Result<ExpectedPcrs, EventLogError> {
    let mut state = BTreeMap::new();
    for e in &log.entries {
        if let CelContent::PcClientStd {
            event_type,
            event_data,
        } = &e.content
        {
            if *event_type == EV_NO_ACTION {
                if let Some(pcr) = e.pcr_index {
                    if let Some(locality) = startup_locality(pcr, event_data) {
                        seed_startup_locality(
                            &mut state,
                            locality,
                            e.digests.iter().map(|d| (d.algorithm, d.digest.len())),
                        );
                    }
                }
                continue;
            }
        }
        let Some(pcr) = e.pcr_index else {
            continue;
        };
        let idx = pcr_index(pcr)?;
        for d in &e.digests {
            extend_bank(&mut state, idx, d.algorithm, &d.digest)?;
        }
    }
    Ok(finish(state, opts))
}

/// Replay extends into expected PCR digests.
///
/// # Errors
///
/// A digest width does not match its algorithm, or the algorithm cannot be extended.
pub fn replay(log: &EventLog, opts: &ReplayOptions) -> Result<ExpectedPcrs, EventLogError> {
    match log {
        EventLog::TcgBinary(l) => replay_tcg(l, opts),
        EventLog::Ima(l) => replay_ima(l, opts),
        EventLog::Cel(l) => replay_cel(l, opts),
    }
}

/// Compare two digest maps. Keys present only on `actual` are ignored.
pub fn verify_against(expected: &ExpectedPcrs, actual: &ExpectedPcrs) -> VerifyReport {
    verify_pcr_read(
        expected,
        &PcrReadView {
            digests: actual.digests.clone(),
        },
    )
}

/// Compare replay output to digests from the caller's `PCR_Read`.
///
/// The CLI (or another host) performs `Context::pcr_read` and fills
/// [`PcrReadView`]. This function does not open a transport.
pub fn verify_pcr_read(expected: &ExpectedPcrs, read: &PcrReadView) -> VerifyReport {
    let mut results = BTreeMap::new();
    for (key, exp) in &expected.digests {
        match read.digests.get(key) {
            None => {
                results.insert(*key, PcrMatch::Missing);
            }
            Some(act) if act == exp => {
                results.insert(*key, PcrMatch::Match);
            }
            Some(act) => {
                results.insert(
                    *key,
                    PcrMatch::Mismatch {
                        expected: exp.clone(),
                        actual: act.clone(),
                    },
                );
            }
        }
    }
    VerifyReport { results }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eventlog::{
        parse, synthetic_cel, synthetic_ima, synthetic_spec_id_and_event, EventLog, EventLogFormat,
        TcgBinaryLog, TcgDigest, TcgEvent, EV_NO_ACTION,
    };

    #[test]
    fn tcg_replay_changes_pcr7() {
        let raw = synthetic_spec_id_and_event();
        let log = parse(&raw, Some(EventLogFormat::TcgBinary)).unwrap();
        let pcrs = replay(&log, &ReplayOptions::default()).unwrap();
        assert!(pcrs.digests.contains_key(&(7, 0x000B)));
        assert!(!pcrs.digests.keys().any(|(pcr, _)| *pcr == 0));
    }

    #[test]
    fn cel_replay_pcr7() {
        let raw = synthetic_cel();
        let log = parse(&raw, Some(EventLogFormat::Cel)).unwrap();
        let pcrs = replay(
            &log,
            &ReplayOptions {
                pcr_filter: Some(vec![7]),
            },
        )
        .unwrap();
        assert!(pcrs.digests.contains_key(&(7, 0x000B)));
    }

    #[test]
    fn ima_replay_pcr10() {
        let raw = synthetic_ima();
        let log = parse(&raw, Some(EventLogFormat::Ima)).unwrap();
        let pcrs = replay(
            &log,
            &ReplayOptions {
                pcr_filter: Some(vec![10]),
            },
        )
        .unwrap();
        assert!(pcrs.digests.contains_key(&(10, 0x000B)));
    }

    fn startup_locality_event(locality: u8) -> TcgEvent {
        let mut event_data = b"StartupLocality\0".to_vec();
        event_data.push(locality);
        TcgEvent {
            pcr_index: 0,
            event_type: EV_NO_ACTION,
            digests: vec![
                TcgDigest {
                    algorithm: 0x0004,
                    digest: vec![0xff; 20],
                },
                TcgDigest {
                    algorithm: 0x000B,
                    digest: vec![0xff; 32],
                },
            ],
            event_data,
        }
    }

    fn spec_id_event() -> TcgEvent {
        TcgEvent {
            pcr_index: 0,
            event_type: EV_NO_ACTION,
            digests: vec![TcgDigest {
                algorithm: 0x0004,
                digest: vec![0xff; 20],
            }],
            event_data: b"Spec ID Event03\0".to_vec(),
        }
    }

    #[test]
    fn startup_locality_seeds_pcr0_last_byte() {
        let log0 = EventLog::TcgBinary(TcgBinaryLog {
            digest_sizes: Vec::new(),
            events: vec![spec_id_event(), startup_locality_event(0)],
        });
        let pcrs = replay(&log0, &ReplayOptions::default()).unwrap();
        assert!(
            !pcrs.digests.keys().any(|(pcr, _)| *pcr == 0),
            "locality 0 leaves PCR 0 unchanged"
        );

        let log3 = EventLog::TcgBinary(TcgBinaryLog {
            digest_sizes: Vec::new(),
            events: vec![spec_id_event(), startup_locality_event(3)],
        });
        let pcrs = replay(&log3, &ReplayOptions::default()).unwrap();
        let sha1 = &pcrs.digests[&(0, 0x0004)];
        let sha256 = &pcrs.digests[&(0, 0x000B)];
        assert_eq!(sha1.len(), 20);
        assert_eq!(sha256.len(), 32);
        assert!(sha1[..19].iter().all(|b| *b == 0));
        assert!(sha256[..31].iter().all(|b| *b == 0));
        assert_eq!(sha1[19], 3);
        assert_eq!(sha256[31], 3);
    }
}
