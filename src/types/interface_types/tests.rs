use crate::types::constants::*;
use crate::types::handles::{NvIndexHandle, ObjectHandle};
use crate::types::marshal::{Decode, Encode, Reader};

use super::*;

fn enc<T: Encode>(v: T) -> Vec<u8> {
    let mut out = Vec::new();
    v.encode(&mut out);
    out
}

#[test]
fn hash_algorithms_round_trip() {
    for h in [
        HashingAlgorithm::Sha1,
        HashingAlgorithm::Sha256,
        HashingAlgorithm::Sha384,
        HashingAlgorithm::Sha512,
        HashingAlgorithm::Sm3_256,
        HashingAlgorithm::Sha3_256,
        HashingAlgorithm::Sha3_384,
        HashingAlgorithm::Sha3_512,
        HashingAlgorithm::Null,
    ] {
        let b = enc(h);
        assert_eq!(HashingAlgorithm::decode(&mut Reader::new(&b)).unwrap(), h);
        assert_eq!(AlgorithmId::from(h).value(), h.id());
        assert!(h.digest_size() <= 64);
        assert!(!h.to_string().is_empty());
    }
    let unknown = HashingAlgorithm::try_from(0x0001).unwrap();
    assert_eq!(unknown, HashingAlgorithm::Unknown(AlgorithmId::new(0x0001)));
    assert_eq!(unknown.id(), 0x0001);
    assert_eq!(unknown.digest_size(), 0);
    assert_eq!(unknown.to_string(), "UNKNOWN(0x0001)");
    let b = enc(unknown);
    assert_eq!(b, [0, 0x01]);
    assert_eq!(
        HashingAlgorithm::decode(&mut Reader::new(&b)).unwrap(),
        unknown
    );
    assert_eq!(
        AlgorithmId::decode(&mut Reader::new(&[0, 0x23])).unwrap(),
        AlgorithmId::new(0x23)
    );
    assert_eq!(enc(AlgorithmId::from(0x0023u16)), [0, 0x23]);
}

#[test]
fn curves_modes_and_enums() {
    for raw in [1u16, 2, 3, 4, 5, 0x10, 0x11, 0x20, 0x99] {
        let c = EccCurve::from(raw);
        assert_eq!(c.value(), raw);
        assert_eq!(EccCurve::decode(&mut Reader::new(&enc(c))).unwrap(), c);
    }
    for m in [
        SymmetricMode::Ctr,
        SymmetricMode::Ofb,
        SymmetricMode::Cbc,
        SymmetricMode::Cfb,
        SymmetricMode::Ecb,
        SymmetricMode::Null,
    ] {
        assert_eq!(SymmetricMode::decode(&mut Reader::new(&enc(m))).unwrap(), m);
    }
    assert!(SymmetricMode::decode(&mut Reader::new(&[0, 1])).is_err());
    assert_eq!(enc(StartupType::Clear), [0, 0]);
    assert_eq!(enc(StartupType::State), [0, 1]);
    assert_eq!(
        StartupType::decode(&mut Reader::new(&enc(StartupType::State))).unwrap(),
        StartupType::State
    );
    assert_eq!(
        StartupType::decode(&mut Reader::new(&enc(StartupType::Clear))).unwrap(),
        StartupType::Clear
    );
    assert!(StartupType::decode(&mut Reader::new(&[0, 2])).is_err());
    for st in [SessionType::Hmac, SessionType::Policy, SessionType::Trial] {
        assert_eq!(SessionType::decode(&mut Reader::new(&enc(st))).unwrap(), st);
    }
    assert_eq!(enc(SessionType::Trial), [3]);
    assert!(SessionType::decode(&mut Reader::new(&[4])).is_err());
    for cap in [
        CapabilityType::Algorithms,
        CapabilityType::Handles,
        CapabilityType::Commands,
        CapabilityType::PpCommands,
        CapabilityType::AuditCommands,
        CapabilityType::AssignedPcr,
        CapabilityType::TpmProperties,
        CapabilityType::PcrProperties,
        CapabilityType::EccCurves,
        CapabilityType::AuthPolicies,
        CapabilityType::Act,
        CapabilityType::VendorProperty,
    ] {
        assert_eq!(
            CapabilityType::decode(&mut Reader::new(&enc(cap))).unwrap(),
            cap
        );
    }
    assert_eq!(enc(CapabilityType::TpmProperties), [0, 0, 0, 6]);
    assert!(CapabilityType::decode(&mut Reader::new(&[0, 0, 0, 0xff])).is_err());
    for op in [
        ArithmeticOperation::Eq,
        ArithmeticOperation::Neq,
        ArithmeticOperation::SignedGt,
        ArithmeticOperation::UnsignedGt,
        ArithmeticOperation::SignedLt,
        ArithmeticOperation::UnsignedLt,
        ArithmeticOperation::SignedGe,
        ArithmeticOperation::UnsignedGe,
        ArithmeticOperation::SignedLe,
        ArithmeticOperation::UnsignedLe,
        ArithmeticOperation::BitSet,
        ArithmeticOperation::BitClear,
    ] {
        assert_eq!(
            ArithmeticOperation::decode(&mut Reader::new(&enc(op))).unwrap(),
            op
        );
    }
    assert_eq!(enc(ArithmeticOperation::BitClear), [0, 0x0B]);
    assert!(ArithmeticOperation::decode(&mut Reader::new(&[0, 0x0C])).is_err());
}

#[test]
fn auth_handles() {
    for h in [
        Hierarchy::Owner,
        Hierarchy::Endorsement,
        Hierarchy::Platform,
        Hierarchy::Null,
    ] {
        assert_eq!(Hierarchy::try_from(h.value()).unwrap(), h);
        assert_eq!(Hierarchy::decode(&mut Reader::new(&enc(h))).unwrap(), h);
        assert_eq!(AuthHandle::from(h).value(), h.value());
        assert_eq!(ObjectHandle::from(h).value(), h.value());
    }
    assert!(Hierarchy::try_from(TPM_RH_LOCKOUT).is_err());
    assert!(Hierarchy::decode(&mut Reader::new(&TPM_RH_LOCKOUT.to_be_bytes())).is_err());
    for a in [
        AuthHandle::Owner,
        AuthHandle::Endorsement,
        AuthHandle::Platform,
        AuthHandle::PlatformNv,
        AuthHandle::Lockout,
        AuthHandle::Null,
    ] {
        assert_eq!(AuthHandle::try_from(a.value()).unwrap(), a);
        assert_eq!(AuthHandle::decode(&mut Reader::new(&enc(a))).unwrap(), a);
        assert_eq!(enc(a), a.value().to_be_bytes());
    }
    assert!(AuthHandle::try_from(0x8000_0000).is_err());
    assert_eq!(AuthHandle::from(Provision::Platform), AuthHandle::Platform);
    assert_eq!(
        AuthHandle::from(Provision::Owner).value(),
        Provision::Owner.value()
    );
    let idx = NvIndexHandle::new(0x0150_0000).unwrap();
    assert_eq!(NvAuth::NvIndex(idx).value(), 0x0150_0000);
    assert_eq!(NvAuth::Owner.value(), TPM_RH_OWNER);
    assert_eq!(NvAuth::Platform.value(), TPM_RH_PLATFORM);
    assert_eq!(enc(Hierarchy::Owner), TPM_RH_OWNER.to_be_bytes());
}
