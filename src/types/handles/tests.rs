use super::*;
use crate::types::marshal::{Decode, Encode, Reader};

#[test]
fn ranges() {
    assert!(KeyHandle::try_from(0x8000_0001).is_ok());
    assert!(KeyHandle::try_from(0x8100_0001).is_ok());
    assert!(KeyHandle::try_from(0x4000_0001).is_err());
    assert!(Persistent::new(0x8101_0001).is_ok());
    assert!(Persistent::new(0x8001_0001).is_err());
    assert!(NvIndexHandle::new(0x0150_0001).is_ok());
    assert!(NvIndexHandle::new(0x8150_0001).is_err());
    assert!(SessionHandle::new(0x0200_0000).is_ok());
    assert!(SessionHandle::new(0x0300_0000).is_ok());
    assert!(SessionHandle::new(0x0100_0000).is_err());
    assert!(PolicySession::new(0x0300_0001).is_ok());
    assert!(PolicySession::new(0x0200_0001).is_err());
    assert_eq!(PcrHandle::pcr(16).unwrap().value(), 16);
    assert!(PcrHandle::new(32).is_err());
    let p = Persistent::new(0x8101_0001).unwrap();
    assert_eq!(KeyHandle::from(p).value(), 0x8101_0001);
    assert_eq!(ObjectHandle::from(p).value(), 0x8101_0001);
    let oh = ObjectHandle::from(0x8000_00ab_u32);
    assert_eq!(KeyHandle::try_from(oh).unwrap().value(), 0x8000_00ab);
    let ps = PolicySession::new(0x0300_0001).unwrap();
    assert_eq!(SessionHandle::from(ps).value(), 0x0300_0001);
    assert_eq!(u32::from(ObjectHandle::from(7u32)), 7);
    assert_eq!(
        format!("{:?}", KeyHandle::from_tpm(0x8000_0000)),
        "KeyHandle(0x80000000)"
    );
    let mut out = Vec::new();
    KeyHandle::from_tpm(0x8000_0002).encode(&mut out);
    assert_eq!(
        KeyHandle::decode(&mut Reader::new(&out)).unwrap().value(),
        0x8000_0002
    );
}

#[test]
fn key_handle_rejects_non_key_object_handle() {
    assert!(KeyHandle::try_from(ObjectHandle::from(0x0300_0000)).is_err());
}
