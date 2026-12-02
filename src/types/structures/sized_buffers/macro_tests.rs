use crate::types::marshal::{Marshal, Unmarshal};
use crate::types::{
    Auth, ContextData, Data, Digest, EncryptedSecret, Event, IdObject, Iv, MaxBuffer, MaxNvBuffer,
    Name, Nonce, Operand, Private, Sensitive, SensitiveData, SymmetricKey, TemplateBytes, Timeout,
};

fn assert_tpm2b_round_trip<T>(value: T, oversize: usize)
where
    T: Marshal
        + Unmarshal
        + Clone
        + PartialEq
        + std::fmt::Debug
        + AsRef<[u8]>
        + TryFrom<Vec<u8>, Error = crate::types::Error>,
{
    let bytes = value.to_tpm_bytes();
    let back = T::from_tpm_bytes(&bytes).expect("decode");
    assert_eq!(back.as_ref(), value.as_ref());
    assert!(T::from_tpm_bytes(&[0, 1]).is_err());
    assert!(T::try_from(vec![0u8; oversize]).is_err());
}

#[test]
fn buffer_round_trip_and_limits() {
    let d = Digest::try_from(vec![1u8, 2, 3]).unwrap();
    assert_eq!(d.to_tpm_bytes(), [0, 3, 1, 2, 3]);
    assert_eq!(Digest::from_tpm_bytes(&[0, 3, 1, 2, 3]).unwrap(), d);
    assert!(Digest::from_tpm_bytes(&[0, 3, 1, 2]).is_err());
    assert!(Digest::from_tpm_bytes(&[0, 1, 1, 2]).is_err());
    assert!(Digest::try_from(vec![0u8; 65]).is_err());
    assert!(Timeout::from_tpm_bytes(&[0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
    assert_eq!(format!("{d:?}"), "Digest(010203)");
    assert_eq!(format!("{d}"), "Digest(010203)");
    assert_eq!(d.as_bytes(), &[1, 2, 3]);
    assert_eq!(d.as_ref().len(), 3);
    assert_eq!(d.clone().into_vec(), vec![1, 2, 3]);
    assert_eq!(Data::try_from(&[9u8][..]).unwrap().len(), 1);
}

#[test]
fn sized_buffers_round_trip_matrix() {
    assert_tpm2b_round_trip(
        Event::try_from(vec![0x11, 0x22]).unwrap(),
        Event::MAX_SIZE + 1,
    );
    assert_tpm2b_round_trip(Iv::try_from(vec![1u8; 8]).unwrap(), Iv::MAX_SIZE + 1);
    assert_tpm2b_round_trip(
        Operand::try_from(vec![0xab; 4]).unwrap(),
        Operand::MAX_SIZE + 1,
    );
    assert_tpm2b_round_trip(
        SymmetricKey::try_from(vec![0xcd; 16]).unwrap(),
        SymmetricKey::MAX_SIZE + 1,
    );
    assert_tpm2b_round_trip(
        MaxBuffer::try_from(vec![0x01; 32]).unwrap(),
        MaxBuffer::MAX_SIZE + 1,
    );
    assert_tpm2b_round_trip(
        MaxNvBuffer::try_from(vec![0x02; 16]).unwrap(),
        MaxNvBuffer::MAX_SIZE + 1,
    );
    assert_tpm2b_round_trip(
        Timeout::try_from(vec![0u8; 8]).unwrap(),
        Timeout::MAX_SIZE + 1,
    );
    assert_tpm2b_round_trip(Data::try_from(vec![7u8; 8]).unwrap(), Data::MAX_SIZE + 1);
    assert_tpm2b_round_trip(Nonce::try_from(vec![9u8; 12]).unwrap(), Nonce::MAX_SIZE + 1);
    assert_tpm2b_round_trip(
        ContextData::try_from(vec![3u8; 20]).unwrap(),
        ContextData::MAX_SIZE + 1,
    );
    assert_tpm2b_round_trip(
        Private::try_from(vec![4u8; 10]).unwrap(),
        Private::MAX_SIZE + 1,
    );
    assert_tpm2b_round_trip(
        EncryptedSecret::try_from(vec![5u8; 10]).unwrap(),
        EncryptedSecret::MAX_SIZE + 1,
    );
    assert_tpm2b_round_trip(
        IdObject::try_from(vec![6u8; 10]).unwrap(),
        IdObject::MAX_SIZE + 1,
    );
    assert_tpm2b_round_trip(
        TemplateBytes::try_from(vec![8u8; 10]).unwrap(),
        TemplateBytes::MAX_SIZE + 1,
    );
    assert_tpm2b_round_trip(
        Sensitive::try_from(vec![0xaa; 10]).unwrap(),
        Sensitive::MAX_SIZE + 1,
    );
    assert_tpm2b_round_trip(
        Name::try_from(vec![0x40, 0, 0, 1]).unwrap(),
        Name::MAX_SIZE + 1,
    );

    let empty = Event::default();
    assert_eq!(empty.to_tpm_bytes(), [0, 0]);
    assert_eq!(
        Event::from_tpm_bytes(&[0, 0]).unwrap().as_bytes(),
        &[] as &[u8]
    );

    let oversize_decode = {
        let mut wire = vec![0x04, 0x01]; // size 1025
        wire.extend(std::iter::repeat_n(0u8, 1025));
        wire
    };
    assert!(Event::from_tpm_bytes(&oversize_decode).is_err());

    let iv = Iv::try_from(vec![0xde, 0xad]).unwrap();
    assert_eq!(format!("{iv:?}"), "Iv(dead)");
    assert_eq!(format!("{iv}"), "Iv(dead)");
    assert_eq!(iv.clone().into_vec(), vec![0xde, 0xad]);

    let op = Operand::try_from(vec![1u8]).unwrap();
    assert_eq!(format!("{op}"), "Operand(01)");
    assert_eq!(op.as_bytes(), &[1]);

    let sk = SymmetricKey::try_from(vec![0x0f]).unwrap();
    let sk_dbg = format!("{sk:?}");
    let sk_disp = format!("{sk}");
    if cfg!(debug_assertions) {
        assert!(sk_dbg.contains("SymmetricKey(0f)"), "{sk_dbg}");
        assert!(sk_disp.contains("SymmetricKey(0f)"), "{sk_disp}");
    } else {
        assert!(sk_dbg.contains("REDACTED"), "{sk_dbg}");
        assert!(sk_disp.contains("REDACTED"), "{sk_disp}");
    }

    let sens = Sensitive::try_from(vec![0xbe]).unwrap();
    let sens_dbg = format!("{sens:?}");
    if cfg!(debug_assertions) {
        assert!(sens_dbg.contains("Sensitive(be)"), "{sens_dbg}");
    } else {
        assert!(sens_dbg.contains("REDACTED"), "{sens_dbg}");
    }
    assert_eq!(format!("{sens}"), format!("{sens:?}"));

    let priv_b = Private::try_from(vec![0x11]).unwrap();
    assert!(format!("{priv_b:?}").contains("Private"));
    assert_eq!(priv_b.clone().into_vec(), vec![0x11]);

    let ctx = ContextData::try_from(vec![0x22]).unwrap();
    assert_eq!(format!("{ctx}"), "ContextData(22)");
    assert_eq!(ctx.clone().into_vec(), vec![0x22]);

    let timeout = Timeout::try_from(vec![0x33; 4]).unwrap();
    assert_eq!(format!("{timeout:?}"), "Timeout(33333333)");
    assert_eq!(timeout.clone().into_vec(), vec![0x33; 4]);

    let mb = MaxBuffer::try_from(vec![0x44]).unwrap();
    assert_eq!(format!("{mb}"), "MaxBuffer(44)");
    assert_eq!(mb.clone().into_vec(), vec![0x44]);

    let mnv = MaxNvBuffer::try_from(vec![0x55]).unwrap();
    assert_eq!(format!("{mnv}"), "MaxNvBuffer(55)");
    assert_eq!(mnv.clone().into_vec(), vec![0x55]);

    let id = IdObject::try_from(vec![0x66]).unwrap();
    assert_eq!(format!("{id}"), "IdObject(66)");
    assert_eq!(id.clone().into_vec(), vec![0x66]);

    let tmpl = TemplateBytes::try_from(vec![0x77]).unwrap();
    assert_eq!(format!("{tmpl}"), "TemplateBytes(77)");
    assert_eq!(tmpl.clone().into_vec(), vec![0x77]);

    let enc = EncryptedSecret::try_from(vec![0x88]).unwrap();
    assert!(format!("{enc:?}").contains("EncryptedSecret"));
    assert_eq!(enc.clone().into_vec(), vec![0x88]);
}

#[test]
fn sensitive_debug_hides_bytes() {
    let a = Auth::try_from(b"secret\0\0".to_vec()).unwrap();
    let a_dbg = format!("{a:?}");
    let a_disp = format!("{a}");
    if cfg!(debug_assertions) {
        assert!(a_dbg.contains("7365637265740000"), "{a_dbg}");
        assert!(a_disp.contains("7365637265740000"), "{a_disp}");
    } else {
        assert!(a_dbg.contains("REDACTED"), "{a_dbg}");
        assert!(a_disp.contains("REDACTED"), "{a_disp}");
        assert!(!a_dbg.contains("7365"), "release Debug leaked bytes");
    }
    assert_eq!(a.stripped().as_bytes(), b"secret");
    assert!(Auth::try_from(vec![0u8; 2]).unwrap().stripped().is_empty());
    let s = SensitiveData::try_from(vec![1u8]).unwrap();
    let s_dbg = format!("{s:?}");
    if cfg!(debug_assertions) {
        assert!(s_dbg.contains("SensitiveData(01)"), "{s_dbg}");
    } else {
        assert!(s_dbg.contains("REDACTED"), "{s_dbg}");
    }
}

#[test]
fn helpers() {
    assert_eq!(Name::from_handle(0x4000_0001).as_bytes(), &[0x40, 0, 0, 1]);
    assert_eq!(Nonce::random(16).unwrap().len(), 16);
    assert_eq!(Digest::from_vec(vec![1]).len(), 1);
    let full = ContextData::try_from(vec![0u8; ContextData::MAX_SIZE]).unwrap();
    let wire = full.to_tpm_bytes();
    assert_eq!(
        usize::from(u16::from_be_bytes([wire[0], wire[1]])),
        ContextData::MAX_SIZE
    );
    assert_eq!(wire.len(), 2 + ContextData::MAX_SIZE);
    let n = Name::from_handle(0x8000_0001);
    assert_eq!(format!("{n}"), "Name(80000001)");
    assert_eq!(n.clone().into_vec(), vec![0x80, 0, 0, 1]);
}
