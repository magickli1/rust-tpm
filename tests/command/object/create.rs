//! Public `Context::create`.

use crate::mock_tcti::MockTcti;
use rust_tpm::command::CreateOptions;
use rust_tpm::mock::{
    self,
    wire::{bytes, with_script, Exchange},
};
use rust_tpm::types::EccCurve;
use rust_tpm::{
    Auth, Context, Data, HashingAlgorithm, KeyHandle, Marshal, PcrSelectionList, PublicBuilder,
    SensitiveData,
};

#[test]
fn create_mock_happy_path() {
    let public = PublicBuilder::ecc_signing(EccCurve::NistP256).unwrap();
    let rsp = mock::create_sessions(&public).unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let (private, returned_public, evidence) = ctx
        .create(
            KeyHandle::from_tpm(0x8000_0001),
            public.clone(),
            CreateOptions::default(),
        )
        .unwrap();
    assert_eq!(returned_public, public);
    assert_eq!(private.as_bytes(), &[0x01, 0x02]);
    assert_eq!(evidence.data, rust_tpm::CreationData::default());
    assert!(evidence.hash.as_bytes().is_empty());
    assert_eq!(
        evidence.ticket.to_tpm_bytes(),
        bytes("80 21 40 00 00 01 00 00")
    );
}

#[test]
fn create_encodes_named_options_in_tpm_parameter_order() {
    let public = PublicBuilder::ecc_signing(EccCurve::NistP256).unwrap();
    // TPM2B_SENSITIVE_CREATE contains an auth byte followed by two sensitive bytes.
    let mut create = Exchange::new(
        0x153,
        "80 00 00 01",
        1,
        "00 07 00 01 aa 00 02 bb cc",
        mock::create_sessions(&public).unwrap(),
    );
    create.parameters.extend(public.to_tpm2b_bytes());
    create
        .parameters
        .extend(bytes("00 01 dd 00 00 00 01 00 0b 03 01 00 00"));

    with_script(vec![create], |ctx| {
        let (_, returned_public, _) = ctx
            .create(
                KeyHandle::new(0x8000_0001).unwrap(),
                public.clone(),
                CreateOptions {
                    auth: Auth::try_from(vec![0xaa]).unwrap(),
                    sensitive_data: SensitiveData::try_from(vec![0xbb, 0xcc]).unwrap(),
                    outside_info: Data::try_from(vec![0xdd]).unwrap(),
                    creation_pcr: PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[0])
                        .unwrap(),
                },
            )
            .unwrap();
        assert_eq!(returned_public, public);
    });
}
