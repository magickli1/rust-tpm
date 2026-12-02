//! Offline sealing and recovery contracts with script-checked handle lifetimes.

use rust_tpm::mock::{
    self,
    wire::{bytes, response, with_script, Exchange},
};
use rust_tpm::types::{CapabilityData, EccCurve, HashingAlgorithm, PcrSelectionList};
use rust_tpm::{Digest, Public, PublicBuilder};

const PARENT: &str = "80 00 00 01";
const CHILD: &str = "80 00 00 02";
const POLICY: &str = "03 00 00 00";
const SAVED_PARENT: &str = "00 00 00 00 00 00 00 03 80 00 00 01 40 00 00 01 00 01 ee";

fn flush(handle: &str) -> Exchange {
    Exchange::new(0x165, handle, 0, "", response(&[], 0))
}

fn create_and_save(public: &Public) -> [Exchange; 4] {
    let storage = PublicBuilder::ecc_storage(EccCurve::NistP256).unwrap();
    let mut primary = Exchange::new(
        0x131,
        "40 00 00 01",
        1,
        "00 04 00 00 00 00",
        mock::create_primary_sessions(0x8000_0001, &storage).unwrap(),
    );
    primary.parameters.extend(storage.to_tpm2b_bytes());
    primary.parameters.extend(bytes("00 00 00 00 00 00"));
    let mut create = Exchange::new(
        0x153,
        PARENT,
        1,
        "00 07 00 00 00 03 61 62 63",
        mock::create_sessions(public).unwrap(),
    );
    create.parameters.extend(public.to_tpm2b_bytes());
    create.parameters.extend(bytes("00 00 00 00 00 00"));
    [
        primary,
        create,
        Exchange::new(0x162, PARENT, 0, "", response(&bytes(SAVED_PARENT), 0)),
        flush(PARENT),
    ]
}

fn load_parent_and_child(public: &Public) -> [Exchange; 2] {
    let load_parent = Exchange::new(0x161, "", 0, SAVED_PARENT, response(&bytes(PARENT), 0));
    let mut load_child = Exchange::new(
        0x157,
        PARENT,
        1,
        "00 02 01 02",
        mock::load_sessions(0x8000_0002, &public.name().unwrap()).unwrap(),
    );
    load_child.parameters.extend(public.to_tpm2b_bytes());
    [load_parent, load_child]
}

fn start_pcr_policy() -> [Exchange; 3] {
    let selection = PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[0]).unwrap();
    let mut start = Exchange::new(
        0x176,
        "40 00 00 07 40 00 00 07",
        0,
        "00 20",
        mock::start_auth_session_response(0x0300_0000).unwrap(),
    )
    .with_start_nonce(32);
    start.parameters.extend([0; 32]);
    start.parameters.extend(bytes("00 00 01 00 10 00 0b"));
    [
        start,
        Exchange::new(
            0x17a,
            "",
            0,
            "00 00 00 05 00 00 00 00 00 00 00 01",
            mock::get_capability(false, &CapabilityData::AssignedPcr(selection)),
        ),
        Exchange::new(
            0x17f,
            POLICY,
            0,
            "00 00 00 00 00 01 00 0b 03 01 00 00",
            response(&[], 0),
        ),
    ]
}

#[test]
fn durable_seal_product_can_be_loaded_and_recovers_the_original_bytes() {
    let public = PublicBuilder::sealed_data(Digest::default()).unwrap();
    let product = with_script(create_and_save(&public).into(), |ctx| {
        rust_tpm::abstraction::seal::seal_to_durable_product(ctx, b"abc").unwrap()
    });
    assert_eq!(product.sealed_public, public);
    assert_eq!(product.parent_context.saved_handle, 0x8000_0001);

    let mut steps = Vec::from(load_parent_and_child(&public));
    steps.extend([
        Exchange::new(0x15e, CHILD, 1, "", mock::unseal_sessions(b"abc").unwrap()),
        flush(CHILD),
        flush(PARENT),
    ]);
    with_script(steps, |ctx| {
        let recovered =
            rust_tpm::abstraction::seal::recover_sealed_plaintext(ctx, &product).unwrap();
        assert_eq!(recovered.as_bytes(), b"abc");
    });
}

#[test]
fn pcr_sealing_preserves_policy_digest_and_flushes_handles_after_recovery() {
    let policy_digest = [0xa5; 32];
    let public = PublicBuilder::sealed_data(Digest::try_from(&policy_digest[..]).unwrap()).unwrap();
    let mut seal = Vec::from(start_pcr_policy());
    seal.extend([
        Exchange::new(
            0x189,
            POLICY,
            0,
            "",
            mock::policy_digest(&policy_digest).unwrap(),
        ),
        flush(POLICY),
    ]);
    seal.extend(create_and_save(&public));
    let product = with_script(seal, |ctx| {
        rust_tpm::abstraction::seal::seal_pcr_bound_product(ctx, b"abc", &[0]).unwrap()
    });
    assert_eq!(
        product.sealed_public.auth_policy().as_bytes(),
        &policy_digest
    );

    let mut recover = Vec::from(load_parent_and_child(&public));
    recover.extend(start_pcr_policy());
    let mut unseal = mock::unseal_sessions(b"abc").unwrap();
    let attributes = unseal.len() - 3; // Session attributes precede the empty HMAC.
    unseal[attributes] = 1;
    recover.extend([
        Exchange::new(0x15e, CHILD, 0, "", unseal).with_policy_auth(0x0300_0000, 32),
        flush(POLICY),
        flush(CHILD),
        flush(PARENT),
    ]);
    with_script(recover, |ctx| {
        let recovered =
            rust_tpm::abstraction::seal::recover_pcr_bound_plaintext(ctx, &product, &[0]).unwrap();
        assert_eq!(recovered.as_bytes(), b"abc");
    });

    let mut rejected = Vec::from(load_parent_and_child(&public));
    rejected.extend(start_pcr_policy());
    rejected.extend([
        Exchange::new(0x15e, CHILD, 0, "", mock::tpm_error_rc(0x09a2))
            .with_policy_auth(0x0300_0000, 32),
        flush(POLICY),
        flush(CHILD),
        flush(PARENT),
    ]);
    with_script(rejected, |ctx| {
        let error = rust_tpm::abstraction::seal::recover_pcr_bound_plaintext(ctx, &product, &[0])
            .unwrap_err();
        assert!(matches!(error, rust_tpm::Error::Tpm { rc, .. } if rc.raw() == 0x09a2));
    });
}

#[test]
fn durable_seal_flushes_parent_before_returning_a_create_error() {
    let public = PublicBuilder::sealed_data(Digest::default()).unwrap();
    let [primary, create, _, _] = create_and_save(&public);
    let mut rejected = Exchange::new(0x153, PARENT, 1, "", mock::tpm_error_rc(0x101));
    rejected.parameters = create.parameters;
    with_script(vec![primary, rejected, flush(PARENT)], |ctx| {
        let error = rust_tpm::abstraction::seal::seal_to_durable_product(ctx, b"abc").unwrap_err();
        assert!(matches!(error, rust_tpm::Error::Tpm { rc, .. } if rc.raw() == 0x101));
        assert!(ctx.tr_get_name(0x8000_0001).is_err());
    });
}

#[test]
fn durable_recovery_flushes_child_and_parent_before_returning_an_unseal_error() {
    let public = PublicBuilder::sealed_data(Digest::default()).unwrap();
    let product = with_script(create_and_save(&public).into(), |ctx| {
        rust_tpm::abstraction::seal::seal_to_durable_product(ctx, b"abc").unwrap()
    });
    let mut recover = Vec::from(load_parent_and_child(&public));
    recover.extend([
        Exchange::new(0x15e, CHILD, 1, "", mock::tpm_error_rc(0x101)),
        flush(CHILD),
        flush(PARENT),
    ]);
    with_script(recover, |ctx| {
        let error =
            rust_tpm::abstraction::seal::recover_sealed_plaintext(ctx, &product).unwrap_err();
        assert!(matches!(error, rust_tpm::Error::Tpm { rc, .. } if rc.raw() == 0x101));
        assert!(ctx.tr_get_name(0x8000_0002).is_err());
    });
}
