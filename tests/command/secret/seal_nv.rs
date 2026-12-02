//! Durable seal, PCR seal, and NV write against live swtpm.

use crate::common::SwtpmInstance;
use rust_tpm::abstraction::seal::{
    recover_pcr_bound_plaintext, recover_sealed_plaintext, seal_pcr_bound_product,
    seal_to_durable_product,
};
use rust_tpm::{
    CapabilityData, CapabilityType, Context, Digest, DigestValues, HashingAlgorithm, Marshal,
    NvIndexHandle, PcrHandle, Provision, StartupType, SwtpmTcti,
};

fn swtpm_context(addr: &str) -> Context<SwtpmTcti> {
    Context::with_tcti(SwtpmTcti::from_addr(addr).expect("swtpm addr"))
}

#[test]
fn seal_cold_recover() {
    let swtpm = SwtpmInstance::start();
    let mut client = swtpm_context(&swtpm.command_addr());
    client.startup(StartupType::Clear).expect("Startup");

    let plaintext = b"seal-cold-secret";
    let product = seal_to_durable_product(&mut client, plaintext).expect("seal");
    assert!(product.parent_context.to_tpm_bytes().len() >= 16);
    assert!(!product.sealed_private.is_empty());

    let mut client2 = swtpm_context(&swtpm.command_addr());
    let got = recover_sealed_plaintext(&mut client2, &product).expect("recover");
    assert_eq!(got.as_ref(), plaintext);
}

#[test]
fn nv_write_read_roundtrip() {
    let swtpm = SwtpmInstance::start();
    let mut client = swtpm_context(&swtpm.command_addr());
    client.startup(StartupType::Clear).expect("Startup");

    let index = 0x0100_00C3;
    let _ = client.nv_undefine_space(Provision::Owner, NvIndexHandle::new(index).expect("nv"));
    let payload = b"nv-roundtrip-payload";
    crate::common::check_nv_roundtrip(&mut client, index, payload);
    client
        .nv_undefine_space(Provision::Owner, NvIndexHandle::new(index).expect("nv"))
        .expect("cleanup");
}

#[test]
fn pcr_seal_recover() {
    let swtpm = SwtpmInstance::start();
    let mut client = swtpm_context(&swtpm.command_addr());
    client.startup(StartupType::Clear).expect("Startup");

    let plaintext = b"pcr-bound-secret";
    let pcrs = [0];
    let product = seal_pcr_bound_product(&mut client, plaintext, &pcrs).expect("pcr seal");

    let mut client2 = swtpm_context(&swtpm.command_addr());
    let got = recover_pcr_bound_plaintext(&mut client2, &product, &pcrs).expect("pcr recover");
    assert_eq!(got.as_ref(), plaintext);
}

#[test]
fn pcr_mismatch_rejects_unseal() {
    let swtpm = SwtpmInstance::start();
    let mut client = swtpm_context(&swtpm.command_addr());
    client.startup(StartupType::Clear).expect("Startup");

    let pcrs = [0];
    let product =
        seal_pcr_bound_product(&mut client, b"pcr-mismatch-secret", &pcrs).expect("pcr seal");
    let extend = DigestValues::new([(
        HashingAlgorithm::Sha256,
        Digest::try_from(vec![0x11; 32]).expect("digest"),
    )])
    .expect("digests");
    client
        .pcr_extend(PcrHandle::pcr(0).expect("pcr"), extend)
        .expect("extend");
    assert!(recover_pcr_bound_plaintext(&mut client, &product, &pcrs).is_err());
    let handles = client
        .get_capability(CapabilityType::Handles, 0x8000_0000, 8)
        .unwrap();
    assert!(
        matches!(handles.capability_data, CapabilityData::Handles(handles) if handles.is_empty())
    );
}

#[test]
fn seal_flushes_parent() {
    let swtpm = SwtpmInstance::start();
    let mut client = swtpm_context(&swtpm.command_addr());
    client.startup(StartupType::Clear).expect("Startup");
    let _ = seal_to_durable_product(&mut client, b"seal-flush-secret").expect("seal");
    let page = client
        .get_capability(CapabilityType::Handles, 0x8000_0000, 8)
        .expect("handles");
    let CapabilityData::Handles(handles) = page.capability_data else {
        panic!("expected handle list");
    };
    assert!(
        handles.iter().all(|h| h >> 24 != 0x80),
        "transient parent still loaded: {handles:08x?}"
    );
}
