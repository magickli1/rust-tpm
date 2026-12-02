//! Shared command flow against an isolated TPM simulator.

use rust_tpm::command::sessions::SessionAttributes;
use rust_tpm::command::types::TPM_PT_FAMILY_INDICATOR_VALUE;
use rust_tpm::types::constants::{CommandCode, TPM_CC_GET_RANDOM, TPM_CC_UNSEAL};
use rust_tpm::types::{AttestInfo, Event, SymmetricMode};
use rust_tpm::{
    AuthHandle, Context, Data, Digest, DigestValues, HashingAlgorithm, Hierarchy, Marshal,
    MaxBuffer, NvIndexHandle, NvPublicBuilder, PcrHandle, PcrSelectionList, PrimaryTemplate,
    Provision, PublicBuilder, SensitiveCreate, SessionType, SignatureScheme, StartupType,
    SymmetricDefinition, Tcti,
};
use sha2::{Digest as Sha2Digest, Sha256};

pub(super) fn run<T: Tcti>(client: &mut Context<T>) {
    client
        .startup(StartupType::Clear)
        .expect("TPM2_Startup(CLEAR)");
    let value = rust_tpm::capabilities::get_family_indicator(client)
        .expect("GetCapability TPM_PT_FAMILY_INDICATOR");
    assert_eq!(value, TPM_PT_FAMILY_INDICATOR_VALUE);

    let rnd = client.get_random(16).expect("GetRandom");
    assert_eq!(rnd.len(), 16);

    let session = client
        .start_auth_session(
            None,
            None,
            SessionType::Hmac,
            SymmetricDefinition::Null,
            HashingAlgorithm::Sha256,
        )
        .expect("StartAuthSession");
    let sh = session.session.handle().expect("session handle");
    client.flush_context(sh).expect("FlushContext");
    salted_sessions(client);
    policy_session(client);
    audit_attestations(client);

    let primary = client
        .create_primary(
            Hierarchy::Owner,
            SensitiveCreate::default(),
            rust_tpm::PublicBuilder::ecc_storage(rust_tpm::EccCurve::NistP256).expect("template"),
            Data::default(),
            PcrSelectionList::default(),
        )
        .expect("CreatePrimary");
    let ph = primary.object_handle;
    assert_ne!(ph.value(), 0);

    for template in [
        PrimaryTemplate::EkRsa2048L1,
        PrimaryTemplate::EkEccNistP256L2,
        PrimaryTemplate::EkRsa2048H1,
        PrimaryTemplate::EkEccNistP256H2,
        PrimaryTemplate::IakEccNistP256,
        PrimaryTemplate::IdevidEccNistP256,
    ] {
        let primary = client
            .create_primary(
                Hierarchy::Endorsement,
                SensitiveCreate::default(),
                template
                    .to_public()
                    .unwrap_or_else(|e| panic!("{template:?}: {e}")),
                Data::default(),
                PcrSelectionList::default(),
            )
            .unwrap_or_else(|e| panic!("CreatePrimary {template:?}: {e}"));
        client
            .flush_context(primary.object_handle)
            .unwrap_or_else(|e| panic!("Flush {template:?}: {e}"));
    }

    let seq = client
        .hash_sequence_start(rust_tpm::Auth::default(), HashingAlgorithm::Sha256)
        .expect("HashSequenceStart");
    client
        .sequence_update(
            seq.sequence_handle,
            MaxBuffer::try_from(b"hi".to_vec()).expect("buf"),
        )
        .expect("SequenceUpdate");
    let seq_digest = client
        .sequence_complete(seq.sequence_handle, MaxBuffer::default(), Hierarchy::Null)
        .expect("SequenceComplete");
    assert_eq!(seq_digest.result.len(), 32);

    let public = client.read_public(ph).expect("ReadPublic");
    assert!(!public.name.is_empty());

    let child_pub =
        PublicBuilder::ecc_signing(rust_tpm::types::EccCurve::NistP256).expect("signing public");
    let created = client
        .create(
            ph,
            SensitiveCreate::default(),
            child_pub,
            Data::default(),
            PcrSelectionList::default(),
        )
        .expect("Create");
    let loaded_public = created.out_public.clone();
    let loaded = client
        .load(ph, created.out_private, created.out_public)
        .expect("Load");
    let lh = loaded.object_handle;

    let credential = Digest::try_from(&b"credential"[..]).unwrap();
    let protected = client
        .make_credential(ph, credential.clone(), loaded.name.clone())
        .unwrap();
    let recovered = client
        .activate_credential(lh, ph, protected.credential_blob, protected.secret)
        .unwrap();
    assert_eq!(recovered, credential);
    let certified = client
        .certify(lh, Some(lh), Data::default(), SignatureScheme::Null)
        .unwrap();
    assert!(matches!(
        certified.certify_info.attested(),
        AttestInfo::Certify { .. }
    ));
    let certified_creation = client
        .certify_creation(
            Some(lh),
            lh,
            Data::default(),
            created.creation_hash,
            SignatureScheme::Null,
            created.creation_ticket,
        )
        .unwrap();
    assert!(matches!(
        certified_creation.certify_info.attested(),
        AttestInfo::Creation { .. }
    ));

    let hashed = client
        .hash(
            MaxBuffer::try_from(b"rust-tpm".to_vec()).expect("buf"),
            HashingAlgorithm::Sha256,
            Hierarchy::Null,
        )
        .expect("Hash");
    let sig = client
        .sign(
            lh,
            hashed.out_hash.clone(),
            SignatureScheme::Null,
            hashed.validation,
        )
        .expect("Sign");
    let external = client
        .load_external(
            rust_tpm::Sensitive::default(),
            loaded_public,
            Hierarchy::Null,
        )
        .expect("LoadExternal public signing key");
    client
        .verify_signature(external.object_handle, hashed.out_hash, sig)
        .expect("VerifySignature with external public key");
    client.flush_context(external.object_handle).unwrap();

    let quote = client
        .quote(
            lh,
            Data::try_from(b"nonce".to_vec()).expect("data"),
            SignatureScheme::Null,
            PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[0]).expect("pcr sel"),
        )
        .expect("Quote");
    assert!(!quote.signature.to_tpm_bytes().is_empty());
    client.flush_context(lh).expect("Flush child");

    let signing_template = PublicBuilder::ecc_signing(rust_tpm::types::EccCurve::NistP256).unwrap();
    client
        .test_parms(signing_template.parameters().clone())
        .unwrap();
    let created_loaded = client
        .create_loaded(
            ph,
            SensitiveCreate::default(),
            rust_tpm::Template::Public(signing_template),
        )
        .unwrap();
    assert_eq!(
        client.tr_get_name(created_loaded.object_handle).unwrap(),
        created_loaded.name
    );
    client.flush_context(created_loaded.object_handle).unwrap();

    let sealed_pub = PublicBuilder::sealed_data(Digest::default()).expect("sealed");
    let sealed = client
        .create(
            ph,
            SensitiveCreate::new(
                rust_tpm::Auth::default(),
                rust_tpm::SensitiveData::try_from(b"secret-blob".to_vec()).expect("sensitive"),
            ),
            sealed_pub,
            Data::default(),
            PcrSelectionList::default(),
        )
        .expect("Create sealed");
    let sealed_loaded = client
        .load(ph, sealed.out_private, sealed.out_public)
        .expect("Load sealed");
    let plain = client.unseal(sealed_loaded.object_handle).expect("Unseal");
    assert_eq!(plain.as_ref(), b"secret-blob");
    client
        .flush_context(sealed_loaded.object_handle)
        .expect("Flush sealed");

    let pcr_sel =
        PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[0, 1]).expect("pcr list");
    let pcrs = client.pcr_read(pcr_sel).expect("PCR_Read");
    assert_eq!(pcrs.pcr_values.digests().len(), 2);
    let before = pcrs.pcr_values.digests()[0].clone();
    let fixed = Digest::try_from([0x5au8; 32].to_vec()).expect("digest");
    let digests = DigestValues::new([(HashingAlgorithm::Sha256, fixed.clone())]).expect("dv");
    client
        .pcr_extend(PcrHandle::new(0).expect("pcr"), digests)
        .expect("PCR_Extend");
    let after = client
        .pcr_read(PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[0]).expect("sel"))
        .expect("PCR_Read after");
    let mut expected_in = Vec::with_capacity(64);
    expected_in.extend_from_slice(before.as_bytes());
    expected_in.extend_from_slice(fixed.as_bytes());
    let expected = Sha256::digest(&expected_in);
    assert_eq!(
        after.pcr_values.digests()[0].as_bytes(),
        expected.as_slice()
    );

    let max = rust_tpm::capabilities::max_get_random_bytes(client).expect("max random");
    assert!((16..=64).contains(&max));
    let at_max = client.get_random(max).expect("GetRandom at max");
    assert!(!at_max.is_empty() && at_max.len() <= max as usize);

    let clock = client.read_clock().expect("ReadClock");
    assert!(clock.clock_info.clock > 0 || clock.time > 0);
    client.self_test(false).expect("SelfTest");
    let test = client.get_test_result().expect("GetTestResult");
    assert_eq!(u32::from(test.test_result), 0);

    let ctx = client.context_save(ph).expect("ContextSave");
    client.flush_context(ph).expect("Flush before load");
    let restored = client.context_load(ctx).expect("ContextLoad");
    client
        .flush_context(restored.loaded_handle)
        .expect("Flush restored");

    crate::common::check_nv_roundtrip(client, 0x0100_00C3, b"rust-tpm-nv");
    client
        .nv_undefine_space(
            Provision::Owner,
            NvIndexHandle::new(0x0100_00C3).expect("idx"),
        )
        .expect("nv undefine");

    let cert_idx = 0x0100_00B2;
    let der = [0x30u8, 0x03, 0x02, 0x01, 0x01];
    let _ = client.nv_undefine_space(Provision::Owner, NvIndexHandle::new(cert_idx).expect("idx"));
    let nv_pub = NvPublicBuilder::default()
        .with_nv_index(NvIndexHandle::new(cert_idx).expect("idx"))
        .with_name_alg(HashingAlgorithm::Sha256)
        .with_attributes(rust_tpm::NvIndexAttributes::owner_read_write())
        .with_data_size(64)
        .build()
        .expect("nv pub");
    client
        .nv_define_space(Provision::Owner, None, nv_pub)
        .expect("define cert");
    rust_tpm::identity::write_certificate_der(client, cert_idx, &der).expect("write cert");
    let got = rust_tpm::identity::read_certificate_der(client, cert_idx).expect("read cert");
    assert_eq!(got, der);
    client
        .nv_undefine_space(Provision::Owner, NvIndexHandle::new(cert_idx).expect("idx"))
        .expect("undefine cert");

    client
        .stir_random(rust_tpm::SensitiveData::try_from(&b"simulator entropy"[..]).unwrap())
        .expect("StirRandom");
    client
        .incremental_self_test(&[])
        .expect("IncrementalSelfTest");
    let resettable = PcrHandle::pcr(16).expect("PCR 16");
    client
        .pcr_event(resettable, Event::try_from(&b"measurement"[..]).unwrap())
        .expect("PCR_Event");
    client.pcr_reset(resettable).expect("PCR_Reset");
    client.shutdown(StartupType::Clear).expect("Shutdown");
}

fn salted_sessions<T: Tcti>(client: &mut Context<T>) {
    for public in [
        PublicBuilder::ecc_storage(rust_tpm::EccCurve::NistP256).expect("ECC salt key template"),
        PublicBuilder::rsa_storage(2048).expect("RSA salt key template"),
    ] {
        let primary = client
            .create_primary(
                Hierarchy::Owner,
                SensitiveCreate::default(),
                public,
                Data::default(),
                PcrSelectionList::default(),
            )
            .expect("CreatePrimary salt key");
        let mut session = client
            .start_auth_session(
                Some(primary.object_handle),
                None,
                SessionType::Hmac,
                SymmetricDefinition::Aes {
                    key_bits: 128,
                    mode: SymmetricMode::Cfb,
                },
                HashingAlgorithm::Sha256,
            )
            .expect("salted StartAuthSession")
            .session;
        session.set_attributes(SessionAttributes::CONTINUE_SESSION | SessionAttributes::ENCRYPT);
        let random = client
            .execute_with_session(Some(&mut session), |ctx| ctx.get_random(16))
            .expect("GetRandom with authenticated and encrypted response");
        assert_eq!(random.len(), 16);
        client
            .flush_context(session.handle().expect("salted session handle"))
            .unwrap();
        client.flush_context(primary.object_handle).unwrap();
    }
}

fn policy_session<T: Tcti>(client: &mut Context<T>) {
    let session = client
        .start_auth_session(
            None,
            None,
            SessionType::Policy,
            SymmetricDefinition::Null,
            HashingAlgorithm::Sha256,
        )
        .expect("policy StartAuthSession")
        .session;
    let policy = session.policy().expect("policy session");
    let initial = client.policy_get_digest(policy).unwrap();
    client
        .policy_command_code(policy, CommandCode::from(TPM_CC_UNSEAL))
        .unwrap();
    client.policy_auth_value(policy).unwrap();
    assert_ne!(client.policy_get_digest(policy).unwrap(), initial);
    client.policy_restart(policy).unwrap();
    assert_eq!(client.policy_get_digest(policy).unwrap(), initial);
    client.policy_password(policy).unwrap();
    assert_ne!(client.policy_get_digest(policy).unwrap(), initial);
    client.policy_restart(policy).unwrap();
    let selection = PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[0]).unwrap();
    client
        .policy_pcr(policy, Digest::default(), selection)
        .unwrap();
    assert_ne!(client.policy_get_digest(policy).unwrap(), initial);
    client.flush_context(session.handle().unwrap()).unwrap();
}

fn audit_attestations<T: Tcti>(client: &mut Context<T>) {
    client
        .set_command_code_audit_status(
            Provision::Owner,
            HashingAlgorithm::Null,
            &[CommandCode::from(TPM_CC_GET_RANDOM)],
            &[],
        )
        .expect("select audited command");
    let mut session = client
        .start_auth_session(
            None,
            None,
            SessionType::Hmac,
            SymmetricDefinition::Null,
            HashingAlgorithm::Sha256,
        )
        .expect("audit session")
        .session;
    session.set_attributes(SessionAttributes::CONTINUE_SESSION | SessionAttributes::AUDIT);
    client
        .execute_with_session(Some(&mut session), |ctx| ctx.get_random(16))
        .expect("audited GetRandom");

    let command_audit = client
        .get_command_audit_digest(
            AuthHandle::Endorsement,
            None,
            Data::default(),
            SignatureScheme::Null,
        )
        .expect("command audit digest");
    assert!(matches!(
        command_audit.audit_info.attested(),
        AttestInfo::CommandAudit { .. }
    ));
    let handle = session.handle().expect("audit session handle");
    let session_audit = client
        .get_session_audit_digest(
            AuthHandle::Endorsement,
            None,
            handle,
            Data::default(),
            SignatureScheme::Null,
        )
        .expect("session audit digest");
    assert!(matches!(
        session_audit.audit_info.attested(),
        AttestInfo::SessionAudit { .. }
    ));
    client.flush_context(handle).expect("flush audit session");

    let time = client
        .get_time(
            AuthHandle::Endorsement,
            None,
            Data::default(),
            SignatureScheme::Null,
        )
        .expect("GetTime");
    assert!(matches!(
        time.attestation.attested(),
        AttestInfo::Time { .. }
    ));
}
