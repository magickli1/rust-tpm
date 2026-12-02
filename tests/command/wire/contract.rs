//! Typed command contracts with independently specified TPM request and reply bytes.

use rust_tpm::types::{
    Auth, AuthHandle, Digest, HashingAlgorithm, Hierarchy, MaxBuffer, MaxNvBuffer, NvAuth,
    NvIndexAttributes, NvIndexHandle, NvPublic, NvPublicBuilder, PcrHandle, PcrSelectionList,
    Provision,
};

use rust_tpm::mock::{
    self as reply,
    wire::{bytes, response, with_script, Exchange},
};

fn ok(code: u32, handles: &str, passwords: usize, parameters: &str) -> Exchange {
    Exchange::new(
        code,
        handles,
        passwords,
        parameters,
        response(&[], passwords),
    )
}

#[test]
fn flush_context_sends_the_handle_not_a_parameter() {
    // TPM2_FlushContext takes exactly one handle (TPMI_DH_CONTEXT) and no
    // parameters. A `.param(&h)` regression would encode the handle in the
    // parameter area and shift the bytes off the expected command.
    let handle = "80 01 00 01";
    with_script(vec![ok(0x165, handle, 0, "")], |ctx| {
        ctx.flush_context(rust_tpm::ObjectHandle::from(0x8001_0001))
            .unwrap();
    });
}

#[test]
fn sequence_completion_retires_the_handle_after_checking_the_result() {
    let digest = "ba 78 16 bf 8f 01 cf ea 41 41 40 de 5d ae 22 23 b0 03 61 a3 96 17 7a 9c b4 10 ff 61 f2 00 15 ad";
    let mut result = bytes("00 20");
    result.extend(bytes(digest));
    // TPM_ST_HASHCHECK, TPM_RH_NULL, empty ticket digest.
    result.extend(bytes("80 24 40 00 00 07 00 00"));
    let sequence = "80 00 00 05";
    let steps = vec![
        Exchange::new(0x186, "", 0, "00 00 00 0b", response(&bytes(sequence), 0)),
        ok(0x15c, sequence, 1, "00 02 61 62"),
        Exchange::new(
            0x13e,
            sequence,
            1,
            "00 01 63 40 00 00 07",
            response(&result, 1),
        ),
    ];
    with_script(steps, |ctx| {
        let handle = ctx
            .hash_sequence_start(Auth::default(), HashingAlgorithm::Sha256)
            .unwrap()
            .sequence_handle;
        assert_eq!(handle.value(), 0x8000_0005);
        ctx.sequence_update(handle, MaxBuffer::try_from(&b"ab"[..]).unwrap())
            .unwrap();
        let result = ctx
            .sequence_complete(
                handle,
                MaxBuffer::try_from(&b"c"[..]).unwrap(),
                Hierarchy::Null,
            )
            .unwrap();
        assert_eq!(result.result.as_bytes(), bytes(digest));
        assert_eq!(result.validation, rust_tpm::types::HashcheckTicket::null());
    });
}

#[test]
fn event_sequence_returns_ordered_digests_for_the_selected_pcr() {
    let sequence = "80 00 00 06";
    let mut result = bytes("00 00 00 02 00 04");
    result.extend([0x12; 20]);
    result.extend(bytes("00 0b"));
    result.extend([0x34; 32]);
    with_script(
        vec![
            Exchange::new(0x186, "", 0, "00 00 00 10", response(&bytes(sequence), 0)),
            Exchange::new(
                0x185,
                "00 00 00 17 80 00 00 06",
                2,
                "00 01 aa",
                response(&result, 2),
            ),
        ],
        |ctx| {
            let handle = ctx
                .hash_sequence_start(Auth::default(), HashingAlgorithm::Null)
                .unwrap()
                .sequence_handle;
            let result = ctx
                .event_sequence_complete(
                    Some(PcrHandle::pcr(23).unwrap()),
                    handle,
                    MaxBuffer::try_from(&[0xaa][..]).unwrap(),
                )
                .unwrap();
            assert_eq!(
                result,
                rust_tpm::DigestValues::new([
                    (
                        HashingAlgorithm::Sha1,
                        Digest::try_from(&[0x12; 20][..]).unwrap()
                    ),
                    (
                        HashingAlgorithm::Sha256,
                        Digest::try_from(&[0x34; 32][..]).unwrap()
                    ),
                ])
                .unwrap()
            );
        },
    );
}

fn nv_public(attrs: NvIndexAttributes, index: NvIndexHandle, size: u16) -> NvPublic {
    NvPublicBuilder::default()
        .with_nv_index(index)
        .with_name_alg(HashingAlgorithm::Sha256)
        .with_data_size(size)
        .with_attributes(attrs)
        .build()
        .unwrap()
}

#[test]
fn nv_global_lock_refreshes_only_the_names_in_the_global_lock_group() {
    let primary = NvIndexHandle::new(0x0100_0042).unwrap();
    let secondary = NvIndexHandle::new(0x0100_0043).unwrap();
    let locked = NvIndexAttributes::owner_read_write() | NvIndexAttributes::GLOBALLOCK;
    let public = nv_public(locked, primary, 4);
    let other = nv_public(NvIndexAttributes::owner_read_write(), secondary, 4);
    let read =
        |index, public| Exchange::new(0x169, index, 0, "", reply::nv_read_public(public).unwrap());

    with_script(
        vec![
            read("01 00 00 42", &public),
            read("01 00 00 43", &other),
            ok(0x132, "40 00 00 01", 1, ""),
        ],
        |ctx| {
            ctx.tr_from_tpm_public(primary.value()).unwrap();
            ctx.tr_from_tpm_public(secondary.value()).unwrap();
            ctx.nv_global_write_lock(Provision::Owner).unwrap();
            assert_eq!(
                ctx.tr_get_name(primary).unwrap(),
                public
                    .with_attributes_set(NvIndexAttributes::WRITELOCKED)
                    .name()
                    .unwrap()
            );
            assert_eq!(ctx.tr_get_name(secondary).unwrap(), other.name().unwrap());
        },
    );
}

#[test]
fn nv_write_commands_refresh_the_cached_name_when_written_changes() {
    let index = NvIndexHandle::new(0x0100_0042).unwrap();
    // The TPM data type field is bits 4–7 (counter, bits, extend).
    for (code, nv_type, size, params) in [
        (0x134, 1, 8, ""),
        (0x135, 2, 8, "80 00 00 00 00 00 00 01"),
        (0x136, 4, 32, "00 03 aa bb cc"),
    ] {
        let base = NvIndexAttributes::owner_read_write();
        let attrs = NvIndexAttributes::from_bits(base.bits() | (nv_type << 4));
        let public = nv_public(attrs, index, size);
        let updated = public
            .with_attributes_set(NvIndexAttributes::WRITTEN)
            .name()
            .unwrap();
        with_script(
            vec![
                Exchange::new(
                    0x169,
                    "01 00 00 42",
                    0,
                    "",
                    reply::nv_read_public(&public).unwrap(),
                ),
                ok(code, "40 00 00 01 01 00 00 42", 1, params),
            ],
            |ctx| {
                ctx.tr_from_tpm_public(index.value()).unwrap();
                match code {
                    0x134 => ctx.nv_increment(NvAuth::Owner, index),
                    0x135 => ctx.nv_set_bits(NvAuth::Owner, index, 0x8000_0000_0000_0001),
                    0x136 => ctx.nv_extend(
                        NvAuth::Owner,
                        index,
                        MaxNvBuffer::try_from(&[0xaa, 0xbb, 0xcc][..]).unwrap(),
                    ),
                    _ => unreachable!(),
                }
                .unwrap();
                assert_eq!(ctx.tr_get_name(index).unwrap(), updated);
            },
        );
    }
}

#[test]
fn pcr_allocate_exposes_denial_from_the_reply_even_on_success_rc() {
    let selection = PcrSelectionList::from_indices(HashingAlgorithm::Sha384, &[2]).unwrap();
    let params = "00 00 00 01 00 0c 03 04 00 00";
    let denied = response(&bytes("00 00 00 00 18 00 00 01 20 00 00 00 80"), 1);
    with_script(
        vec![Exchange::new(0x12b, "40 00 00 0c", 1, params, denied)],
        |ctx| {
            let result = ctx.pcr_allocate(AuthHandle::Platform, selection).unwrap();
            assert!(!result.allocation_success);
            assert_eq!(
                (result.max_pcr, result.size_needed, result.size_available),
                (24, 288, 128)
            );
        },
    );
}

#[test]
fn comparison_policies_encode_the_operand_offset_and_comparison_independently() {
    use rust_tpm::types::{ArithmeticOperation, Operand, PolicySession};
    let policy = PolicySession::new(0x0300_0004).unwrap();
    let index = NvIndexHandle::new(0x0100_0042).unwrap();
    with_script(
        vec![
            ok(
                0x149,
                "40 00 00 01 01 00 00 42 03 00 00 04",
                1,
                "00 02 12 34 00 09 00 0a",
            ),
            ok(0x16d, "03 00 00 04", 0, "00 02 ab cd 00 08 00 07"),
            ok(0x18f, "03 00 00 04", 0, "01"),
            ok(0x192, "40 00 00 01 01 00 00 42 03 00 00 04", 1, ""),
        ],
        |ctx| {
            ctx.policy_nv(
                NvAuth::Owner,
                index,
                policy,
                Operand::try_from(&[0x12, 0x34][..]).unwrap(),
                9,
                ArithmeticOperation::BitSet,
            )
            .unwrap();
            ctx.policy_counter_timer(
                policy,
                Operand::try_from(&[0xab, 0xcd][..]).unwrap(),
                8,
                ArithmeticOperation::UnsignedGe,
            )
            .unwrap();
            ctx.policy_nv_written(policy, true).unwrap();
            ctx.policy_authorize_nv(NvAuth::Owner, index, policy)
                .unwrap();
        },
    );
}

#[test]
fn policy_uses_distinct_object_parent_and_attached_component_names() {
    use rust_tpm::types::{Name, PolicySession};
    let policy = PolicySession::new(0x0300_0004).unwrap();
    let object = Name::try_from(&[0x81, 0, 0, 1][..]).unwrap();
    let parent = Name::try_from(&[0x81, 0, 0, 2][..]).unwrap();
    let component = Name::try_from(&[0x90, 0, 0, 3][..]).unwrap();
    with_script(
        vec![
            ok(
                0x188,
                "03 00 00 04",
                0,
                "00 04 81 00 00 01 00 04 81 00 00 02 01",
            ),
            ok(
                0x196,
                "03 00 00 04",
                0,
                "00 04 81 00 00 01 00 04 81 00 00 02 00 04 90 00 00 03 00",
            ),
            ok(0x16f, "03 00 00 04", 0, "04"),
            ok(0x187, "03 00 00 04", 0, ""),
        ],
        |ctx| {
            ctx.policy_duplication_select(policy, object.clone(), parent.clone(), true)
                .unwrap();
            ctx.policy_ac_send_select(policy, object, parent, component, false)
                .unwrap();
            ctx.policy_locality(policy, 4).unwrap();
            ctx.policy_physical_presence(policy).unwrap();
        },
    );
}

#[test]
fn policy_digest_commands_distinguish_a_template_name_and_ordered_or_branches() {
    use rust_tpm::types::{DigestList, PolicySession};
    let policy = PolicySession::new(0x0300_0004).unwrap();
    let operands: Vec<_> = [4, 8]
        .into_iter()
        .map(|byte| Digest::try_from(&[byte; 32][..]).unwrap())
        .collect();
    let mut or = ok(0x171, "03 00 00 04", 0, "00 00 00 02");
    let mut template = ok(0x190, "03 00 00 04", 0, "00 20");
    template.parameters.extend([4; 32]);
    let mut name = ok(0x170, "03 00 00 04", 0, "00 20");
    name.parameters.extend([8; 32]);
    or.parameters.extend(bytes("00 20"));
    or.parameters.extend([4; 32]);
    or.parameters.extend(bytes("00 20"));
    or.parameters.extend([8; 32]);
    with_script(vec![template, name, or], |ctx| {
        ctx.policy_template(policy, operands[0].clone()).unwrap();
        ctx.policy_name_hash(policy, operands[1].clone()).unwrap();
        ctx.policy_or(policy, DigestList::try_from(operands).unwrap())
            .unwrap();
    });
}

#[test]
fn hmac_sequence_uses_its_own_auth_and_releases_the_handle_after_completion() {
    use rust_tpm::types::{HashcheckTicket, KeyHandle};
    let sequence = "80 00 00 05";
    let mut parameters = bytes("00 20");
    parameters.extend([0x3c; 32]);
    parameters.extend(bytes("80 24 40 00 00 07 00 00"));
    with_script(
        vec![
            Exchange::new(0x15b, "81 00 00 01", 1, "00 02 27 6a 00 0b", {
                // A session-tagged response puts the handle before parameterSize.
                let mut reply = response(&[], 1);
                reply.splice(10..10, bytes(sequence));
                let length = (reply.len() as u32).to_be_bytes();
                reply[2..6].copy_from_slice(&length);
                reply
            })
            .with_password(&[0x33]),
            Exchange::new(
                0x13e,
                sequence,
                1,
                "00 01 42 40 00 00 07",
                response(&parameters, 1),
            )
            .with_password(&[0x27, 0x6a]),
        ],
        |ctx| {
            let key = KeyHandle::from_tpm(0x8100_0001);
            ctx.tr_set_auth(key, Auth::try_from(&[0x33][..]).unwrap())
                .unwrap();
            let sequence = ctx
                .hmac_start(
                    key,
                    Auth::try_from(&[0x27, 0x6a][..]).unwrap(),
                    HashingAlgorithm::Sha256,
                )
                .unwrap();
            let result = ctx
                .sequence_complete(
                    sequence.sequence_handle,
                    MaxBuffer::try_from(&[0x42][..]).unwrap(),
                    Hierarchy::Null,
                )
                .unwrap();
            assert_eq!(result.result.as_bytes(), &[0x3c; 32]);
            assert_eq!(result.validation, HashcheckTicket::null());
        },
    );
}

#[test]
fn capability_paging_continues_after_the_last_raw_handle() {
    use rust_tpm::types::{CapabilityData, CapabilityType};

    let first = reply::get_capability(
        true,
        &CapabilityData::Handles(vec![0x8100_0002, 0x8100_0004]),
    );
    let second = reply::get_capability(false, &CapabilityData::Handles(vec![0x8100_0009]));
    with_script(
        vec![
            Exchange::new(0x17a, "", 0, "00 00 00 01 81 00 00 00 00 00 ff ff", first),
            Exchange::new(0x17a, "", 0, "00 00 00 01 81 00 00 05 00 00 ff ff", second),
        ],
        |ctx| {
            let result = ctx
                .get_capability_all(CapabilityType::Handles, 0x8100_0000)
                .unwrap();
            assert_eq!(
                result,
                CapabilityData::Handles(vec![0x8100_0002, 0x8100_0004, 0x8100_0009])
            );
        },
    );
}

#[test]
fn capability_paging_preserves_the_vendor_command_bit() {
    use rust_tpm::types::{CapabilityData, CapabilityType};

    let first = reply::get_capability(true, &CapabilityData::Commands(vec![0x2240_0002]));
    let last = reply::get_capability(false, &CapabilityData::Commands(vec![0x2200_0004]));
    with_script(
        vec![
            Exchange::new(0x17a, "", 0, "00 00 00 02 20 00 00 00 00 00 ff ff", first),
            Exchange::new(0x17a, "", 0, "00 00 00 02 20 00 00 03 00 00 ff ff", last),
        ],
        |ctx| {
            assert_eq!(
                ctx.get_capability_all(CapabilityType::Commands, 0x2000_0000)
                    .unwrap(),
                CapabilityData::Commands(vec![0x2240_0002, 0x2200_0004]),
            );
        },
    );
}

#[test]
fn commit_decodes_point_and_empty_point_responses() {
    use rust_tpm::types::{EccParameter, EccPoint, KeyHandle, SensitiveData};

    for (request, reply_points, has_e) in [
        (
            "00 04 00 00 00 00 00 00 00 00",
            "00 04 00 00 00 00 00 04 00 00 00 00 00 06 00 01 11 00 01 22",
            true,
        ),
        (
            "00 04 00 00 00 00 00 01 33 00 01 44",
            "00 06 00 01 11 00 01 22 00 06 00 01 11 00 01 22 00 04 00 00 00 00",
            false,
        ),
    ] {
        let mut parameters = bytes(reply_points);
        parameters.extend(bytes("00 2a"));
        with_script(
            vec![Exchange::new(
                0x18b,
                "80 00 00 01",
                1,
                request,
                response(&parameters, 1),
            )],
            |ctx| {
                let point = EccPoint {
                    x: EccParameter::try_from(&[0x11][..]).unwrap(),
                    y: EccParameter::try_from(&[0x22][..]).unwrap(),
                };
                let (s2, y2) = if has_e {
                    (SensitiveData::default(), EccParameter::default())
                } else {
                    (
                        SensitiveData::try_from(&[0x33][..]).unwrap(),
                        EccParameter::try_from(&[0x44][..]).unwrap(),
                    )
                };
                let result = ctx
                    .commit(
                        KeyHandle::from_tpm(0x8000_0001),
                        EccPoint::default(),
                        s2,
                        y2,
                    )
                    .unwrap();
                assert_eq!(result.k.as_ref(), (!has_e).then_some(&point));
                assert_eq!(result.l.as_ref(), (!has_e).then_some(&point));
                assert_eq!(result.e.as_ref(), has_e.then_some(&point));
                assert_eq!(result.counter, 42);
            },
        );
    }
}

fn unsigned_attestation(tag: u16, payload: &[u8]) -> Vec<u8> {
    let mut attest = bytes("ff 54 43 47");
    attest.extend(tag.to_be_bytes());
    attest.extend(bytes("00 04 40 00 00 07 00 00"));
    attest.extend([0; 25]); // ClockInfo and firmwareVersion
    attest.extend_from_slice(payload);
    let mut parameters = (attest.len() as u16).to_be_bytes().to_vec();
    parameters.extend(attest);
    parameters.extend(bytes("00 10")); // TPM_ALG_NULL signature
    parameters
}

#[test]
fn audit_digest_checks_the_attestation_type_and_keeps_null_signer_authorization() {
    use rust_tpm::types::{AttestInfo, Data, SessionHandle, Signature, SignatureScheme};

    let command_audit =
        unsigned_attestation(0x8015, &bytes("00 00 00 00 00 00 00 01 00 0b 00 00 00 00"));
    let session_audit = unsigned_attestation(0x8016, &bytes("01 00 01 aa"));
    let command_step = |parameters: &[u8]| {
        Exchange::new(
            0x133,
            "40 00 00 0b 40 00 00 07",
            2,
            "00 00 00 10",
            response(parameters, 2),
        )
    };
    let session_step = |parameters: &[u8]| {
        Exchange::new(
            0x14d,
            "40 00 00 0b 40 00 00 07 02 00 00 00",
            2,
            "00 00 00 10",
            response(parameters, 2),
        )
    };
    with_script(
        vec![
            command_step(&command_audit),
            session_step(&session_audit),
            command_step(&session_audit),
            session_step(&command_audit),
        ],
        |ctx| {
            let command = ctx
                .get_command_audit_digest(
                    AuthHandle::Endorsement,
                    None,
                    Data::default(),
                    SignatureScheme::Null,
                )
                .unwrap();
            assert_eq!(command.signature, Signature::Null);
            assert!(matches!(
                command.audit_info.attested(),
                AttestInfo::CommandAudit {
                    audit_counter: 1,
                    ..
                }
            ));

            let session = SessionHandle::new(0x0200_0000).unwrap();
            let audit = ctx
                .get_session_audit_digest(
                    AuthHandle::Endorsement,
                    None,
                    session,
                    Data::default(),
                    SignatureScheme::Null,
                )
                .unwrap();
            assert_eq!(audit.signature, Signature::Null);
            assert!(
                matches!(audit.audit_info.attested(), AttestInfo::SessionAudit { exclusive_session: true, session_digest } if session_digest.as_bytes() == [0xaa])
            );

            assert!(matches!(
                ctx.get_command_audit_digest(
                    AuthHandle::Endorsement,
                    None,
                    Data::default(),
                    SignatureScheme::Null
                ),
                Err(rust_tpm::Error::ResponseUnverified { .. })
            ));
            assert!(matches!(
                ctx.get_session_audit_digest(
                    AuthHandle::Endorsement,
                    None,
                    session,
                    Data::default(),
                    SignatureScheme::Null
                ),
                Err(rust_tpm::Error::ResponseUnverified { .. })
            ));
        },
    );
}

#[test]
fn get_time_decodes_the_complete_attestation_with_a_null_signer() {
    use rust_tpm::types::{Data, Signature, SignatureScheme};

    let mut payload = vec![0; 33]; // TimeInfo and firmwareVersion
    payload[7] = 42;
    let parameters = unsigned_attestation(0x8019, &payload);
    with_script(
        vec![Exchange::new(
            0x14c,
            "40 00 00 0b 40 00 00 07",
            2,
            "00 00 00 10",
            response(&parameters, 2),
        )],
        |ctx| {
            let result = ctx
                .get_time(
                    AuthHandle::Endorsement,
                    None,
                    Data::default(),
                    SignatureScheme::Null,
                )
                .unwrap();
            assert_eq!(result.time_info.time, 42);
            assert_eq!(
                result.attestation.as_bytes(),
                &parameters[2..parameters.len() - 2]
            );
            assert_eq!(result.signature, Signature::Null);
        },
    );
}

#[test]
fn capability_paging_refuses_ambiguous_or_missing_continuations() {
    use rust_tpm::types::{CapabilityData, CapabilityType};

    let request = "00 00 00 01 81 00 00 00 00 00 ff ff";
    let continuation = "00 00 00 01 81 00 00 05 00 00 ff ff";
    let page =
        |params, data| Exchange::new(0x17a, "", 0, params, reply::get_capability(true, &data));
    for (steps, reason) in [
        (
            vec![page(request, CapabilityData::Commands(vec![0x153]))],
            "GetCapability response class does not match the request",
        ),
        (
            vec![page(request, CapabilityData::Handles(Vec::new()))],
            "GetCapability reported more data without a continuation",
        ),
        (
            vec![
                page(request, CapabilityData::Handles(vec![0x8100_0004])),
                page(continuation, CapabilityData::Handles(Vec::new())),
            ],
            "GetCapability moreData set on an empty page",
        ),
    ] {
        let error = with_script(steps, |ctx| {
            ctx.get_capability_all(CapabilityType::Handles, 0x8100_0000)
        })
        .unwrap_err();
        assert!(
            matches!(error, rust_tpm::Error::InvalidInput { reason: actual } if actual == reason)
        );
    }
}

#[test]
fn hierarchy_and_pcr_policy_commands_use_distinct_authorities_and_parameters() {
    let policy = Digest::try_from(&[0x54; 32][..]).unwrap();
    let mut pcr = ok(0x12c, "40 00 00 0c", 1, "00 20");
    pcr.parameters.extend([0x54; 32]);
    pcr.parameters.extend(bytes("00 0b 00 00 00 17"));
    let mut hierarchy = ok(0x12e, "40 00 00 01", 1, "00 20");
    hierarchy.parameters.extend([0x54; 32]);
    hierarchy.parameters.extend(bytes("00 0b"));
    let set_value = ok(0x183, "00 00 00 17", 1, "00 03 1a 2b 3c");
    let da = ok(
        0x13a,
        "40 00 00 0a",
        1,
        "00 00 00 04 00 00 00 3c 00 00 01 2c",
    );

    with_script(vec![pcr, hierarchy, set_value, da], |ctx| {
        let index = PcrHandle::pcr(23).unwrap();
        ctx.pcr_set_auth_policy(
            AuthHandle::Platform,
            policy.clone(),
            HashingAlgorithm::Sha256,
            index,
        )
        .unwrap();
        ctx.set_primary_policy(AuthHandle::Owner, policy, HashingAlgorithm::Sha256)
            .unwrap();
        ctx.pcr_set_auth_value(index, Digest::try_from(&[0x1a, 0x2b, 0x3c][..]).unwrap())
            .unwrap();
        ctx.dictionary_attack_parameters(AuthHandle::Lockout, 4, 60, 300)
            .unwrap();
    });
}

#[test]
fn nv_read_lock_and_write_lock_set_their_own_name_bits() {
    let index = NvIndexHandle::new(0x0100_0042).unwrap();
    let read_locked = NvIndexAttributes::READLOCKED;
    let write_locked = NvIndexAttributes::WRITELOCKED;
    let flags = NvIndexAttributes::owner_read_write()
        | NvIndexAttributes::READ_STCLEAR
        | NvIndexAttributes::WRITEDEFINE
        | NvIndexAttributes::WRITTEN;
    let original = nv_public(flags, index, 6);
    let after_read = nv_public(flags | read_locked, index, 6);
    let after_both = nv_public(flags | read_locked | write_locked, index, 6);
    let handles = "40 00 00 01 01 00 00 42";
    with_script(
        vec![
            Exchange::new(
                0x169,
                "01 00 00 42",
                0,
                "",
                reply::nv_read_public(&original).unwrap(),
            ),
            ok(0x14f, handles, 1, ""),
            ok(0x138, handles, 1, ""),
        ],
        |ctx| {
            ctx.tr_from_tpm_public(index.value()).unwrap();
            ctx.nv_read_lock(NvAuth::Owner, index).unwrap();
            assert_eq!(ctx.tr_get_name(index).unwrap(), after_read.name().unwrap());
            ctx.nv_write_lock(NvAuth::Owner, index).unwrap();
            assert_eq!(ctx.tr_get_name(index).unwrap(), after_both.name().unwrap());
        },
    );
}

#[test]
fn ecc_ciphertext_parts_survive_the_tpm_command_boundary() {
    use rust_tpm::types::{EccParameter, KdfScheme, KeyHandle};

    // P-256 generator coordinates are a valid point-shaped response fixture.
    let x = bytes("6b 17 d1 f2 e1 2c 42 47 f8 bc e6 e5 63 a4 40 f2 77 03 7d 81 2d eb 33 a0 f4 a1 39 45 d8 98 c2 96");
    let y = bytes("4f e3 42 e2 fe 1a 7f 9b 8e e7 eb 4a 7c 0f 9e 16 2b ce 33 57 6b 31 5e ce cb b6 40 68 37 bf 51 f5");
    let mut encrypted = bytes("00 44 00 20");
    encrypted.extend_from_slice(&x);
    encrypted.extend(bytes("00 20"));
    encrypted.extend_from_slice(&y);
    encrypted.extend(bytes("00 03 94 36 d8 00 20"));
    encrypted.extend([0xa5; 32]);

    let mut decrypt = Exchange::new(
        0x1c3,
        "81 00 00 01",
        1,
        "",
        response(&bytes("00 03 61 62 63"), 1),
    );
    decrypt.parameters.extend_from_slice(&encrypted);
    decrypt.parameters.extend(bytes("00 20 00 0b"));
    let key = KeyHandle::from_tpm(0x8100_0001);
    let kdf = KdfScheme::Kdf1Sp800_56a(HashingAlgorithm::Sha256);
    with_script(
        vec![
            Exchange::new(
                0x1c2,
                "81 00 00 01",
                0,
                "00 03 61 62 63 00 20 00 0b",
                response(&encrypted, 0),
            ),
            decrypt,
        ],
        |ctx| {
            let encrypted = ctx
                .ecc_encrypt(key, MaxBuffer::try_from(&b"abc"[..]).unwrap(), kdf)
                .unwrap();
            assert_eq!(encrypted.c1.x, EccParameter::try_from(x).unwrap());
            assert_eq!(encrypted.c1.y, EccParameter::try_from(y).unwrap());
            assert_eq!(encrypted.c2.as_bytes(), &[0x94, 0x36, 0xd8]);
            assert_eq!(encrypted.c3.as_bytes(), &[0xa5; 32]);
            let plain = ctx
                .ecc_decrypt(key, encrypted.c1, encrypted.c2, encrypted.c3, kdf)
                .unwrap();
            assert_eq!(plain.as_bytes(), b"abc");
        },
    );
}

#[test]
fn nv_certify_decodes_the_signed_index_name_offset_and_contents() {
    use rust_tpm::{
        types::{AttestInfo, Data, KeyHandle, SignatureScheme},
        Marshal,
    };

    let index = NvIndexHandle::new(0x0100_0042).unwrap();
    let name = nv_public(NvIndexAttributes::owner_read_write(), index, 32)
        .name()
        .unwrap();
    let signature = reply::ecdsa_sha256_signature();
    let mut attest = bytes("ff 54 43 47 80 14 00 00 00 01 a8");
    attest.extend([0; 25]);
    attest.extend(name.to_tpm_bytes());
    attest.extend(bytes("00 05 00 03 a1 b2 c3"));
    let mut parameters = (attest.len() as u16).to_be_bytes().to_vec();
    parameters.extend(attest);
    parameters.extend(signature.to_tpm_bytes());

    with_script(
        vec![Exchange::new(
            0x184,
            "81 00 00 01 40 00 00 01 01 00 00 42",
            2,
            "00 01 a8 00 18 00 0b 00 03 00 05",
            response(&parameters, 2),
        )],
        |ctx| {
            let result = ctx
                .nv_certify(
                    Some(KeyHandle::from_tpm(0x8100_0001)),
                    NvAuth::Owner,
                    index,
                    Data::try_from(&[0xa8][..]).unwrap(),
                    SignatureScheme::EcDsa(HashingAlgorithm::Sha256),
                    3,
                    5,
                )
                .unwrap();
            assert_eq!(result.signature, signature);
            assert!(matches!(result.certify_info.attested(),
                AttestInfo::Nv { index_name, offset: 5, nv_contents }
                    if index_name == &name && nv_contents.as_bytes() == [0xa1, 0xb2, 0xc3]
            ));
        },
    );
}

#[test]
fn self_test_keeps_pending_algorithms_and_reports_the_inner_result_code() {
    use rust_tpm::types::AlgorithmId;
    with_script(
        vec![
            Exchange::new(
                0x142,
                "",
                0,
                "00 00 00 02 00 0b 00 23",
                response(&bytes("00 00 00 01 00 23"), 0),
            ),
            Exchange::new(
                0x17c,
                "",
                0,
                "",
                response(&bytes("00 02 5a e7 00 00 09 0a"), 0),
            ),
        ],
        |ctx| {
            let sha256 = AlgorithmId::new(0x000b);
            let ecc = AlgorithmId::new(0x0023);
            assert_eq!(ctx.incremental_self_test(&[sha256, ecc]).unwrap(), [ecc]);
            let pending = ctx.get_test_result().unwrap();
            assert_eq!(pending.out_data.as_bytes(), &[0x5a, 0xe7]);
            assert_eq!(pending.test_result.raw(), 0x90a);
        },
    );
}

#[test]
fn audit_and_management_commands_keep_handle_and_list_order() {
    use rust_tpm::types::constants::CommandCode;

    let startup = CommandCode::from(0x144);
    let get_random = CommandCode::from(0x17b);
    let lists = "00 00 00 01 00 00 01 44 00 00 00 01 00 00 01 7b";
    with_script(
        vec![
            ok(0x12d, "40 00 00 0c", 1, lists),
            ok(0x140, "40 00 00 0c", 1, &format!("00 0b {lists}")),
            ok(0x13f, "40 00 00 0c", 1, "00 00 00 2a"),
            ok(0x127, "40 00 00 0c", 1, "01"),
        ],
        |ctx| {
            ctx.pp_commands(AuthHandle::Platform, &[startup], &[get_random])
                .unwrap();
            ctx.set_command_code_audit_status(
                Provision::Platform,
                HashingAlgorithm::Sha256,
                &[startup],
                &[get_random],
            )
            .unwrap();
            ctx.set_algorithm_set(AuthHandle::Platform, 42).unwrap();
            ctx.clear_control(AuthHandle::Platform, true).unwrap();
        },
    );
}

#[test]
fn clock_commands_encode_unsigned_time_and_signed_rate() {
    with_script(
        vec![
            ok(0x128, "40 00 00 01", 1, "01 02 03 04 05 06 07 08"),
            ok(0x130, "40 00 00 0c", 1, "ff"),
        ],
        |ctx| {
            ctx.clock_set(Provision::Owner, 0x0102_0304_0506_0708)
                .unwrap();
            ctx.clock_rate_adjust(Provision::Platform, -1).unwrap();
        },
    );
}

#[test]
fn attached_component_commands_separate_handles_from_payloads() {
    use rust_tpm::ObjectHandle;
    let component = ObjectHandle::from(0x9000_0001);
    let send = ObjectHandle::from(0x8000_0001);
    let output = bytes("00 00 00 03 12 34 56 78");
    with_script(
        vec![
            Exchange::new(
                0x194,
                "90 00 00 01",
                0,
                "00 00 00 00 00 00 00 01",
                response(&[&[1, 0, 0, 0, 1][..], &output].concat(), 0),
            ),
            Exchange::new(
                0x195,
                "80 00 00 01 40 00 00 01 90 00 00 01",
                2,
                "00 01 aa",
                response(&output, 2),
            ),
            ok(0x198, "40 00 01 10", 1, "00 00 00 14"),
        ],
        |ctx| {
            let capability = ctx.ac_get_capability(component, 0, 1).unwrap();
            assert!(capability.more_data);
            let reply = ctx
                .ac_send(
                    send,
                    NvAuth::Owner,
                    component,
                    MaxBuffer::try_from(&[0xaa][..]).unwrap(),
                )
                .unwrap();
            assert_eq!(capability.capabilities_data, [reply]);
            ctx.act_set_timeout(ObjectHandle::from(0x4000_0110), 20)
                .unwrap();
        },
    );
}

#[test]
fn ecdh_commands_preserve_both_sized_points() {
    use rust_tpm::types::{AlgorithmId, EccParameter, EccPoint, KeyHandle};
    let handle = "80 00 00 01";
    let point = "00 06 00 01 aa 00 01 bb";
    let other = "00 06 00 01 11 00 01 22";
    with_script(
        vec![
            Exchange::new(0x154, handle, 1, point, response(&bytes(other), 1)),
            Exchange::new(
                0x18d,
                handle,
                1,
                &format!("{point} {other} 00 19 00 2a"),
                response(&bytes(&format!("{other} {point}")), 1),
            ),
        ],
        |ctx| {
            let public_point = |x, y| EccPoint {
                x: EccParameter::try_from(&[x][..]).unwrap(),
                y: EccParameter::try_from(&[y][..]).unwrap(),
            };
            let key = KeyHandle::from_tpm(0x8000_0001);
            let first = public_point(0xaa, 0xbb);
            let second = public_point(0x11, 0x22);
            assert_eq!(ctx.ecdh_z_gen(key, first.clone()).unwrap(), second);
            let got = ctx
                .zgen_2phase(
                    key,
                    first.clone(),
                    second.clone(),
                    AlgorithmId::new(0x19),
                    42,
                )
                .unwrap();
            assert_eq!(got.out_z1, second);
            assert_eq!(got.out_z2, first);
        },
    );
}

#[test]
fn firmware_upgrade_decodes_both_tagged_digests() {
    use rust_tpm::types::{KeyHandle, Signature};
    let mut digests = bytes("00 0b");
    digests.extend([0x42; 32]);
    digests.extend(bytes("00 10"));
    with_script(
        vec![
            ok(0x12f, "40 00 00 0c 80 00 00 01", 1, "00 00 00 10"),
            Exchange::new(0x141, "", 0, "00 01 aa", response(&digests, 0)),
        ],
        |ctx| {
            ctx.field_upgrade_start(
                AuthHandle::Platform,
                KeyHandle::from_tpm(0x8000_0001),
                Digest::default(),
                Signature::Null,
            )
            .unwrap();
            let got = ctx
                .field_upgrade_data(MaxBuffer::try_from(&[0xaa][..]).unwrap())
                .unwrap();
            assert_eq!(got.next_digest.hash(), HashingAlgorithm::Sha256);
            assert_eq!(got.first_digest.hash(), HashingAlgorithm::Null);
        },
    );
}

#[test]
fn nv_change_auth_updates_context_for_later_password_authorization() {
    let index = NvIndexHandle::new(0x0100_0042).unwrap();
    with_script(
        vec![
            ok(0x13b, "01 00 00 42", 1, "00 01 7a"),
            ok(0x13b, "01 00 00 42", 1, "00 00").with_password(&[0x7a]),
            ok(0x11f, "01 00 00 42 40 00 00 0c", 2, ""),
        ],
        |ctx| {
            ctx.nv_change_auth(index, Auth::try_from(&[0x7a][..]).unwrap())
                .unwrap();
            ctx.nv_change_auth(index, Auth::default()).unwrap();
            ctx.nv_undefine_space_special(index, AuthHandle::Platform)
                .unwrap();
        },
    );
}

#[test]
fn duplication_commands_preserve_encryption_key_private_blob_and_seed() {
    use rust_tpm::{
        Data, EncryptedSecret, KeyHandle, Name, Private, PublicBuilder, SymmetricDefinition,
    };

    let object = KeyHandle::from_tpm(0x8000_0001);
    let parent = KeyHandle::from_tpm(0x8000_0002);
    let public = PublicBuilder::ecc_storage(rust_tpm::EccCurve::NistP256).unwrap();
    let mut import = Exchange::new(
        0x156,
        "80 00 00 02",
        1,
        "00 01 a1",
        response(&bytes("00 01 a4"), 1),
    );
    import.parameters.extend(public.to_tpm2b_bytes());
    import.parameters.extend(bytes("00 01 a2 00 01 a3 00 10"));
    let name = Name::from_handle(0x4000_0001);
    with_script(
        vec![
            Exchange::new(
                0x14b,
                "80 00 00 01 80 00 00 02",
                1,
                "00 00 00 10",
                response(&bytes("00 01 a1 00 01 a2 00 01 a3"), 1),
            ),
            import,
            Exchange::new(
                0x152,
                "80 00 00 02 40 00 00 07",
                1,
                "00 01 a2 00 04 40 00 00 01 00 01 a3",
                response(&bytes("00 01 a5 00 01 a6"), 1),
            ),
        ],
        |ctx| {
            let result = ctx
                .duplicate(
                    object,
                    Some(parent),
                    Data::default(),
                    SymmetricDefinition::Null,
                )
                .unwrap();
            assert_eq!(result.encryption_key_out.as_bytes(), &[0xa1]);
            assert_eq!(result.duplicate.as_bytes(), &[0xa2]);
            assert_eq!(result.out_sym_seed.as_bytes(), &[0xa3]);
            let imported = ctx
                .import(
                    parent,
                    result.encryption_key_out,
                    public,
                    result.duplicate.clone(),
                    result.out_sym_seed.clone(),
                    SymmetricDefinition::Null,
                )
                .unwrap();
            assert_eq!(imported.as_bytes(), &[0xa4]);
            let rewrapped = ctx
                .rewrap(
                    Some(parent),
                    None,
                    result.duplicate,
                    name,
                    result.out_sym_seed,
                )
                .unwrap();
            assert_eq!(
                rewrapped.out_duplicate,
                Private::try_from(&[0xa5][..]).unwrap()
            );
            assert_eq!(
                rewrapped.out_sym_seed,
                EncryptedSecret::try_from(&[0xa6][..]).unwrap()
            );
        },
    );
}

#[test]
fn object_authorization_commands_preserve_handle_roles() {
    use rust_tpm::{EncryptedSecret, IdObject, KeyHandle};

    let object = KeyHandle::from_tpm(0x8000_0001);
    let parent = KeyHandle::from_tpm(0x8000_0002);
    with_script(
        vec![
            Exchange::new(
                0x147,
                "80 00 00 01 80 00 00 02",
                2,
                "00 01 a1 00 01 b2",
                response(&bytes("00 01 c3"), 2),
            ),
            Exchange::new(
                0x150,
                "80 00 00 01 80 00 00 02",
                1,
                "00 01 d4",
                response(&bytes("00 01 e5"), 1),
            ),
        ],
        |ctx| {
            let credential = ctx
                .activate_credential(
                    object,
                    parent,
                    IdObject::try_from(&[0xa1][..]).unwrap(),
                    EncryptedSecret::try_from(&[0xb2][..]).unwrap(),
                )
                .unwrap();
            assert_eq!(credential.as_bytes(), &[0xc3]);
            let private = ctx
                .object_change_auth(object, parent, Auth::try_from(&[0xd4][..]).unwrap())
                .unwrap();
            assert_eq!(private.as_bytes(), &[0xe5]);
        },
    );
}

#[test]
fn policy_authorization_uses_the_ticket_from_the_matching_command() {
    use rust_tpm::types::constants::CommandCode;
    use rust_tpm::types::VerifiedTicket;
    use rust_tpm::{KeyHandle, Name, Nonce, ObjectHandle, PolicySession, Signature};

    let policy = PolicySession::new(0x0300_0000).unwrap();
    let policy_handle = "03 00 00 00";
    let cp_hash = Digest::try_from(&[0xa7][..]).unwrap();
    with_script(
        vec![
            ok(0x16c, policy_handle, 0, "00 00 01 5e"),
            ok(0x16e, policy_handle, 0, "00 01 a7"),
            Exchange::new(
                0x151,
                "40 00 00 0b 03 00 00 00",
                1,
                "00 00 00 01 a7 00 00 ff ff ff ff",
                response(&bytes("00 01 11 80 23 40 00 00 0b 00 01 22"), 1),
            ),
            Exchange::new(
                0x160,
                "80 00 00 01 03 00 00 00",
                0,
                "00 00 00 01 a7 00 00 ff ff ff ff 00 10",
                response(&bytes("00 01 33 80 25 40 00 00 01 00 01 44"), 0),
            ),
            ok(
                0x172,
                policy_handle,
                0,
                "00 01 33 00 01 a7 00 00 00 00 80 25 40 00 00 01 00 01 44",
            ),
            ok(
                0x16a,
                policy_handle,
                0,
                "00 01 a7 00 00 00 00 80 22 40 00 00 07 00 00",
            ),
        ],
        |ctx| {
            ctx.policy_command_code(policy, CommandCode::from(0x15e))
                .unwrap();
            ctx.policy_cp_hash(policy, cp_hash.clone()).unwrap();
            let secret = ctx
                .policy_secret(
                    ObjectHandle::from(0x4000_000b),
                    policy,
                    Nonce::default(),
                    cp_hash.clone(),
                    Nonce::default(),
                    -1,
                )
                .unwrap();
            assert_eq!(secret.timeout.as_bytes(), &[0x11]);
            assert_eq!(secret.policy_ticket.tag(), 0x8023);
            let signed = ctx
                .policy_signed(
                    KeyHandle::from_tpm(0x8000_0001),
                    policy,
                    Nonce::default(),
                    cp_hash.clone(),
                    Nonce::default(),
                    -1,
                    Signature::Null,
                )
                .unwrap();
            assert_eq!(signed.policy_ticket.digest().as_bytes(), &[0x44]);
            ctx.policy_ticket(
                policy,
                signed.timeout,
                cp_hash.clone(),
                Nonce::default(),
                Name::default(),
                signed.policy_ticket,
            )
            .unwrap();
            ctx.policy_authorize(
                policy,
                cp_hash,
                Nonce::default(),
                Name::default(),
                VerifiedTicket::null(),
            )
            .unwrap();
        },
    );
}

#[test]
fn certify_creation_and_x509_read_their_distinct_response_layouts() {
    use rust_tpm::types::AttestInfo;
    use rust_tpm::{CreationTicket, Data, KeyHandle, Signature, SignatureScheme, Unmarshal};

    let signer = KeyHandle::from_tpm(0x8000_0001);
    let object = KeyHandle::from_tpm(0x8000_0002);
    let creation = unsigned_attestation(0x801a, &bytes("00 04 40 00 00 01 00 01 ab"));
    with_script(
        vec![
            Exchange::new(
                0x14a,
                "80 00 00 01 80 00 00 02",
                1,
                "00 00 00 01 ab 00 10 80 21 40 00 00 01 00 00",
                response(&creation, 1),
            ),
            Exchange::new(
                0x197,
                "80 00 00 02 80 00 00 01",
                2,
                "00 00 00 10 00 02 30 00",
                response(&bytes("00 02 30 00 00 01 ab 00 10"), 2),
            ),
        ],
        |ctx| {
            let ticket = CreationTicket::from_tpm_bytes(&bytes("80 21 40 00 00 01 00 00")).unwrap();
            let digest = Digest::try_from(&[0xab][..]).unwrap();
            let created = ctx
                .certify_creation(
                    Some(signer),
                    object,
                    Data::default(),
                    digest.clone(),
                    SignatureScheme::Null,
                    ticket,
                )
                .unwrap();
            assert!(
                matches!(created.certify_info.attested(), AttestInfo::Creation { creation_hash, .. } if creation_hash == &digest)
            );
            let x509 = ctx
                .certify_x509(
                    object,
                    signer,
                    Data::default(),
                    SignatureScheme::Null,
                    MaxBuffer::try_from(&[0x30, 0x00][..]).unwrap(),
                )
                .unwrap();
            assert_eq!(x509.added_to_certificate.as_bytes(), &[0x30, 0x00]);
            assert_eq!(x509.tbs_digest, digest);
            assert_eq!(x509.signature, Signature::Null);
        },
    );
}

#[test]
fn create_loaded_checks_name_and_tracks_the_returned_handle() {
    use rust_tpm::{KeyHandle, Marshal, PublicBuilder, SensitiveCreate, Template};

    let public = PublicBuilder::ecc_storage(rust_tpm::EccCurve::NistP256).unwrap();
    let name = public.name().unwrap();
    let mut parameters = bytes("00 01 aa");
    parameters.extend(public.to_tpm2b_bytes());
    parameters.extend(name.to_tpm_bytes());
    let mut reply = response(&parameters, 1);
    reply.splice(10..10, bytes("80 00 00 02"));
    let length = (reply.len() as u32).to_be_bytes();
    reply[2..6].copy_from_slice(&length);
    let mut request = Exchange::new(0x191, "80 00 00 01", 1, "00 04 00 00 00 00", reply);
    request.parameters.extend(public.to_tpm2b_bytes());
    with_script(vec![request, ok(0x165, "80 00 00 02", 0, "")], |ctx| {
        let result = ctx
            .create_loaded(
                KeyHandle::from_tpm(0x8000_0001),
                SensitiveCreate::default(),
                Template::Public(public.clone()),
            )
            .unwrap();
        assert_eq!(result.out_private.as_bytes(), &[0xaa]);
        assert_eq!(result.out_public, public);
        assert_eq!(result.name, name);
        assert_eq!(ctx.tr_get_name(result.object_handle).unwrap(), name);
        ctx.flush_context(result.object_handle).unwrap();
    });
}

#[test]
fn cp_hash_keeps_the_first_command_even_if_the_closure_ignores_its_result() {
    with_script(vec![], |ctx| {
        let first = ctx
            .cp_hash(HashingAlgorithm::Sha256, |ctx| ctx.get_random(4))
            .unwrap();
        let second = ctx
            .cp_hash(HashingAlgorithm::Sha256, |ctx| ctx.get_random(8))
            .unwrap();
        let both = ctx
            .cp_hash(HashingAlgorithm::Sha256, |ctx| {
                let _ = ctx.get_random(4);
                ctx.get_random(8)
            })
            .unwrap();
        assert_ne!(first, second);
        assert_eq!(both, first);
    });
}

#[test]
fn unfinished_response_does_not_grant_drop_ownership() {
    // ContextLoad has one output handle followed by no parameters.
    use rust_tpm::{SavedContext, Unmarshal};
    let saved = "00 00 00 00 00 00 00 03 80 00 00 01 40 00 00 01 00 01 ee";
    let request = Exchange::new(0x161, "", 0, saved, response(&bytes("80 00 00 02 ff"), 0));
    with_script(vec![request], |ctx| {
        let context = SavedContext::from_tpm_bytes(&bytes(saved)).unwrap();
        assert!(matches!(
            ctx.context_load(context),
            Err(rust_tpm::Error::ResponseUnverified { .. })
        ));
    });
}

#[test]
fn malformed_response_auth_reports_candidate_without_owning_it() {
    // HMAC_Start returned a handle and parameter size but no authorization area.
    let malformed = bytes("80 02 00 00 00 12 00 00 00 00 80 00 00 02 00 00 00 00");
    let request = Exchange::new(0x15b, "81 00 00 01", 1, "00 00 00 0b", malformed);
    with_script(vec![request], |ctx| {
        let result = ctx.hmac_start(
            rust_tpm::KeyHandle::from(rust_tpm::ObjectHandle::from(0x8100_0001)),
            Auth::default(),
            HashingAlgorithm::Sha256,
        );
        assert!(matches!(
            result,
            Err(rust_tpm::Error::ResponseUnverified {
                created_handle: Some(0x8000_0002),
                reason: "malformed response authorization area",
                ..
            })
        ));
    });
}
