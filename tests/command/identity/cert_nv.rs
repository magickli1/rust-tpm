use rust_tpm::abstraction::identity::{
    delete_certificate, read_certificate_chain, read_certificate_der, split_concatenated_der,
    write_certificate_chain, write_certificate_der,
};
use rust_tpm::mock::{
    self,
    wire::{bytes, response, with_script, Exchange},
};
use rust_tpm::{Error, HashingAlgorithm, NvIndexAttributes, NvIndexHandle, NvPublicBuilder};

const INDEX: u32 = 0x0100_0042;
const PUBLIC_HANDLE: &str = "01 00 00 42";
const OWNER_AND_INDEX: &str = "40 00 00 01 01 00 00 42";

fn index_public(attrs: NvIndexAttributes, size: u16) -> Exchange {
    let public = NvPublicBuilder::default()
        .with_nv_index(NvIndexHandle::new(INDEX).unwrap())
        .with_name_alg(HashingAlgorithm::Sha256)
        .with_attributes(attrs)
        .with_data_size(size)
        .build()
        .unwrap();
    Exchange::new(
        0x169,
        PUBLIC_HANDLE,
        0,
        "",
        mock::nv_read_public(&public).unwrap(),
    )
}

fn nv_read(parameters: &str, data: &[u8]) -> Exchange {
    nv_read_at(INDEX, parameters, data)
}

fn hex_handle(index: u32) -> String {
    let b = index.to_be_bytes();
    format!("{:02x} {:02x} {:02x} {:02x}", b[0], b[1], b[2], b[3])
}

fn public_at(index: u32, attrs: NvIndexAttributes, size: u16) -> Exchange {
    let public = NvPublicBuilder::default()
        .with_nv_index(NvIndexHandle::new(index).unwrap())
        .with_name_alg(HashingAlgorithm::Sha256)
        .with_attributes(attrs)
        .with_data_size(size)
        .build()
        .unwrap();
    let handles = hex_handle(index);
    Exchange::new(
        0x169,
        &handles,
        0,
        "",
        mock::nv_read_public(&public).unwrap(),
    )
}

fn nv_read_at(index: u32, parameters: &str, data: &[u8]) -> Exchange {
    let handles = format!("40 00 00 01 {}", hex_handle(index));
    Exchange::new(
        0x14e,
        &handles,
        1,
        parameters,
        mock::nv_read_payload(data).unwrap(),
    )
}

#[test]
fn certificate_write_chunks_der_and_checks_readback_without_padding() {
    let attrs = NvIndexAttributes::owner_read_write();
    let mut der = bytes("30 82 04 02");
    der.resize(1030, 0x5a);
    let mut first = Exchange::new(0x137, OWNER_AND_INDEX, 1, "04 00", response(&[], 1));
    first.parameters.extend_from_slice(&der[..1024]);
    first.parameters.extend(bytes("00 00"));
    let last = Exchange::new(
        0x137,
        OWNER_AND_INDEX,
        1,
        "00 06 5a 5a 5a 5a 5a 5a 04 00",
        response(&[], 1),
    );
    with_script(
        vec![
            index_public(attrs, 1032),
            first,
            last,
            index_public(attrs, 1032),
            index_public(attrs, 1032),
            nv_read("04 00 00 00", &der[..1024]),
            nv_read("00 08 04 00", &bytes("5a 5a 5a 5a 5a 5a 00 00")),
            Exchange::new(0x122, OWNER_AND_INDEX, 1, "", response(&[], 1)),
        ],
        |ctx| {
            write_certificate_der(ctx, INDEX, &der).unwrap();
            delete_certificate(ctx, INDEX).unwrap();
        },
    );
}

#[test]
fn certificate_write_checks_permissions_and_slot_size_before_writing() {
    let der = bytes("30 03 02 01 00");
    let owner = NvIndexAttributes::owner_read_write();
    for (attrs, size, expected) in [
        (
            owner | NvIndexAttributes::WRITELOCKED,
            8,
            "NV index is write-locked",
        ),
        (
            NvIndexAttributes::AUTHREAD | NvIndexAttributes::AUTHWRITE,
            8,
            "NV index is not owner-writable",
        ),
        (owner, 4, "certificate larger than NV dataSize"),
    ] {
        with_script(vec![index_public(attrs, size)], |ctx| {
            assert!(
                matches!(write_certificate_der(ctx, INDEX, &der), Err(Error::InvalidInput { reason }) if reason == expected)
            );
        });
    }
}

#[test]
fn certificate_read_distinguishes_unreadable_and_truncated_slots() {
    let owner = NvIndexAttributes::owner_read_write();
    with_script(
        vec![index_public(owner | NvIndexAttributes::READLOCKED, 8)],
        |ctx| {
            assert!(matches!(
                read_certificate_der(ctx, INDEX),
                Err(Error::InvalidInput {
                    reason: "NV index is not owner-readable"
                })
            ));
        },
    );
    with_script(
        vec![
            index_public(owner, 5),
            index_public(owner, 5),
            nv_read("00 05 00 00", &bytes("30 06 02 01 00")),
        ],
        |ctx| {
            assert!(matches!(
                read_certificate_der(ctx, INDEX),
                Err(Error::OutcomeUnknown {
                    reason: "NV certificate DER length exceeds slot contents",
                    ..
                })
            ))
        },
    );
}

#[test]
fn certificate_write_detects_a_different_der_on_readback() {
    let attrs = NvIndexAttributes::owner_read_write();
    with_script(
        vec![
            index_public(attrs, 5),
            Exchange::new(
                0x137,
                OWNER_AND_INDEX,
                1,
                "00 05 30 03 02 01 00 00 00",
                response(&[], 1),
            ),
            index_public(attrs, 5),
            index_public(attrs, 5),
            nv_read("00 05 00 00", &bytes("30 03 02 01 01")),
        ],
        |ctx| {
            assert!(matches!(
                write_certificate_der(ctx, INDEX, &bytes("30 03 02 01 00")),
                Err(Error::OutcomeUnknown {
                    reason: "certificate read-back DER mismatch",
                    ..
                })
            ))
        },
    );
}

#[test]
fn certificate_chain_reads_two_slots_then_stops() {
    let attrs = NvIndexAttributes::owner_read_write();
    let first = bytes("30 03 02 01 01");
    let second = bytes("30 03 02 01 02");
    let start = 0x01C9_0200;
    with_script(
        vec![
            public_at(start, attrs, 5),
            nv_read_at(start, "00 05 00 00", &first),
            public_at(start + 1, attrs, 5),
            nv_read_at(start + 1, "00 05 00 00", &second),
            Exchange::new(
                0x169,
                &hex_handle(start + 2),
                0,
                "",
                mock::tpm_error_rc(0x0000_018B),
            ),
        ],
        |ctx| {
            let got = read_certificate_chain(ctx, start, start + 2).unwrap();
            let mut expected = first.clone();
            expected.extend_from_slice(&second);
            assert_eq!(got, expected);
            assert_eq!(split_concatenated_der(&got).unwrap().len(), 2);
        },
    );
}

fn nv_write_at(index: u32, parameters: &str) -> Exchange {
    let handles = format!("40 00 00 01 {}", hex_handle(index));
    Exchange::new(0x137, &handles, 1, parameters, response(&[], 1))
}

#[test]
fn certificate_chain_write_overflows_into_next_slot_and_reads_back() {
    let attrs = NvIndexAttributes::owner_read_write();
    let mut chain = bytes("30 03 02 01 01");
    chain.extend(bytes("30 03 02 01 02"));
    let start = 0x01C9_0100;
    with_script(
        vec![
            public_at(start, attrs, 6),
            public_at(start + 1, attrs, 4),
            nv_write_at(start, "00 06 30 03 02 01 01 30 00 00"),
            nv_write_at(start + 1, "00 04 03 02 01 02 00 00"),
            public_at(start, attrs, 6),
            nv_read_at(start, "00 06 00 00", &chain[..6]),
            public_at(start + 1, attrs, 4),
            nv_read_at(start + 1, "00 04 00 00", &chain[6..]),
        ],
        |ctx| write_certificate_chain(ctx, start, start + 0xFF, &chain, 6).unwrap(),
    );
}

#[test]
fn certificate_chain_write_rejects_overflow_and_slot_size_before_writing() {
    let attrs = NvIndexAttributes::owner_read_write();
    let mut chain = bytes("30 03 02 01 01");
    chain.extend(bytes("30 03 02 01 02"));
    let start = 0x01C9_0200;
    with_script(vec![], |ctx| {
        assert!(matches!(
            write_certificate_chain(ctx, start, start, &chain, 6),
            Err(Error::InvalidInput {
                reason: "certificate chain does not fit in NV index range"
            })
        ));
        assert!(write_certificate_chain(ctx, start, start + 1, &chain[..7], 6).is_err());
        assert!(write_certificate_chain(ctx, start, start + 1, &chain, 0).is_err());
    });
    with_script(
        vec![public_at(start, attrs, 6), public_at(start + 1, attrs, 8)],
        |ctx| {
            assert!(matches!(
                write_certificate_chain(ctx, start, start + 1, &chain, 6),
                Err(Error::InvalidInput {
                    reason: "NV dataSize differs from certificate chain slot"
                })
            ));
        },
    );
}
