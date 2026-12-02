use rust_tpm::abstraction::identity::{
    delete_certificate, read_certificate_der, write_certificate_der,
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
    Exchange::new(
        0x14e,
        OWNER_AND_INDEX,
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
