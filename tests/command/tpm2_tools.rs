//! Tools-interop: bidirectional produce/consume with pinned `tpm2_*` CLI 5.6.
//!
//! swtpm is started by the test harness; this file only connects library TCTI
//! and invokes `tpm2_*` against the same port.

use std::path::Path;
use std::process::Command;

use crate::common::SwtpmInstance;
use rust_tpm::{
    Context, Data, Digest, HashingAlgorithm, Hierarchy, Marshal, MaxBuffer, PrimaryTemplate,
    Public, Sensitive, SensitiveCreate, Signature, SignatureScheme, StartupType, SwtpmTcti,
    Unmarshal,
};

const DIGEST_MSG: &[u8] = b"hello-rust-tpm-interop";
const PINNED_TOOLS: &str = "5.6";

fn require_tpm2_tools() {
    let out = Command::new("tpm2_createprimary")
        .arg("-v")
        .output()
        .expect("tpm2_createprimary on PATH");
    assert!(
        out.status.success(),
        "tpm2_createprimary -v failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains(PINNED_TOOLS),
        "expected tpm2_* CLI {PINNED_TOOLS}, got: {text}"
    );
}

fn sha256(data: &[u8]) -> [u8; 32] {
    // Minimal SHA-256 via `sha256sum` to avoid new deps in the test binary.
    let mut child = Command::new("sha256sum")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("sha256sum");
    {
        use std::io::Write;
        child.stdin.as_mut().unwrap().write_all(data).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let hex = String::from_utf8_lossy(&out.stdout);
    let hex = hex.split_whitespace().next().unwrap();
    let mut dig = [0u8; 32];
    for i in 0..32 {
        dig[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    dig
}

fn tools_env(port: u16) -> String {
    format!("swtpm:host=127.0.0.1,port={port}")
}

fn run_tools(port: u16, program: &str, args: &[&str]) {
    let status = Command::new(program)
        .args(args)
        .env("TPM2TOOLS_TCTI", tools_env(port))
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("spawn {program}: {e}"));
    assert!(
        status.success(),
        "{program} {:?} failed with {status}",
        args
    );
}

fn run_tools_capture(port: u16, program: &str, args: &[&str]) -> String {
    let out = Command::new(program)
        .args(args)
        .env("TPM2TOOLS_TCTI", tools_env(port))
        .output()
        .unwrap_or_else(|e| panic!("spawn {program}: {e}"));
    assert!(
        out.status.success(),
        "{program} {:?} failed: {}{}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Pinned produce path (`tpm2_*` CLI 5.6) for `pub.tpmt` / `pub.tpm2b` / `sig.tpmt`.
fn tools_produce(dir: &Path, port: u16, digest: &[u8]) {
    let digest_path = dir.join("digest.bin");
    std::fs::write(&digest_path, digest).unwrap();
    let key_ctx = dir.join("key.ctx");
    run_tools(port, "tpm2_startup", &["-c"]);
    run_tools(
        port,
        "tpm2_createprimary",
        &[
            "-C",
            "o",
            "-g",
            "sha256",
            "-G",
            "ecc:ecdsa",
            "-c",
            key_ctx.to_str().unwrap(),
            "-a",
            "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign",
        ],
    );
    run_tools(
        port,
        "tpm2_evictcontrol",
        &["-C", "o", "-c", key_ctx.to_str().unwrap(), "0x81000099"],
    );
    run_tools(port, "tpm2_flushcontext", &["-t"]);
    run_tools(
        port,
        "tpm2_readpublic",
        &[
            "-c",
            "0x81000099",
            "-f",
            "tpmt",
            "-o",
            dir.join("pub.tpmt").to_str().unwrap(),
        ],
    );
    run_tools(
        port,
        "tpm2_readpublic",
        &[
            "-c",
            "0x81000099",
            "-f",
            "tss",
            "-o",
            dir.join("pub.tpm2b").to_str().unwrap(),
        ],
    );
    run_tools(
        port,
        "tpm2_sign",
        &[
            "-c",
            "0x81000099",
            "-g",
            "sha256",
            "-d",
            "-o",
            dir.join("sig.tpmt").to_str().unwrap(),
            "-f",
            "tss",
            digest_path.to_str().unwrap(),
        ],
    );
    run_tools(port, "tpm2_evictcontrol", &["-C", "o", "-c", "0x81000099"]);
}

#[test]
fn tools_produce_library_consume_pub_and_sig() {
    require_tpm2_tools();
    let dir = tempfile::tempdir().unwrap();
    let digest = sha256(DIGEST_MSG);

    let swtpm = SwtpmInstance::start();
    tools_produce(dir.path(), swtpm.command_port, &digest);
    drop(swtpm);

    let pub_tpmt = std::fs::read(dir.path().join("pub.tpmt")).unwrap();
    let pub_tpm2b = std::fs::read(dir.path().join("pub.tpm2b")).unwrap();
    let sig = std::fs::read(dir.path().join("sig.tpmt")).unwrap();

    assert_eq!(
        Public::from_tpm2b_bytes(&pub_tpm2b).unwrap().to_tpm_bytes(),
        pub_tpmt
    );
    let wrapped = Public::from_tpm_bytes(&pub_tpmt).unwrap().to_tpm2b_bytes();
    assert_eq!(wrapped, pub_tpm2b);
    assert_eq!(&sig[..2], &0x0018u16.to_be_bytes()); // TPM_ALG_ECDSA

    let swtpm = SwtpmInstance::start();
    let mut client = Context::with_tcti(SwtpmTcti::from_addr(&swtpm.command_addr()).expect("addr"));
    client.startup(StartupType::Clear).expect("Startup");

    let public = Public::from_tpm2b_bytes(&pub_tpm2b).expect("TPM2B_PUBLIC");
    let digest = Digest::try_from(digest.to_vec()).expect("digest");
    let signature = Signature::from_tpm_bytes(&sig).expect("TPMT_SIGNATURE");
    let handle = client
        .load_external(Sensitive::default(), public, Hierarchy::Null)
        .expect("LoadExternal pub.tpm2b")
        .object_handle;
    client
        .verify_signature(handle, digest.clone(), signature.clone())
        .expect("VerifySignature tools sig.tpmt");
    client.flush_context(handle).ok();

    let pub2 = Public::from_tpm_bytes(&pub_tpmt).expect("wrap");
    let handle2 = client
        .load_external(Sensitive::default(), pub2, Hierarchy::Null)
        .expect("LoadExternal wrapped pub.tpmt")
        .object_handle;
    client
        .verify_signature(handle2, digest, signature)
        .expect("VerifySignature via pub.tpmt");
    client.flush_context(handle2).ok();
}

#[test]
fn library_produce_tools_consume_pub_and_sig() {
    require_tpm2_tools();
    let dir = tempfile::tempdir().unwrap();
    let digest = sha256(DIGEST_MSG);
    std::fs::write(dir.path().join("digest.bin"), digest).unwrap();

    let swtpm = SwtpmInstance::start();
    let mut client = Context::with_tcti(SwtpmTcti::from_addr(&swtpm.command_addr()).expect("addr"));
    client.startup(StartupType::Clear).expect("Startup");
    let primary = client
        .create_primary(
            Hierarchy::Endorsement,
            SensitiveCreate::default(),
            PrimaryTemplate::IdevidEccNistP256
                .to_public()
                .expect("idev"),
            Data::default(),
            rust_tpm::PcrSelectionList::default(),
        )
        .expect("CreatePrimary ECC signing");
    let read = client
        .read_public(primary.object_handle)
        .expect("ReadPublic");
    let tpm2b = read.out_public.to_tpm2b_bytes();
    let tpmt = read.out_public.to_tpm_bytes();
    std::fs::write(dir.path().join("pub.tpm2b"), &tpm2b).unwrap();
    std::fs::write(dir.path().join("pub.tpmt"), &tpmt).unwrap();
    let hashed = client
        .hash(
            MaxBuffer::try_from(DIGEST_MSG.to_vec()).expect("buf"),
            HashingAlgorithm::Sha256,
            Hierarchy::Null,
        )
        .expect("Hash");
    let sig = client
        .sign(
            primary.object_handle,
            hashed.out_hash,
            SignatureScheme::Null,
            hashed.validation,
        )
        .expect("Sign");
    std::fs::write(dir.path().join("sig.tpmt"), sig.to_tpm_bytes()).unwrap();
    client.flush_context(primary.object_handle).ok();

    // Tools consume library `pub.tpmt` (TPMT_PUBLIC wire) via tpm2_print.
    let print_out = run_tools_capture(
        swtpm.command_port,
        "tpm2_print",
        &[
            "-t",
            "TPMT_PUBLIC",
            dir.path().join("pub.tpmt").to_str().unwrap(),
        ],
    );
    assert!(
        print_out.contains("type:") || print_out.contains("ecc") || print_out.contains("ECC"),
        "tpm2_print TPMT_PUBLIC failed to decode library pub.tpmt: {print_out}"
    );

    // Tools consume library `pub.tpm2b` via loadexternal + verifysignature.
    run_tools(swtpm.command_port, "tpm2_flushcontext", &["-t"]);
    run_tools(
        swtpm.command_port,
        "tpm2_loadexternal",
        &[
            "-C",
            "n",
            "-u",
            dir.path().join("pub.tpm2b").to_str().unwrap(),
            "-c",
            dir.path().join("ext.ctx").to_str().unwrap(),
        ],
    );
    run_tools(
        swtpm.command_port,
        "tpm2_verifysignature",
        &[
            "-c",
            dir.path().join("ext.ctx").to_str().unwrap(),
            "-d",
            dir.path().join("digest.bin").to_str().unwrap(),
            "-s",
            dir.path().join("sig.tpmt").to_str().unwrap(),
        ],
    );
}
