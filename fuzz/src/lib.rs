//! Fixed trust anchors and helpers shared by the fuzz targets.
//!
//! The certificates are committed DER files rather than generated per run, so a crash input
//! reproduces in a fresh process. `cargo run --example gen_fixtures` rewrites them and the seeds.
//! The certificates are valid for one year; OpenSSL checks that, so regenerate them when they
//! expire, or the `common_verify_chain` seeds stop reaching the success path.

use std::sync::LazyLock;

pub const SERIAL: &str = "00-D0-E5-F2-00-02";
pub const NONCE: &[u8] = b"fuzz-request-nonce";

/// The CA of the MASA certificate, the pledge's trust anchor for vouchers.
pub const MASA_CA: &[u8] = include_bytes!("../fixtures/masa_ca.der");
pub const MASA: &[u8] = include_bytes!("../fixtures/masa.der");
pub const REGISTRAR_CA: &[u8] = include_bytes!("../fixtures/registrar_ca.der");
pub const REGISTRAR: &[u8] = include_bytes!("../fixtures/registrar.der");
/// The pledge's IDevID, whose AuthorityKeyIdentifier a voucher's idevid-issuer must match.
pub const PLEDGE: &[u8] = include_bytes!("../fixtures/pledge.der");

/// The MASA's P-256 key as DER SubjectPublicKeyInfo, the form the verifiers take.
pub static MASA_SPKI: LazyLock<Vec<u8>> = LazyLock::new(|| {
    pledge_lib::trust::public_key_der(&pledge_lib::trust::parse(MASA).unwrap()).unwrap()
});

/// Splits fuzz input into a certificate chain: each entry is a big-endian u16 length followed by
/// that many bytes; a short last entry takes what is left. Keeps seeds easy to write by hand.
pub fn split_chain(mut data: &[u8]) -> Vec<Vec<u8>> {
    let mut chain = Vec::new();
    while let [hi, lo, rest @ ..] = data {
        let len = usize::from(u16::from_be_bytes([*hi, *lo])).min(rest.len());
        let (cert, tail) = rest.split_at(len);
        chain.push(cert.to_vec());
        data = tail;
    }
    chain
}

/// The inverse of [`split_chain`], for writing seeds.
pub fn join_chain(chain: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for cert in chain {
        let len = u16::try_from(cert.len()).expect("certificate over 64 KiB");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(cert);
    }
    out
}
