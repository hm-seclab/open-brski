#![no_main]

use brski_prm_artifacts::{ietf_voucher::pki::X509, token_type::VoucherTokenType};
use libfuzzer_sys::fuzz_target;
use open_brski_fuzz::{NONCE, PLEDGE, REGISTRAR, SERIAL, VENDOR_CA};
use pledge_lib::svr::{transform_svr, TransformSvrArgs};

// The pledge's whole voucher check. The first byte picks the format, so one corpus covers both.
fuzz_target!(|data: &[u8]| {
    let Some((format, raw)) = data.split_first() else {
        return;
    };
    let token_type = if format & 1 == 0 {
        VoucherTokenType::COSE
    } else {
        VoucherTokenType::JWS
    };
    let _ = transform_svr(TransformSvrArgs {
        raw_issued_voucher: raw.to_vec(),
        token_type,
        vendor_trust_anchor: X509::try_from(VENDOR_CA.to_vec()).unwrap(),
        serial_number: SERIAL.to_string(),
        nonce: Some(NONCE.to_vec()),
        registrar_cert: Some(X509::try_from(REGISTRAR.to_vec()).unwrap()),
        idevid_certificate: X509::try_from(PLEDGE.to_vec()).unwrap(),
    });
});
