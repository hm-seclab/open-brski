#![no_main]

use libfuzzer_sys::fuzz_target;
use open_brski_fuzz::{split_chain, VENDOR_CA};
use pledge_lib::trust;
use std::sync::LazyLock;

static ANCHOR: LazyLock<x509_cert::Certificate> =
    LazyLock::new(|| trust::parse(VENDOR_CA).unwrap());

// The RustCrypto chain check the pledge runs on an x5c header from the network.
fuzz_target!(|data: &[u8]| {
    if let Ok(ee) = trust::verify_chain(&ANCHOR, &split_chain(data)) {
        let _ = trust::subject_serial_number(&ee);
        let _ = trust::public_key_der(&ee);
    }
});
