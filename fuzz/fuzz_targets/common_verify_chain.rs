#![no_main]

use common::pki;
use libfuzzer_sys::fuzz_target;
use open_brski_fuzz::{split_chain, REGISTRAR_CA, VENDOR_CA};
use openssl::x509::X509;
use std::sync::LazyLock;

static ANCHORS: LazyLock<Vec<X509>> = LazyLock::new(|| {
    [VENDOR_CA, REGISTRAR_CA]
        .iter()
        .map(|der| X509::from_der(der).unwrap())
        .collect()
});

// The OpenSSL chain check registrar and MASA run on certificates from the network.
fuzz_target!(|data: &[u8]| {
    if let Ok(ee) = pki::verify_chain(&ANCHORS, &split_chain(data)) {
        let _ = pki::subject_serial_number(&ee);
        let _ = pki::public_key_der(&ee);
    }
});
