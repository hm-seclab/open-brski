#![no_main]

use brski_prm_artifacts::ietf_voucher::artifact::VoucherArtifact;
use libfuzzer_sys::fuzz_target;
use open_brski_fuzz::MASA_SPKI;
use signeable_payload::{
    raw_signed::RawSigned, verifying_context::BasicVeryingContext, SignatureType,
};

// A JWS voucher (general JSON serialization) straight from the network, verified with the key
// from its own x5c header (None) and with a fixed key, the two ways pledge and registrar call it.
fuzz_target!(|data: &[u8]| {
    for ctx in [
        None,
        Some(BasicVeryingContext {
            pub_key: Some(MASA_SPKI.clone()),
        }),
    ] {
        let sv = SignatureType::JWS.get_sv::<VoucherArtifact>().unwrap();
        if let Ok(verified) = RawSigned::new(data.to_vec())
            .into_verifyable_boxed(sv)
            .verify(ctx)
        {
            let _ = verified.headers().x509_certificate_chain();
        }
    }
});
