#![no_main]

use brski_prm_artifacts::ietf_voucher::{artifact::VoucherArtifact, VoucherRequest};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // verify() only runs on signed vouchers, but its checks read every parsed field.
    if let Ok(voucher) = serde_json::from_slice::<VoucherArtifact>(data) {
        let _ = voucher.verify(None);
    }
    let _ = serde_json::from_slice::<VoucherRequest>(data);
});
