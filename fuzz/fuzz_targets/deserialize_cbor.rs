#![no_main]

use brski_prm_artifacts::ietf_voucher::{artifact::VoucherArtifact, VoucherRequest};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // verify() only runs on signed vouchers, but its checks read every parsed field.
    if let Ok(voucher) = ciborium::from_reader::<VoucherArtifact, _>(data) {
        let _ = voucher.verify(None);
    }
    let _ = ciborium::from_reader::<VoucherRequest, _>(data);
});
