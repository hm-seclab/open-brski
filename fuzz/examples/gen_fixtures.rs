//! Writes the fixed certificates (fixtures/) and a valid seed corpus per target (seeds/).
//! Run from fuzz/ with `cargo run --example gen_fixtures`; the result is committed.

use std::{fs, path::Path};

use brski_prm_artifacts::{
    ietf_voucher::{
        artifact::{VoucherArtifact, VoucherArtifactDetails},
        pki::X509,
        VoucherRequest,
    },
    token_type::VoucherTokenType,
};
use open_brski_fuzz::{join_chain, NONCE, SERIAL};
use pledge_lib::svr::{transform_svr, TransformSvrArgs};
use rcgen::{Certificate, KeyPair};
use signeable_payload::{
    header::HeaderSet, raw_signed::RawSigned, BasicSigningContext, SignatureType, Unsigned,
};

fn header(cert: &Certificate) -> HeaderSet {
    let mut header = HeaderSet::new();
    header.set_algorithm("ES256", true);
    header.set_x509_certificate_chain(&[cert.der().to_vec()], true);
    header
}

fn write(dir: &str, name: &str, data: &[u8]) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(name), data).unwrap();
}

fn main() {
    let c = example_certs::generate_certs();
    write("fixtures", "vendor_ca.der", c.vendor_ca.0.der());
    write("fixtures", "masa.der", c.vendor.0.der());
    write("fixtures", "registrar_ca.der", c.registrar_ca.0.der());
    write("fixtures", "registrar.der", c.registrar.0.der());
    write("fixtures", "pledge.der", c.pledge.0.der());

    let voucher = VoucherArtifact {
        details: VoucherArtifactDetails {
            serial_number: SERIAL.to_string(),
            pinned_domain_cert: Some(X509::try_from(c.registrar_ca.0.der().to_vec()).unwrap()),
            nonce: Some(NONCE.to_vec()),
            // So the seeds reach the pledge's idevid-issuer comparison.
            idevid_issuer: Some(
                pledge_lib::trust::idevid_issuer(
                    &pledge_lib::trust::parse(c.pledge.0.der()).unwrap(),
                )
                .unwrap(),
            ),
            ..Default::default()
        },
    };
    // Some fields are private, so no struct update syntax.
    let mut request = VoucherRequest::default();
    request.details.serial_number = SERIAL.to_string();
    request.details.nonce = Some(NONCE.to_vec());

    let sign = |format: SignatureType, key: &KeyPair| {
        Unsigned::new(voucher.clone(), header(&c.vendor.0))
            .into_signeable_boxed(format.get_sv().unwrap())
            .sign(key.serialize_der(), BasicSigningContext::new())
            .unwrap()
            .data()
    };
    let cose = sign(SignatureType::COSE, &c.vendor.1);
    // The registrar countersigns JWS vouchers before the pledge sees them.
    let jws = RawSigned::<VoucherArtifact>::new(sign(SignatureType::JWS, &c.vendor.1))
        .add_signature_boxed(
            header(&c.registrar.0),
            c.registrar.1.serialize_der(),
            SignatureType::JWS.get_sigadder().unwrap(),
            BasicSigningContext::new(),
        )
        .unwrap()
        .data();

    // Seeds that do not pass the real checks would only reach the first error path.
    for (token_type, raw) in [
        (VoucherTokenType::COSE, &cose),
        (VoucherTokenType::JWS, &jws),
    ] {
        transform_svr(TransformSvrArgs {
            raw_issued_voucher: raw.clone(),
            token_type,
            vendor_trust_anchor: X509::try_from(c.vendor_ca.0.der().to_vec()).unwrap(),
            serial_number: SERIAL.to_string(),
            nonce: Some(NONCE.to_vec()),
            registrar_cert: Some(X509::try_from(c.registrar.0.der().to_vec()).unwrap()),
            idevid_certificate: X509::try_from(c.pledge.0.der().to_vec()).unwrap(),
        })
        .unwrap();
    }

    write("seeds/verify_cose", "voucher", &cose);
    write("seeds/verify_jws", "voucher", &jws);
    write("seeds/transform_svr", "cose", &[&[0][..], &cose].concat());
    write("seeds/transform_svr", "jws", &[&[1][..], &jws].concat());

    write(
        "seeds/deserialize_json",
        "voucher",
        &serde_json::to_vec(&voucher).unwrap(),
    );
    write(
        "seeds/deserialize_json",
        "request",
        &serde_json::to_vec(&request).unwrap(),
    );
    let mut cbor = Vec::new();
    ciborium::into_writer(&voucher, &mut cbor).unwrap();
    write("seeds/deserialize_cbor", "voucher", &cbor);
    cbor.clear();
    ciborium::into_writer(&request, &mut cbor).unwrap();
    write("seeds/deserialize_cbor", "request", &cbor);

    let masa_chain = join_chain(&[c.vendor.0.der(), c.vendor_ca.0.der()]);
    let registrar_chain = join_chain(&[c.registrar.0.der(), c.registrar_ca.0.der()]);
    for target in ["pledge_verify_chain", "common_verify_chain"] {
        write(&format!("seeds/{target}"), "masa", &masa_chain);
        write(&format!("seeds/{target}"), "registrar", &registrar_chain);
    }
}
