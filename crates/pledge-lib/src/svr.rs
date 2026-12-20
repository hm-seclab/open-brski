use brski_prm_artifacts::{
    ietf_voucher::{artifact::VoucherArtifact, pki::X509, target::ValidityCtx},
    status::voucher::status::VoucherStatus,
    token_type::{PlainTokenType, VoucherTokenType},
};
use signeable_payload::{
    verifying_context::BasicVeryingContext, BasicSigningContext, RawSigned, Signed, Unsigned,
};
use tracing::{event, Level};

use crate::trust;

pub struct TransformSvrArgs {
    pub raw_issued_voucher: Vec<u8>,
    pub token_type: VoucherTokenType,
    /// The manufacturer's CA, installed on the pledge at production. Only vouchers signed by a
    /// MASA certificate from this CA are accepted.
    pub vendor_trust_anchor: X509,
    /// The pledge's own serial number; the voucher must name it.
    pub serial_number: String,
    /// The nonce from the pledge's voucher request; the voucher must carry it. `None` only for
    /// pledges that accept nonceless vouchers, which can be replayed until they expire.
    pub nonce: Option<Vec<u8>>,
    /// The registrar certificate the agent gave the pledge in the PVR trigger. A JWS voucher must
    /// carry a signature by it, and it must chain to the voucher's pinned-domain-cert.
    pub registrar_cert: Option<X509>,
}

pub fn transform_svr(args: TransformSvrArgs) -> anyhow::Result<VoucherArtifact> {
    let issued_voucher: RawSigned<VoucherArtifact> =
        RawSigned::new(args.raw_issued_voucher.to_vec());
    let is_jws = matches!(
        args.token_type.signature_type(),
        signeable_payload::SignatureType::JWS
    );

    let verifier = args
        .token_type
        .signature_type()
        .get_sv::<VoucherArtifact>()?;

    let decoded = issued_voucher
        .into_verifyable_boxed(verifier)
        .verify(Default::default())?;

    let voucher = decoded.payload().clone();

    let chain = decoded
        .headers()
        .x509_certificate_chain()
        .ok_or_else(|| anyhow::anyhow!("Voucher carries no x5c certificate chain"))?;
    let anchor = trust::parse(&args.vendor_trust_anchor)?;
    trust::verify_chain(&anchor, &chain)?;

    voucher.verify(Some(ValidityCtx {
        serial: Some(&args.serial_number),
        nonce: args.nonce.as_deref(),
        idevid_isser_kid: None,
    }))?;

    // BRSKI-PRM section 7.6: the registrar's signature proves that the registrar the agent talked
    // to holds the key of the domain the MASA pinned. Specified for JWS only.
    if is_jws {
        let pinned = voucher
            .details
            .pinned_domain_cert
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Voucher has no pinned-domain-cert"))?;
        let registrar_cert = args
            .registrar_cert
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("No registrar certificate to check the voucher"))?;
        let registrar =
            trust::verify_chain(&trust::parse(pinned)?, &[registrar_cert.as_ref().to_vec()])?;
        let registrar_key = trust::public_key_der(&registrar)?;
        RawSigned::<VoucherArtifact>::new(args.raw_issued_voucher)
            .into_verifyable_boxed(args.token_type.signature_type().get_sv()?)
            .verify(Some(BasicVeryingContext {
                pub_key: Some(registrar_key),
            }))
            .map_err(|e| anyhow::anyhow!("Voucher lacks a valid registrar signature: {e}"))?;
    }
    Ok(voucher)
}

pub struct TransformVoucherStatusArgs {
    pub status: VoucherStatus,
    pub pledge_idevid_chain: Vec<X509>,
    pub pledge_idevid_key: Vec<u8>,
    pub requested_token_type: PlainTokenType,
}

pub fn transform_voucher_status(
    args: TransformVoucherStatusArgs,
) -> anyhow::Result<Signed<VoucherStatus>> {
    let response = brski_prm_artifacts::status::voucher::response::VoucherStatusResponse::new(
        args.status,
        args.pledge_idevid_chain,
        args.requested_token_type.clone(),
    );

    let raw_signed: Unsigned<VoucherStatus> = response.try_into()?;

    let signer = args
        .requested_token_type
        .signature_type()
        .get_sv::<VoucherStatus>()?;

    let signing_ctx = BasicSigningContext::new();

    event!(Level::INFO, "Encoding voucher response");
    let encoded = raw_signed
        .into_signeable_boxed(signer)
        .sign(args.pledge_idevid_key, signing_ctx)?;
    Ok(encoded)
}
