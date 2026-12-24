use brski_prm_artifacts::{
    ietf_voucher::{artifact::VoucherArtifact, pki::X509, target::ValidityCtx},
    status::voucher::status::{ReasonContext, VoucherStatus},
    token_type::{PlainTokenType, VoucherTokenType},
};
use signeable_payload::{
    verifying_context::BasicVeryingContext, BasicSigningContext, RawSigned, Signed, Unsigned,
};
use tracing::{event, Level};
use x509_cert::der::{asn1::OctetString, Decode};

use crate::trust;

pub struct TransformSvrArgs {
    pub raw_issued_voucher: Vec<u8>,
    pub token_type: VoucherTokenType,
    /// The manufacturer's trust anchor for vouchers, installed on the pledge at production: the
    /// CA of the MASA certificate, or that certificate itself. Best a CA that issues nothing
    /// else; an IDevID (a certificate with subject serialNumber) is refused as signer anyway.
    pub vendor_trust_anchor: X509,
    /// The pledge's own serial number; the voucher must name it.
    pub serial_number: String,
    /// The nonce from the pledge's voucher request; the voucher must carry it. `None` only for
    /// pledges that accept nonceless vouchers, which can be replayed until they expire.
    pub nonce: Option<Vec<u8>>,
    /// The registrar certificate the agent gave the pledge in the PVR trigger. It must chain to
    /// the voucher's pinned-domain-cert. A JWS voucher needs it, and must carry a signature by a
    /// registrar certificate of that domain.
    pub registrar_cert: Option<X509>,
    /// The pledge's own IDevID certificate. A voucher with 'idevid-issuer' must name its
    /// AuthorityKeyIdentifier (rfc8366bis section 6.3).
    pub idevid_certificate: X509,
}

/// Why a voucher was rejected. The texts go into the vStatus, so they name only the failed check
/// and nothing an attacker could use; the cause is only logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoucherFailure {
    /// The pledge sent no voucher request, or its voucher was already accepted.
    NoRequest,
    /// The MASA signature or certificate does not verify against the manufacturer trust anchor.
    Masa,
    /// The voucher is not for this pledge, not for its current request, or expired.
    Voucher,
    /// The registrar countersignature does not verify against the pinned domain certificate.
    Registrar,
}

impl VoucherFailure {
    pub fn reason(self) -> &'static str {
        match self {
            Self::NoRequest => "No voucher request outstanding.",
            Self::Masa => "Failed to authenticate MASA signature.",
            Self::Voucher => "Voucher is not valid for this pledge.",
            Self::Registrar => "Failed to authenticate registrar signature.",
        }
    }

    pub fn details(self) -> &'static str {
        match self {
            Self::NoRequest => "no-request",
            Self::Masa => "masa-signature",
            Self::Voucher => "voucher-content",
            Self::Registrar => "registrar-signature",
        }
    }

    /// The failure vStatus (BRSKI-PRM section 7.6.2.1, Figure 33).
    pub fn status(self) -> VoucherStatus {
        VoucherStatus {
            version: 1,
            status: false,
            reason: Some(self.reason().to_string()),
            reason_context: ReasonContext {
                pvs_details: self.details().to_string(),
            },
        }
    }
}

/// The success vStatus (BRSKI-PRM section 7.6.2.1, Figure 32).
pub fn voucher_success_status() -> VoucherStatus {
    VoucherStatus {
        version: 1,
        status: true,
        reason: Some("Voucher successfully processed.".to_string()),
        reason_context: ReasonContext {
            pvs_details: "voucher-accepted".to_string(),
        },
    }
}

/// A rejected voucher: the check that failed and its cause.
#[derive(Debug)]
pub struct SvrError {
    pub failure: VoucherFailure,
    pub cause: anyhow::Error,
}

impl std::fmt::Display for SvrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.failure.reason(), self.cause)
    }
}

impl std::error::Error for SvrError {}

trait Failing<T> {
    fn failing(self, failure: VoucherFailure) -> Result<T, SvrError>;
}

impl<T, E: Into<anyhow::Error>> Failing<T> for Result<T, E> {
    fn failing(self, failure: VoucherFailure) -> Result<T, SvrError> {
        self.map_err(|e| SvrError {
            failure,
            cause: e.into(),
        })
    }
}

pub fn transform_svr(args: TransformSvrArgs) -> Result<VoucherArtifact, SvrError> {
    use VoucherFailure::{Masa, Registrar, Voucher};
    let issued_voucher: RawSigned<VoucherArtifact> =
        RawSigned::new(args.raw_issued_voucher.to_vec());
    let is_jws = matches!(
        args.token_type.signature_type(),
        signeable_payload::SignatureType::JWS
    );

    let verifier = args
        .token_type
        .signature_type()
        .get_sv::<VoucherArtifact>()
        .failing(Masa)?;

    let decoded = issued_voucher
        .into_verifyable_boxed(verifier)
        .verify(Default::default())
        .failing(Masa)?;

    let voucher = decoded.payload().clone();

    let chain = decoded
        .headers()
        .x509_certificate_chain()
        .ok_or_else(|| anyhow::anyhow!("Voucher carries no x5c certificate chain"))
        .failing(Masa)?;
    let anchor = trust::parse(&args.vendor_trust_anchor).failing(Masa)?;
    let idevid = trust::parse(&args.idevid_certificate).failing(Voucher)?;
    // The signer must be the MASA, not just any certificate of the manufacturer.
    let signer = trust::verify_chain(&anchor, &chain).failing(Masa)?;
    trust::check_masa_signer(&signer).failing(Masa)?;

    // rfc8366bis: a pledge MUST ensure that its IDevID AKI matches the voucher's idevid-issuer;
    // ValidityCtx compares the bytes.
    let own_issuer = trust::idevid_issuer(&idevid).failing(Voucher)?;
    // The value is the extnValue OCTET STRING; a MASA that sends only its contents (RFC 8995
    // left the format open, erratum 7263) names the same issuer.
    let contents = OctetString::from_der(&own_issuer).failing(Voucher)?;
    let own_issuer = match voucher.details.idevid_issuer.as_deref() {
        Some(sent) if sent == contents.as_bytes() => contents.as_bytes(),
        _ => &own_issuer,
    };
    voucher
        .verify(Some(ValidityCtx {
            serial: Some(&args.serial_number),
            nonce: args.nonce.as_deref(),
            idevid_issuer: Some(own_issuer),
        }))
        .failing(Voucher)?;
    // The pinned-domain-cert becomes the domain trust anchor; without it there is no domain.
    let pinned = voucher
        .details
        .pinned_domain_cert
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Voucher has no pinned-domain-cert"))
        .failing(Voucher)?;

    let domain = trust::parse(pinned).failing(Voucher)?;
    // BRSKI-PRM section 7.6, step 3: the registrar certificate from the trigger, which the
    // pledge put into its voucher request, belongs to the domain the MASA pinned.
    if let Some(shown) = &args.registrar_cert {
        trust::verify_chain(&domain, &[shown.as_ref().to_vec()]).failing(Registrar)?;
    }
    // Step 4, specified for JWS only.
    if is_jws {
        if args.registrar_cert.is_none() {
            return Err(anyhow::anyhow!(
                "No registrar certificate to check the voucher"
            ))
            .failing(Registrar);
        }
        // Step 4: a registrar of the pinned domain signed the voucher, which proves that the
        // registrar behind the agent holds a key of the domain the MASA pinned. In a domain
        // with several registrars it need not be the one from the trigger.
        let sv = || args.token_type.signature_type().get_sv::<VoucherArtifact>();
        let signed_by_registrar = |chain: &Vec<Vec<u8>>| -> anyhow::Result<()> {
            let signer = trust::verify_chain(&domain, chain)?;
            anyhow::ensure!(trust::is_registrar(&signer)?, "Signer is no registrar");
            RawSigned::<VoucherArtifact>::new(args.raw_issued_voucher.clone())
                .into_verifyable_boxed(sv()?)
                .verify(Some(BasicVeryingContext {
                    pub_key: Some(trust::public_key_der(&signer)?),
                }))?;
            Ok(())
        };
        let chains = jws_signer_chains(&args.raw_issued_voucher).failing(Registrar)?;
        if !chains
            .iter()
            .any(|chain| signed_by_registrar(chain).is_ok())
        {
            return Err(anyhow::anyhow!(
                "No signature by a registrar of the pinned domain"
            ))
            .failing(Registrar);
        }
    }
    Ok(voucher)
}

/// The x5c chains of the signatures of a General JWS JSON object (RFC 7515 section 7.2.1).
fn jws_signer_chains(raw: &[u8]) -> anyhow::Result<Vec<Vec<Vec<u8>>>> {
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine,
    };
    let jws: serde_json::Value = serde_json::from_slice(raw)?;
    let signatures = jws["signatures"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("Not a General JWS JSON object"))?;
    let mut chains = Vec::new();
    for signature in signatures {
        let protected = signature["protected"].as_str().unwrap_or_default();
        let protected: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(protected)?)?;
        let mut chain = Vec::new();
        for cert in protected["x5c"].as_array().into_iter().flatten() {
            chain.push(STANDARD.decode(cert.as_str().unwrap_or_default())?);
        }
        chains.push(chain);
    }
    Ok(chains)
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
