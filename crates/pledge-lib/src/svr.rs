use brski_prm_artifacts::{
    ietf_voucher::{artifact::VoucherArtifact, pki::X509, target::ValidityCtx},
    status::voucher::status::{ReasonContext, VoucherStatus},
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
    trust::verify_chain(&anchor, &chain).failing(Masa)?;

    // rfc8366bis: a pledge MUST ensure that its IDevID AKI matches the voucher's idevid-issuer.
    let own_issuer_hex = (|| -> anyhow::Result<String> {
        let own = trust::idevid_issuer(&trust::parse(&args.idevid_certificate)?)?;
        if let Some(issuer) = &voucher.details.idevid_issuer {
            anyhow::ensure!(
                *issuer == own,
                "Voucher idevid-issuer does not match the pledge's IDevID"
            );
        }
        // The comparison is done here; ValidityCtx only asks whether the pledge has the value.
        Ok(own.iter().map(|b| format!("{b:02x}")).collect())
    })()
    .failing(Voucher)?;
    voucher
        .verify(Some(ValidityCtx {
            serial: Some(&args.serial_number),
            nonce: args.nonce.as_deref(),
            idevid_isser_kid: Some(&own_issuer_hex),
        }))
        .failing(Voucher)?;
    // The pinned-domain-cert becomes the domain trust anchor; without it there is no domain.
    let pinned = voucher
        .details
        .pinned_domain_cert
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Voucher has no pinned-domain-cert"))
        .failing(Voucher)?;

    // BRSKI-PRM section 7.6: the registrar's signature proves that the registrar the agent talked
    // to holds the key of the domain the MASA pinned. Specified for JWS only.
    if is_jws {
        let registrar_cert = args
            .registrar_cert
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("No registrar certificate to check the voucher"))
            .failing(Registrar)?;
        let registrar = trust::verify_chain(
            &trust::parse(pinned).failing(Voucher)?,
            &[registrar_cert.as_ref().to_vec()],
        )
        .failing(Registrar)?;
        let registrar_key = trust::public_key_der(&registrar).failing(Registrar)?;
        RawSigned::<VoucherArtifact>::new(args.raw_issued_voucher)
            .into_verifyable_boxed(
                args.token_type
                    .signature_type()
                    .get_sv()
                    .failing(Registrar)?,
            )
            .verify(Some(BasicVeryingContext {
                pub_key: Some(registrar_key),
            }))
            .failing(Registrar)?;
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
