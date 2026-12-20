use std::cell::OnceCell;

use josekit::{jws::*, JoseError};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::{
    error::SigneableError,
    header::HeaderSet,
    signeable::{
        signer_verifyer::{SignatureAdder, SignerVerifyer, VerifyResult},
        signing_context::{BasicSigningContext, SigningContext},
        verifying_context::BasicVeryingContext,
    },
    signer_verifyer::MultipleSignerVerifyer,
};

use super::alg::match_algorithm;

#[derive(Clone, Copy, Debug)]
pub enum Mode {
    General,
    Compact,
    Flattened,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Signature {
    protected: String,
    signature: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct SignedJWS {
    payload: String,
    signatures: Vec<Signature>,
}

#[derive(Clone, Debug)]
pub struct JoseSignerVerifyer {
    mode: Mode,
}

impl Default for JoseSignerVerifyer {
    fn default() -> Self {
        JoseSignerVerifyer {
            mode: Mode::General,
        }
    }
}

impl JoseSignerVerifyer {
    pub fn new(mode: Mode) -> Self {
        JoseSignerVerifyer { mode }
    }

    fn get_jws_verifier(
        &self,
        der: impl AsRef<[u8]>,
        header: &JwsHeader,
    ) -> Result<Option<Box<dyn JwsVerifier>>, JoseError> {
        match header.algorithm() {
            Some("RS256") => Ok(Some(Box::new(RS256.verifier_from_der(der)?))),
            Some("RS384") => Ok(Some(Box::new(RS384.verifier_from_der(der)?))),
            Some("RS512") => Ok(Some(Box::new(RS512.verifier_from_der(der)?))),
            Some("ES256") => Ok(Some(Box::new(ES256.verifier_from_der(der)?))),
            Some("ES256K") => Ok(Some(Box::new(ES256K.verifier_from_der(der)?))),
            Some("ES384") => Ok(Some(Box::new(ES384.verifier_from_der(der)?))),
            Some("ES512") => Ok(Some(Box::new(ES512.verifier_from_der(der)?))),
            Some("EdDSA") => Ok(Some(Box::new(EdDSA.verifier_from_der(der)?))),
            _ => Ok(None),
        }
    }

    fn sign_general(
        &self,
        payload: impl AsRef<[u8]>,
        header: HeaderSet,
        key: impl AsRef<[u8]>,
        ctx: BasicSigningContext,
    ) -> Result<Vec<u8>, SigneableError> {
        let signer = match_algorithm(ctx.get_algorithm()).signer_from_der(key)?;

        // Only the protected header goes into the JWS, as in the examples of jws-voucher
        // (section 8) and BRSKI-PRM (Appendix A). Unprotected claims, such as the media type the
        // artifacts set as cty, describe the HTTP transport and stay in the HeaderSet.
        let mut protected = HeaderSet::new();
        for (key, value) in header.claims_set(true) {
            protected.set_claim(key, Some(value.clone()), true)?;
        }
        let header_set: josekit::jws::JwsHeaderSet = protected.into();

        let serialized_jws =
            josekit::jws::serialize_general_json(payload.as_ref(), &[(&header_set, &signer)])?;

        let serialized = serialized_jws.into_bytes();

        Ok(serialized)
    }

    fn verify_general(
        &self,
        data: impl AsRef<[u8]>,
        ctx: Option<BasicVeryingContext>,
    ) -> Result<(Vec<u8>, JwsHeader), SigneableError> {
        check_general_json(data.as_ref())?;

        let mut jws_context = josekit::jws::JwsContext::new();

        jws_context.add_acceptable_critical("created-on");

        let cell: OnceCell<Box<dyn josekit::jws::JwsVerifier>> = OnceCell::new();
        let trusted_key = ctx.and_then(|ctx| ctx.pub_key);

        let (data, header) = jws_context.deserialize_json_with_selector(data, |header| {
            // A key from the caller's trust store always wins over the x5c header, which is
            // attacker-controlled. Without one, the caller must validate the returned x5c chain.
            if let Some(ref pub_key) = trusted_key {
                // A voucher can carry several signatures (MASA and registrar). Skip those whose
                // x5c names a different key, so the caller's key is checked against its own.
                if let Some(leaf) = header
                    .x509_certificate_chain()
                    .and_then(|c| c.first().cloned())
                {
                    let leaf_key = openssl::x509::X509::from_der(&leaf)
                        .and_then(|c| c.public_key())
                        .and_then(|k| k.public_key_to_der())
                        .map_err(|_| {
                            josekit::JoseError::InvalidJwsFormat(anyhow::anyhow!(
                                "Could not parse x509 certificate in header"
                            ))
                        })?;
                    if leaf_key != *pub_key {
                        return Ok(None);
                    }
                }
                let verifier = self.get_jws_verifier(pub_key, header)?.ok_or(
                    josekit::JoseError::InvalidJwsFormat(anyhow::anyhow!("Unsupported algorithm")),
                )?;
                return Ok(Some(cell.get_or_init(|| verifier).as_ref()));
            }

            let cert_chain_raw =
                header
                    .x509_certificate_chain()
                    .ok_or(josekit::JoseError::InvalidJwsFormat(anyhow::anyhow!(
                        "Could not get x509 certificate chain"
                    )))?;
            // x5c is attacker-controlled and may be an empty array.
            let cert_chain_first =
                cert_chain_raw
                    .first()
                    .ok_or(josekit::JoseError::InvalidJwsFormat(anyhow::anyhow!(
                        "Empty x509 certificate chain"
                    )))?;
            let cert_chain_end = openssl::x509::X509::from_der(cert_chain_first).map_err(|_| {
                josekit::JoseError::InvalidJwsFormat(anyhow::anyhow!(
                    "Could not parse x509 end of certificate chain"
                ))
            })?;
            let pub_key = cert_chain_end
                .public_key()
                .map_err(|_| {
                    josekit::JoseError::InvalidJwsFormat(anyhow::anyhow!(
                        "Could not get public key from certificate"
                    ))
                })?
                .public_key_to_der()
                .map_err(|_| {
                    josekit::JoseError::InvalidJwsFormat(anyhow::anyhow!(
                        "Could not serialize public key to DER"
                    ))
                })?;

            let verifier = self.get_jws_verifier(&pub_key, header)?.ok_or(
                josekit::JoseError::InvalidJwsFormat(anyhow::anyhow!("Could not get verifier")),
            )?;

            Ok(Some(cell.get_or_init(|| verifier).as_ref()))
        })?;

        Ok((data, header))
    }
}

/// A voucher carries two signatures, the MASA's and the registrar's.
const MAX_SIGNATURES: usize = 4;

/// Checks of the outer structure that josekit does not make.
///
/// Only protected headers are accepted. BRSKI artifacts carry nothing else, and josekit hands
/// out the protected and the per-signature unprotected header as one, so that a claim like
/// kid, typ or x5c could come from outside the signature without the caller seeing it.
fn check_general_json(data: &[u8]) -> Result<(), JoseError> {
    let malformed = |reason: &'static str| JoseError::InvalidJwsFormat(anyhow::anyhow!(reason));
    let jws: serde_json::Value =
        serde_json::from_slice(data).map_err(|_| malformed("Not a JWS in JSON syntax"))?;
    if jws.get("header").is_some() {
        return Err(malformed("Unprotected header"));
    }
    let signatures = jws
        .get("signatures")
        .and_then(|s| s.as_array())
        .ok_or_else(|| malformed("Not a JWS in general JSON syntax"))?;
    if signatures.len() > MAX_SIGNATURES {
        return Err(malformed("Too many signatures"));
    }
    for signature in signatures {
        if signature.get("header").is_some() {
            return Err(malformed("Unprotected header"));
        }
        let x5c = signature
            .get("protected")
            .and_then(|p| p.as_str())
            .and_then(|p| {
                let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
                base64::Engine::decode(&engine, p).ok()
            })
            .and_then(|p| serde_json::from_slice::<serde_json::Value>(&p).ok())
            .and_then(|p| p.get("x5c")?.as_array().map(Vec::len));
        if x5c.is_some_and(|n| n > crate::header::MAX_CERTIFICATES) {
            return Err(malformed("Too many certificates"));
        }
    }
    Ok(())
}

impl<T: Serialize + DeserializeOwned> SignerVerifyer<T> for JoseSignerVerifyer {
    fn sign(
        &self,
        payload: T,
        header: crate::header::HeaderSet,
        privkey: &[u8],
        ctx: crate::signeable::signing_context::BasicSigningContext,
    ) -> Result<Vec<u8>, crate::error::SigneableError> {
        let serialized = serde_json::to_string(&payload).map_err(|_| {
            josekit::JoseError::InvalidJson(anyhow::anyhow!("Could not serialize JWS"))
        })?;

        match self.mode {
            Mode::General => self.sign_general(serialized, header, privkey, ctx),
            _ => Err(JoseError::InvalidJwsFormat(anyhow::anyhow!(
                "Only General mode is supported for signing"
            ))
            .into()),
        }
    }

    fn verify(
        &self,
        signed_data: &[u8],
        ctx: Option<BasicVeryingContext>,
    ) -> Result<VerifyResult<T>, crate::error::SigneableError> {
        let (verified, header) = match self.mode {
            Mode::General => self.verify_general(signed_data, ctx),
            _ => Err(JoseError::InvalidJwsFormat(anyhow::anyhow!(
                "Only General mode is supported for verifying"
            ))
            .into()),
        }?;

        let deserialized: T = serde_json::from_slice(verified.as_slice()).map_err(|_| {
            josekit::JoseError::InvalidJson(anyhow::anyhow!("Could not deserialize JWS"))
        })?;
        Ok(VerifyResult {
            payload: deserialized,
            headers: header.into(),
        })
    }
}

impl SignatureAdder for JoseSignerVerifyer {
    fn add_signature(
        &self,
        signed_data: &[u8],
        header: HeaderSet,
        privkey: &[u8],
        ctx: BasicSigningContext,
    ) -> Result<Vec<u8>, SigneableError> {
        if !matches!(self.mode, Mode::General) {
            return Err(JoseError::InvalidJwsFormat(anyhow::anyhow!(
                "Only General mode is supported for adding signatures"
            ))
            .into());
        }

        let mut deserialized_jws: SignedJWS =
            serde_json::from_slice(signed_data).map_err(|_| {
                josekit::JoseError::InvalidJson(anyhow::anyhow!(
                    "Could not deserialize JWS from General Syntax"
                ))
            })?;

        // The JWS carries the payload base64url encoded; sign the payload itself, or the new
        // signature covers a doubly encoded payload and never verifies.
        let payload = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            &deserialized_jws.payload,
        )
        .map_err(|_| {
            josekit::JoseError::InvalidJwsFormat(anyhow::anyhow!("JWS payload is not base64url"))
        })?;

        let dummy = self.sign_general(payload, header, privkey, ctx)?;

        let deserialized_dummy: SignedJWS =
            serde_json::from_slice(dummy.as_slice()).map_err(|_| {
                josekit::JoseError::InvalidJson(anyhow::anyhow!("Could not deserialize JWS"))
            })?;

        deserialized_jws
            .signatures
            .push(deserialized_dummy.signatures[0].clone());

        let serialized_dummy = serde_json::to_string(&deserialized_jws).map_err(|_| {
            josekit::JoseError::InvalidJson(anyhow::anyhow!("Could not serialize JWS"))
        })?;

        Ok(serialized_dummy.into_bytes())
    }
}

impl<T: Serialize + DeserializeOwned> MultipleSignerVerifyer<T> for JoseSignerVerifyer {}
