// use crate::{
//     signeable::{BasicSigneable, Signeable},
//     signing_context::SigningContext,
//     verifying_context,
// };
use anyhow::anyhow;
use coset::{iana, CborSerializable, CoseError, TaggedCborSerializable};
use ring::signature::EcdsaVerificationAlgorithm;
// use josekit::{jwk::Jwk, jws::*, JoseError};
use serde::{de::DeserializeOwned, Serialize};
use std::fmt::Debug;
use x509_cert::der::{Decode, Encode};

use crate::{
    error::CoseErrorWrapper,
    header::{HeaderSet, MAX_CERTIFICATES},
    signeable::{
        signer_verifyer::{SignerVerifyer, VerifyResult},
        signing_context::SigningContext,
        verifying_context::VerifyingContext,
    },
    signer_verifyer::{MultipleSignerVerifyer, SignatureAdder},
};

use super::{
    alg::{match_algorithm, match_cose_algorithm_to_ring},
    header::{X5BAG, X5CHAIN},
};

#[derive(Debug, Clone, Default)]
pub struct CoseSignerVerifyer {}

impl CoseSignerVerifyer {
    pub fn new() -> Self {
        CoseSignerVerifyer {}
    }
}

impl<T: Serialize + DeserializeOwned> SignerVerifyer<T> for CoseSignerVerifyer {
    fn sign(
        &self,
        payload: T,
        header: crate::header::HeaderSet,
        privkey: &[u8],
        ctx: crate::signeable::signing_context::BasicSigningContext,
    ) -> Result<Vec<u8>, crate::error::SigneableError> {
        let mut buf = Vec::new();
        ciborium::into_writer(&payload, &mut buf)
            .map_err(|_| CoseErrorWrapper(CoseError::EncodeFailed))?;

        let (unprotected, protected): (coset::Header, coset::Header) = header.into();

        let aad = b"";

        let rng = ring::rand::SystemRandom::new();
        let key = ring::signature::EcdsaKeyPair::from_pkcs8(
            match_algorithm(ctx.get_algorithm()),
            privkey,
            &rng,
        )
        .map_err(|e| anyhow!("Failed to create key pair, reason: {}", e))?;

        let sign1 = coset::CoseSign1Builder::new()
            .protected(protected)
            .unprotected(unprotected)
            .payload(buf)
            .create_signature(aad, |pts| {
                let signature = key.sign(&rng, pts).unwrap();

                signature.as_ref().to_vec()
            })
            .build();

        // Tagged as in all examples of draft-ietf-anima-constrained-voucher-32 (18 = COSE_Sign1).
        let sign1_data = sign1
            .to_tagged_vec()
            .map_err(|_e| CoseErrorWrapper(CoseError::EncodeFailed))?;

        Ok(sign1_data)
    }

    fn verify(
        &self,
        signed_data: &[u8],
        ctx: Option<crate::signeable::verifying_context::BasicVeryingContext>,
    ) -> Result<crate::signeable::signer_verifyer::VerifyResult<T>, crate::error::SigneableError>
    {
        let aad = b"";

        let sign1 = parse_sign1(signed_data)?;

        // RFC 9052 section 3.1: alg is authenticated where that is possible, so it is read
        // from the protected bucket only. What is outside the signature anyone can change.
        let algorithm: &EcdsaVerificationAlgorithm = match sign1.protected.header.alg.clone() {
            Some(alg) => match_cose_algorithm_to_ring(alg)
                .ok_or_else(|| verify_err("Unsupported algorithm"))?,
            None => return Err(verify_err("No protected algorithm")),
        };
        // RFC 9052 section 3.1: a critical header parameter that is not understood fails the
        // object. Understood are those that into_header_set reads.
        let understood = |label: &coset::RegisteredLabelWithPrivate<iana::HeaderParameter>| {
            use iana::HeaderParameter::{Alg, ContentType, Kid, X5Bag, X5Chain};
            matches!(
                label,
                coset::RegisteredLabelWithPrivate::Assigned(
                    Alg | ContentType | Kid | X5Bag | X5Chain
                )
            )
        };
        if !sign1.protected.header.crit.iter().all(understood) {
            return Err(verify_err("Unsupported critical header parameter"));
        }

        let s = sign1.clone();
        let mut header_set: HeaderSet = (s.unprotected, s.protected.header).into();
        // The certificate headers need no key to fill, and every certificate in them costs
        // parsing, and in a bag a signature check.
        let certificates = |certs: Option<Vec<Vec<u8>>>| certs.map_or(0, |certs| certs.len());
        if certificates(header_set.x509_certificate_chain()) > MAX_CERTIFICATES
            || certificates(header_set.x509_certificate_bag()) > MAX_CERTIFICATES
        {
            return Err(verify_err("Too many certificates"));
        }

        let verifies = |pubkey: &[u8]| {
            sign1
                .verify_signature(aad, |sig, pts| {
                    ring::signature::UnparsedPublicKey::new(algorithm, pubkey).verify(pts, sig)
                })
                .is_ok()
        };

        // A key from the caller's trust store always wins over the certificate headers, which are
        // attacker-controlled. Without one, the caller must validate the returned x5c chain.
        if let Some(key) = ctx.and_then(|ctx| ctx.get_public_key()) {
            if !verifies(&public_key_from_spki(&key)?) {
                return Err(verify_err("Signature does not verify"));
            }
        } else if let Some(x5c) = header_set.x509_certificate_chain() {
            // RFC 9360: x5chain starts with the end-entity certificate.
            let chain_end = x5c
                .first()
                .ok_or_else(|| verify_err("Empty x5chain header"))?;
            if !verifies(&public_key_from_cert(chain_end)?) {
                return Err(verify_err("Signature does not verify"));
            }
        } else if let Some(bag) = header_set.x509_certificate_bag() {
            // RFC 9360: x5bag is unordered and may hold unrelated certificates (cBRSKI puts the
            // pledge's chain next to the registrar's into the RVR bag). The signer is the
            // certificate whose key verifies the signature; the chain from it is returned as x5c,
            // in the bucket the bag came in, so callers validate it like an x5chain.
            let signer = bag
                .iter()
                .position(|cert| public_key_from_cert(cert).is_ok_and(|key| verifies(&key)))
                .ok_or_else(|| verify_err("No certificate in x5bag verifies the signature"))?;
            let protected = header_set.claims_set(true).contains_key("x5bag");
            header_set.set_x509_certificate_chain(&chain_from_bag(signer, &bag), protected);
        } else {
            return Err(verify_err(
                "No key given and no x5chain or x5bag header present",
            ));
        }

        let payload = sign1.payload.ok_or_else(|| verify_err("Missing payload"))?;
        let data: T = ciborium::from_reader(&payload[..])
            .map_err(|_| verify_err("Can not decode payload"))?;

        Ok(VerifyResult {
            payload: data,
            headers: header_set,
        })
    }
}

/// COSE_Sign1 with or without tag 18 (RFC 9052 section 2). Untagged input is accepted because
/// the media type already says what the object is.
fn parse_sign1(data: &[u8]) -> Result<coset::CoseSign1, crate::error::SigneableError> {
    let sign1 = if data.first() == Some(&0xd2) {
        coset::CoseSign1::from_tagged_slice(data)
    } else {
        coset::CoseSign1::from_slice(data)
    };
    Ok(sign1.map_err(CoseErrorWrapper)?)
}

fn verify_err(msg: &str) -> crate::error::SigneableError {
    crate::error::SigneableError::VerifyingError(msg.to_string())
}

fn public_key_from_spki(spki_der: &[u8]) -> Result<Vec<u8>, crate::error::SigneableError> {
    let spki = x509_cert::spki::SubjectPublicKeyInfoOwned::from_der(spki_der)
        .map_err(|_| verify_err("Can not parse public key"))?;
    spki.subject_public_key
        .as_bytes()
        .map(<[u8]>::to_vec)
        .ok_or_else(|| verify_err("Malformed public key"))
}

fn public_key_from_cert(der: &[u8]) -> Result<Vec<u8>, crate::error::SigneableError> {
    let cert = x509_cert::Certificate::from_der(der)
        .map_err(|_| verify_err("Can not parse certificate"))?;
    let spki = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| verify_err("Can not encode public key"))?;
    public_key_from_spki(&spki)
}

/// The candidate path from `bag[signer]` upwards: each next certificate is one whose subject is
/// the issuer of the previous one. Ends at a self-signed certificate or when the bag has no
/// issuer. Certificates off the path are left out; trust is still up to the caller.
fn chain_from_bag(signer: usize, bag: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let parsed: Vec<Option<x509_cert::Certificate>> = bag
        .iter()
        .map(|der| x509_cert::Certificate::from_der(der).ok())
        .collect();
    let mut path = vec![signer];
    let mut used = vec![false; bag.len()];
    used[signer] = true;
    let mut current = signer;
    while let Some(cert) = &parsed[current] {
        let tbs = cert.tbs_certificate();
        if tbs.issuer() == tbs.subject() {
            break;
        }
        let next = parsed.iter().enumerate().position(|(i, c)| {
            !used[i]
                && c.as_ref()
                    .is_some_and(|c| c.tbs_certificate().subject() == tbs.issuer())
        });
        match next {
            Some(next) => {
                path.push(next);
                used[next] = true;
                current = next;
            }
            None => break,
        }
    }
    path.into_iter().map(|i| bag[i].clone()).collect()
}

/// draft-ietf-anima-constrained-voucher-32 section 6.8: before forwarding a COSE voucher to the
/// pledge, the registrar removes x5bag and x5chain from the unprotected header. They are not
/// covered by the signature, so the voucher stays valid. Returns the tagged COSE_Sign1.
pub fn strip_unprotected_certificates(
    signed_data: &[u8],
) -> Result<Vec<u8>, crate::error::SigneableError> {
    let mut sign1 = parse_sign1(signed_data)?;
    sign1.unprotected.rest.retain(
        |(label, _)| !matches!(label, coset::Label::Int(l) if *l == X5BAG || *l == X5CHAIN),
    );
    Ok(sign1.to_tagged_vec().map_err(CoseErrorWrapper)?)
}

impl SignatureAdder for CoseSignerVerifyer {
    fn add_signature(
        &self,
        signed_data: &[u8],
        _header: crate::header::HeaderSet,
        _privkey: &[u8],
        _ctx: crate::BasicSigningContext,
    ) -> Result<Vec<u8>, crate::error::SigneableError> {
        // BRSKI-PRM specifies the registrar-countersigned voucher only as JWS General
        // Serialization. Returning the input unchanged would look like success.
        let _ = signed_data;
        Err(crate::error::SigneableError::GeneralError(anyhow::anyhow!(
            "Adding a signature is not specified for COSE vouchers"
        )))
    }
}

impl<T: Serialize + DeserializeOwned> MultipleSignerVerifyer<T> for CoseSignerVerifyer {}

#[cfg(test)]
mod tests {
    use ring::signature::KeyPair;

    use super::*;

    #[test]
    fn test_basic_coset_functionality() {
        let rng = ring::rand::SystemRandom::new();

        let certs = example_certs::generate_certs();
        let (_cert, key) = certs.pledge;

        let key = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            key.serialize_der().as_ref(),
            &rng,
        )
        .unwrap();

        let protected = coset::HeaderBuilder::new().build();

        let unprotected = coset::HeaderBuilder::new().build();

        let payload = "Hello, world!".to_string().bytes().collect::<Vec<u8>>();

        let aad = b"";

        let sign1 = coset::CoseSign1Builder::new()
            .protected(protected)
            .unprotected(unprotected)
            .payload(payload)
            .create_signature(aad, |pts| {
                let signature = key.sign(&rng, pts).unwrap();

                signature.as_ref().to_vec()
            })
            .build();

        let result: Result<(), ring::error::Unspecified> =
            sign1.verify_signature(aad, |sig, pts| {
                let public_key = ring::signature::UnparsedPublicKey::new(
                    &ring::signature::ECDSA_P256_SHA256_ASN1,
                    key.public_key().as_ref(),
                );

                public_key.verify(pts, sig).unwrap();
                Ok(())
            });

        assert!(result.is_ok());
    }

    #[test]
    fn it_signs_and_verifies() {
        let signer = CoseSignerVerifyer::new();
        let payload = "Hello, world!".to_string();
        let mut header = HeaderSet::new();

        let certs = example_certs::generate_certs();
        let (cert, key) = certs.pledge;

        header.set_algorithm("ES256", true);
        header.set_x509_certificate_chain(&[cert.der()], false);

        let privkey = key.serialize_der();
        let ctx = crate::signeable::signing_context::BasicSigningContext::new();

        let signed_data = signer.sign(payload, header, &privkey, ctx).unwrap();

        let result: String = signer.verify(&signed_data, None).unwrap().payload;

        assert_eq!(result, "Hello, world!");
    }
    /// cBRSKI RVR layout (draft-ietf-anima-constrained-voucher-32 section 9.2.1): alg
    /// protected, an unordered x5bag unprotected with the signer's chain and unrelated
    /// certificates. The signer is found by its key and its chain comes back as x5c.
    #[test]
    fn x5bag_signer_is_found_and_chain_ordered() {
        let certs = example_certs::generate_certs();
        let (registrar, key) = &certs.registrar;
        let ca = certs.registrar_ca.0.der().to_vec();
        let pledge = certs.pledge.0.der().to_vec();
        let mut header = HeaderSet::new();
        header.set_algorithm("ES256", true);
        header.set_x509_certificate_bag(
            &[pledge.clone(), ca.clone(), registrar.der().to_vec()],
            false,
        );

        let signed = SignerVerifyer::<String>::sign(
            &CoseSignerVerifyer::new(),
            "rvr".to_string(),
            header,
            &key.serialize_der(),
            crate::signeable::signing_context::BasicSigningContext::new(),
        )
        .unwrap();
        assert_eq!(signed[0], 0xd2, "tagged COSE_Sign1");

        let verified: VerifyResult<String> =
            CoseSignerVerifyer::new().verify(&signed, None).unwrap();
        assert_eq!(verified.payload, "rvr");
        assert_eq!(
            verified.headers.x509_certificate_chain(),
            Some(vec![registrar.der().to_vec(), ca])
        );

        // Red check: without the signer in the bag nothing verifies.
        let mut header = HeaderSet::new();
        header.set_algorithm("ES256", true);
        header.set_x509_certificate_bag(&[pledge], false);
        let signed = SignerVerifyer::<String>::sign(
            &CoseSignerVerifyer::new(),
            "rvr".to_string(),
            header,
            &key.serialize_der(),
            crate::signeable::signing_context::BasicSigningContext::new(),
        )
        .unwrap();
        assert!(
            SignerVerifyer::<String>::verify(&CoseSignerVerifyer::new(), &signed, None).is_err()
        );
    }

    fn signed_with(header: HeaderSet, key: &rcgen::KeyPair) -> Vec<u8> {
        SignerVerifyer::<String>::sign(
            &CoseSignerVerifyer::new(),
            "payload".to_string(),
            header,
            &key.serialize_der(),
            crate::signeable::signing_context::BasicSigningContext::new(),
        )
        .unwrap()
    }

    fn verify(signed: &[u8]) -> Result<VerifyResult<String>, crate::error::SigneableError> {
        CoseSignerVerifyer::new().verify(signed, None)
    }

    #[test]
    fn rejects_unprotected_algorithm_unknown_crit_and_too_many_certificates() {
        let certs = example_certs::generate_certs();
        let (cert, key) = &certs.pledge;
        let header = |alg_protected: bool, certificates: usize, bag: bool| {
            let mut header = HeaderSet::new();
            header.set_algorithm("ES256", alg_protected);
            let certificates = vec![cert.der().to_vec(); certificates];
            if bag {
                header.set_x509_certificate_bag(&certificates, false);
            } else {
                header.set_x509_certificate_chain(&certificates, false);
            }
            header
        };
        let good = signed_with(header(true, MAX_CERTIFICATES, false), key);
        verify(&good).unwrap();
        verify(&signed_with(header(true, MAX_CERTIFICATES, true), key)).unwrap();

        assert!(verify(&signed_with(header(false, 1, false), key)).is_err());
        let too_many = MAX_CERTIFICATES + 1;
        assert!(verify(&signed_with(header(true, too_many, false), key)).is_err());
        assert!(verify(&signed_with(header(true, too_many, true), key)).is_err());

        // A critical header parameter nobody here knows, signed like the rest.
        let mut sign1 = coset::CoseSign1::from_tagged_slice(&good).unwrap();
        let mut protected = sign1.protected.header.clone();
        protected
            .crit
            .push(coset::RegisteredLabelWithPrivate::PrivateUse(-70000));
        let key = ring::signature::EcdsaKeyPair::from_pkcs8(
            match_algorithm(crate::algorithm::Algorithm::ES256),
            &key.serialize_der(),
            &ring::rand::SystemRandom::new(),
        )
        .unwrap();
        sign1 = coset::CoseSign1Builder::new()
            .protected(protected)
            .unprotected(sign1.unprotected)
            .payload(sign1.payload.unwrap())
            .create_signature(b"", |pts| {
                let rng = ring::rand::SystemRandom::new();
                key.sign(&rng, pts).unwrap().as_ref().to_vec()
            })
            .build();
        let err = verify(&sign1.to_tagged_vec().unwrap()).err().unwrap();
        assert!(err.to_string().contains("critical"), "{err}");
    }

    #[test]
    fn stripping_unprotected_certificates_keeps_the_signature() {
        let certs = example_certs::generate_certs();
        let (masa, key) = &certs.vendor;
        let mut header = HeaderSet::new();
        header.set_algorithm("ES256", true);
        header.set_x509_certificate_bag(&[masa.der().to_vec()], false);
        let signed = SignerVerifyer::<String>::sign(
            &CoseSignerVerifyer::new(),
            "voucher".to_string(),
            header,
            &key.serialize_der(),
            crate::signeable::signing_context::BasicSigningContext::new(),
        )
        .unwrap();

        let stripped = strip_unprotected_certificates(&signed).unwrap();
        assert!(stripped.len() < signed.len());
        let sign1 = coset::CoseSign1::from_tagged_slice(&stripped).unwrap();
        assert!(sign1.unprotected.rest.is_empty());

        // Still valid with the MASA key the pledge stores, but no longer self-describing.
        let spki = x509_cert::Certificate::from_der(masa.der())
            .unwrap()
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .unwrap();
        let ctx = crate::signeable::verifying_context::BasicVeryingContext {
            pub_key: Some(spki),
        };
        let verified: VerifyResult<String> = CoseSignerVerifyer::new()
            .verify(&stripped, Some(ctx))
            .unwrap();
        assert_eq!(verified.payload, "voucher");
        assert!(
            SignerVerifyer::<String>::verify(&CoseSignerVerifyer::new(), &stripped, None).is_err()
        );
    }
}
