use chrono::{DateTime, Utc};
use serde_with::serde_as;

use crate::{assertion::Assertion, binary::Binary, error::VoucherError, target::ValidityCtx};
use serde::{Deserialize, Serialize};

/// The container `ietf-voucher:voucher`. Serialized by name in JSON (RFC 7951) and by SID in
/// CBOR (RFC 9254), see [`crate::sid`].
#[derive(Clone, Default, Debug)]
pub struct VoucherArtifact {
    pub details: VoucherArtifactDetails,
}

impl Serialize for VoucherArtifact {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        crate::sid::serialize(&crate::sid::VOUCHER, &self.details, serializer)
    }
}

impl<'de> Deserialize<'de> for VoucherArtifact {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            #[derive(Deserialize)]
            struct Json {
                #[serde(rename = "ietf-voucher:voucher")]
                details: VoucherArtifactDetails,
            }
            let Json { details } = Json::deserialize(deserializer)?;
            Ok(Self { details })
        } else {
            let details = crate::sid::deserialize_cbor(&crate::sid::VOUCHER, deserializer)?;
            Ok(Self { details })
        }
    }
}

impl VoucherArtifact {
    /// The pledge's checks on a voucher whose signature it has already verified (RFC 8995
    /// section 5.6.1): consistent dates, expiry, serial number, nonce and pinned-domain-cert.
    pub fn verify(&self, validity_information: Option<ValidityCtx>) -> Result<(), VoucherError> {
        self.details.verify(validity_information)
    }
}

/// An unparsed voucher artifact which can be converted into a Voucher using the From trait
/// Read more in RFC 8366
#[serde_as]
#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "kebab-case")]
pub struct VoucherArtifactDetails {
    /// A value indicating the date this voucher was created.
    /// This node is primarily for human consumption and auditing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_on: Option<DateTime<Utc>>,

    /// A value indicating when this voucher expires.
    /// This attribute is optional, as not all pledges support expirations, such as pledges lacking a reliable clock.
    /// If this field exists, then the pledges MUST ensure that the expires-on time has not yet passed.
    /// A pledge without an accurate clock cannot meet this requirement.
    /// The expires-on value MUST NOT exceed the expiration date of any of the listed ’pinned-domain-cert’ certificates.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_on: Option<DateTime<Utc>>,

    /// Indicates that the ownership has been positively verified by the MASA (e.g., through sales channel integration)."
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assertion: Option<Assertion>,

    /// The serial-number of the hardware.
    /// When processing a voucher, a pledge MUST ensure that its serial-number matches this value.
    /// If no match occurs, then the pledge MUST NOT process this voucher.";
    pub serial_number: String,

    /// The Authority Key Identifier OCTET STRING (as defined in Section 4.2.1.1 of RFC 5280) from the pledge’s IDevID certificate.
    /// Optional since some serial-numbers are already unique within the scope of a MASA.
    /// Inclusion of the statistically unique key identifier ensures statistically unique identification of the hardware.
    /// When processing a voucher, a pledge MUST ensure that its IDevID Authority Key Identifier matches this value.
    /// If no match occurs, then the pledge MUST NOT process this voucher.
    /// When issuing a voucher, the MASA MUST ensure that this field is populated for serial-numbers that are not otherwise unique within the scope of the MASA.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde_as(as = "Option<Binary>")]
    pub idevid_issuer: Option<Vec<u8>>,

    /// An X.509 v3 certificate structure, as specified by RFC 5280, using Distinguished Encoding Rules (DER) encoding, as defined in ITU-T X.690.
    /// This certificate is used by a pledge to trust a Public Key Infrastructure in order to verify a domain certificate supplied to the pledge separately by the bootstrapping protocol.
    /// The domain certificate MUST have this certificate somewhere in its chain of certificates.
    /// This certificate MAY be an end-entity certificate, including a self-signed entity.    
    #[serde_as(as = "Option<Binary>")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_domain_cert: Option<crate::util::pki::X509>,

    /// A processing instruction to the pledge that it MUST (true) or MUST NOT (false) verify the revocation status for the pinned domain certificate.
    /// If this field is not set, then normal PKIX behavior applies to validation of the domain certificate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_cert_revocation_checks: Option<bool>,

    /// A value that can be used by a pledge in some bootstrapping protocols to enable anti-replay protection.
    /// This node is optional because it is not used by all bootstrapping protocols.
    /// When present, the pledge MUST compare the provided nonce value with another value that the pledge randomly generated and sent to a bootstrap server in an earlier bootstrapping message.
    /// If the values do not match, then the pledge MUST NOT process this voucher.

    #[serde_as(as = "Option<Binary>")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<Vec<u8>>,

    /// The pinned-domain-pubk may replace the pinned-domain-cert in constrained uses of the voucher.
    /// The pinned-domain-pubk is the Raw Public Key of the Registrar.
    /// This field is encoded as a Subject Public Key Info block as specified in RFC7250, in section 3.
    /// The ECDSA algorithm MUST be supported. The EdDSA algorithm as specified in draft-ietf-tls-rfc4492bis-17 SHOULD be supported.
    /// Support for the DSA algorithm is not recommended. Support for the RSA algorithm is a MAY.
    #[serde_as(as = "Option<Binary>")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_domain_pubk: Option<crate::util::pki::Pkey>,

    /// The pinned-domain-pubk-sha256 is a second alternative to pinned-domain-cert.
    /// In many cases the public key of the domain has already been transmitted during the key agreement process, and it is wastefu to transmit the public key another two times.
    /// The use of a hash of public key info, at 32-bytes for sha256 is a significant savings compared to an RSA public key, but is only a minor savings compared to a 256-bit ECDSA public-key.
    /// Algorithm agility is provided by extensions to this specification which can define a new leaf for another hash type.
    #[serde_as(as = "Option<Binary>")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_domain_pubk_sha256: Option<Vec<u8>>,

    /// The date that the MASA projects to be the last date it will renew a voucher on.
    /// This field is merely informative; it is not processed by pledges.
    /// Circumstances may occur after a voucher is generated that may alter a voucher’s validity period.
    /// For instance, a vendor may associate validity periods with support contracts, which may be terminated or extended over time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_renewal_date: Option<DateTime<Utc>>,

    // TODO convert to ietf:uri
    // The est-domain is a URL to which the Pledge should continue doing enrollment rather than with the Cloud Registrar.
    // The pinned-domain-cert contains a trust-anchor which is to be used to authenticate the server found at this URI
    #[serde(skip_serializing_if = "Option::is_none")]
    pub est_domain: Option<String>,

    // TODO convert to ietf:uri
    // The additional-configuration attribute contains a URL to which the Pledge can retrieve additional configuration information.
    // The contents of this URL are vendor specific.
    // This is intended to do things like configure a VoIP phone to point to the correct hosted PBX, for example.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "additional-configuration-url")]
    pub additional_configuration: Option<String>,
}

impl std::fmt::Debug for VoucherArtifactDetails {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoucherArtifactDetails")
            .field("created_on", &self.created_on)
            .field("expires_on", &self.expires_on)
            .field("assertion", &self.assertion)
            .field("serial_number", &self.serial_number)
            .field("idevid_issuer", &self.idevid_issuer)
            .field("pinned_domain_cert", &self.pinned_domain_cert)
            .field(
                "domain_cert_revocation_checks",
                &self.domain_cert_revocation_checks,
            )
            .field("nonce", &self.nonce)
            .field("pinned_domain_pubk", &self.pinned_domain_pubk)
            .field("pinned_domain_pubk_sha256", &self.pinned_domain_pubk_sha256)
            .field("last_renewal_date", &self.last_renewal_date)
            .field("est_domain", &self.est_domain)
            .field("additional_configuration", &self.additional_configuration)
            .finish()
    }
}

impl VoucherArtifactDetails {
    /// Verifies the voucher for the given target. Vouchers without expiry date *and* without nonces are valid in this context. MASA services must make sure to make an informed security decision.
    fn verify(&self, validity_information: Option<ValidityCtx>) -> Result<(), VoucherError> {
        if self.expires_on.is_some()
            && self.created_on.is_some()
            && self.expires_on < self.created_on
        {
            return Err(VoucherError::MalformedVoucher(
                "The expiry date must not be earlier than the creation date".to_string(),
            ));
        }

        // A voucher must never contain both epxires_on and a nonce
        if self.expires_on.is_some() && self.nonce.is_some() {
            return Err(VoucherError::MalformedVoucher(
                "There must not be both a nonce and an expiry date".to_string(),
            ));
        }

        // If the voucher is for a pledge and it features an expiry date, there must be a sufficient clock present.
        if cfg!(not(feature = "clock")) && self.expires_on.is_some() {
            return Err(VoucherError::ClockRequired);
        }

        // If the pledge has a clock the expiry must not have passed.
        if cfg!(feature = "clock") {
            if let Some(expires_on) = self.expires_on {
                let time_now = chrono::Utc::now();
                // todo this is much too naive. We should check if the pledge has for example only seconds left...
                if expires_on < time_now {
                    return Err(VoucherError::ExpiredVoucher);
                }
            }
        }

        if let Some(ctx) = validity_information {
            self.verify_for_ctx(&ctx)?;
        }

        // only verify certificates if the openssl feature is passed
        #[cfg(feature = "openssl")]
        self.verify_certificates()?;

        Ok(())
    }

    #[cfg(feature = "openssl")]
    fn verify_certificates(&self) -> Result<(), VoucherError> {
        // If the voucher artifact feature's an expiry date and a pinned domain cert, the expiry date must not exceed the expiry date of the pinned domain cert.
        if let (Some(expires_on), Some(pinned_domain_cert)) =
            (self.expires_on, &self.pinned_domain_cert)
        {
            // The voucher must not outlive the certificate it pins.
            let expires_on = openssl::asn1::Asn1Time::from_unix(expires_on.timestamp())?;
            if *pinned_domain_cert.not_after() < expires_on {
                return Err(VoucherError::InvalidExpiry);
            }
        }
        Ok(())
    }

    // Verifies the voucher for a pledge.
    fn verify_for_ctx(&self, ctx: &ValidityCtx) -> Result<(), VoucherError> {
        if self.pinned_domain_cert.is_none() {
            return Err(VoucherError::MissingPinnedDomainCert);
        }

        // The voucher's serial must match the pledge's serial
        if let Some(serial) = ctx.serial {
            if serial != self.serial_number {
                return Err(VoucherError::SerialMismatch);
            }
        }

        // rfc8366bis: if the voucher carries idevid-issuer, the pledge MUST ensure that the
        // authority key identifier of its IDevID matches it.
        if let Some(issuer) = &self.idevid_issuer {
            match ctx.idevid_issuer {
                None => return Err(VoucherError::IssuerKidRequired),
                Some(own) if own != issuer.as_slice() => return Err(VoucherError::IssuerMismatch),
                Some(_) => {}
            }
        }

        // We currently do not support revocation checks, so we can not honour a voucher that
        // demands them.
        if self.domain_cert_revocation_checks == Some(true) {
            return Err(VoucherError::RevocationChecksUnsupported);
        }

        // If the voucher artifact features a nonce, the pledge must supply a nonce as well for verification proccesses.
        if self.nonce.is_some() && ctx.nonce.is_none() {
            return Err(VoucherError::NonceRequired);
        }

        // A pledge that sent a nonce accepts only a voucher with exactly that nonce, so an old
        // voucher can not be replayed.
        if let Some(expected) = ctx.nonce {
            if self.nonce.as_deref() != Some(expected) {
                return Err(VoucherError::NonceMismatch);
            }
        }

        Ok(())
    }
}

#[cfg(all(test, feature = "openssl", feature = "json"))]
mod tests {
    use super::*;
    use crate::{artifact::VoucherArtifact, assertion::Assertion};

    #[cfg(feature = "openssl")]
    #[test]
    /// Tests an invalid voucher who has a nonce and an expires_on field
    fn invalid_voucher_nonce_and_expires() {
        use serde_json::json;

        let nonce = b"123";
        let base64_nonce = openssl::base64::encode_block(nonce);

        let voucher_json = json!({
            "ietf-voucher:voucher": {
                "serial-number": "JADA123456789",
                "nonce": base64_nonce,
                "expires-on": "2022-01-01T00:00:00.000Z"
            }
        });

        let deserialized = serde_json::to_string(&voucher_json).unwrap();

        let voucher_artifact = serde_json::from_str::<VoucherArtifact>(&deserialized).unwrap();

        let res = voucher_artifact.verify(None);
        assert!(res.is_err());
    }

    #[test]
    #[cfg(feature = "openssl")]
    /// Tests an invalid voucher whose expires_on date is earlier than the created_on date
    fn test_invalid_voucher_dates() {
        let voucher_request_json = r#"
        {
            "ietf-voucher:voucher": {
                "serial-number": "JADA123456789", 
                "created-on": "2018-01-01T00:00:00.000Z",
                "expires-on": "2017-01-01T00:00:00.000Z"
            }
        }
       "#;

        let voucher_artifact =
            serde_json::from_str::<VoucherArtifact>(voucher_request_json).unwrap();

        let res = voucher_artifact.verify(None);
        assert!(res.is_err());
    }

    #[test]
    #[cfg(all(feature = "clock", feature = "openssl", feature = "clock"))]
    fn test_expires_on_in_the_past() {
        use crate::target::ValidityCtx;

        let voucher_request_json = r#"
        {
            "ietf-voucher:voucher": { 
                "serial-number": "JADA123456789",
                "expires-on": "1997-01-01T00:00:00.000Z"
            }
        }
       "#;

        let voucher_artifact =
            serde_json::from_str::<VoucherArtifact>(voucher_request_json).unwrap();

        let res = voucher_artifact.verify(Some(ValidityCtx::default()));
        assert!(res.is_err());
    }

    #[test]
    #[cfg(all(feature = "openssl", feature = "clock"))]
    fn test_feature_no_clock_error() {
        use crate::target::ValidityCtx;

        let voucher_request_json = r#"
        {
            "ietf-voucher:voucher": { 
                "serial-number": "JADA123456789",
                "expires-on": "2999-01-01T00:00:00.000Z"
            }
        }
       "#;

        let voucher_artifact =
            serde_json::from_str::<VoucherArtifact>(voucher_request_json).unwrap();

        let res = voucher_artifact.verify(Some(ValidityCtx {
            serial: Some("JADA123456789"),
            idevid_issuer: None,
            nonce: None,
        }));
        assert!(res.is_err());
    }

    #[test]
    #[cfg(feature = "openssl")]
    fn test_voucher_serializes_correctly() {
        let voucher = VoucherArtifact {
            details: VoucherArtifactDetails {
                assertion: Some(Assertion::Proximity),
                serial_number: "JADA123456789".to_string(),
                created_on: Some("2017-01-01T00:00:00.000Z".parse().unwrap()),
                expires_on: Some("2018-01-01T00:00:00.000Z".parse().unwrap()),
                idevid_issuer: None,
                pinned_domain_cert: None,
                domain_cert_revocation_checks: Some(false),
                nonce: None,
                pinned_domain_pubk: None,
                pinned_domain_pubk_sha256: None,
                last_renewal_date: None,
                est_domain: None,
                additional_configuration: None,
            },
        };

        let serialized = serde_json::to_string(&voucher).unwrap();
        assert!(!serialized.is_empty());
        assert!(serialized.contains("JADA123456789"));
    }

    /// rfc8366bis: the pledge MUST ensure that its IDevID AKI matches idevid-issuer.
    #[test]
    fn idevid_issuer_must_match_byte_for_byte() {
        use example_certs::{generate_certs, OpensslTestCerts};

        let certs: OpensslTestCerts = generate_certs().into();
        let voucher = VoucherArtifact {
            details: VoucherArtifactDetails {
                serial_number: "JADA123456789".to_string(),
                idevid_issuer: Some(b"issuer".to_vec()),
                pinned_domain_cert: Some(certs.registrar_ca.0.into()),
                ..Default::default()
            },
        };
        let verify = |idevid_issuer: Option<&[u8]>| {
            voucher.verify(Some(ValidityCtx {
                serial: Some("JADA123456789"),
                idevid_issuer,
                nonce: None,
            }))
        };
        assert!(verify(Some(b"issuer")).is_ok());
        assert!(matches!(
            verify(Some(b"other")),
            Err(VoucherError::IssuerMismatch)
        ));
        assert!(matches!(
            verify(Some(b"issue")),
            Err(VoucherError::IssuerMismatch)
        ));
        assert!(matches!(verify(None), Err(VoucherError::IssuerKidRequired)));
    }

    /// The leaf with SID delta `delta` in a CBOR voucher (RFC 9254, container SID 2451).
    fn cbor_get(value: &ciborium::Value, delta: u64) -> ciborium::Value {
        let (key, inner) = &value.as_map().unwrap()[0];
        assert_eq!(key.as_integer(), Some(2451.into()));
        inner
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_integer() == Some(delta.into()))
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| panic!("missing {delta}"))
    }

    /// RFC 7951: binary leaves are base64 strings, absent leaves are left out (never null),
    /// and the URL leaf is named additional-configuration-url (rfc8366bis).
    #[test]
    fn voucher_json_shape() {
        use example_certs::{generate_certs, OpensslTestCerts};
        use serde_json::json;

        let certs: OpensslTestCerts = generate_certs().into();
        let der = certs.registrar_ca.0.to_der().unwrap();
        let b64 = |b: &[u8]| openssl::base64::encode_block(b);

        let input = json!({
            "ietf-voucher:voucher": {
                "created-on": "2017-01-01T00:00:00Z",
                "serial-number": "JADA123456789",
                "idevid-issuer": b64(b"issuer"),
                "pinned-domain-cert": b64(&der),
                "domain-cert-revocation-checks": false,
                "nonce": b64(b"nonce"),
                "additional-configuration-url": "https://example.com/config"
            }
        });
        let voucher: VoucherArtifact = serde_json::from_value(input.clone()).unwrap();
        assert_eq!(
            voucher.details.idevid_issuer.as_deref(),
            Some(&b"issuer"[..])
        );
        assert_eq!(serde_json::to_value(&voucher).unwrap(), input);

        let cbor = {
            let mut buf = vec![];
            ciborium::into_writer(&voucher, &mut buf).unwrap();
            ciborium::from_reader::<ciborium::Value, _>(&buf[..]).unwrap()
        };
        assert_eq!(
            cbor_get(&cbor, 5),
            ciborium::Value::Bytes(b"issuer".to_vec())
        );
        assert_eq!(cbor_get(&cbor, 8), ciborium::Value::Bytes(der));
        assert_eq!(
            cbor_get(&cbor, 7),
            ciborium::Value::Bytes(b"nonce".to_vec())
        );
    }
}
