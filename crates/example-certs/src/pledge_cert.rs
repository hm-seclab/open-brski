use rcgen::{string::Ia5String, Certificate, CertificateParams, KeyPair, SanType, SerialNumber};
use time::OffsetDateTime;

/// id-pe-masa-url (RFC 8995 section 2.3.2): { id-pe 32 }.
pub const MASA_URL_OID: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 32];

/// DER encoding of an IA5String (universal tag 22).
pub fn ia5_string_der(value: &str) -> Vec<u8> {
    assert!(value.is_ascii(), "IA5String must be ASCII");
    let len = value.len();
    let mut der = vec![0x16];
    if len < 0x80 {
        der.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        der.push(0x80 | bytes.len() as u8);
        der.extend(bytes);
    }
    der.extend_from_slice(value.as_bytes());
    der
}

///
/// Generate a self-signed certificate with a serial number as the common name and
/// a custom extension with the MASA URL
pub fn generate_idevid_cert(
    serial: &str,
    masa_url: Option<&str>,
    ca_cert: &Certificate,
    ca_key: &KeyPair,
) -> (Certificate, KeyPair) {
    let mut params = CertificateParams::default();
    params.not_before = OffsetDateTime::now_utc();
    params.not_after = OffsetDateTime::now_utc() + time::Duration::days(365);
    params.serial_number = Some(SerialNumber::from_slice("1".as_bytes()));
    params.subject_alt_names = vec![SanType::DnsName(Ia5String::try_from(serial).unwrap())];

    // Create a custom DN type for "serial-number"
    let serial_number_dn_type = rcgen::DnType::from_oid(&[2, 5, 4, 5]);
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(serial_number_dn_type, serial);
    params.distinguished_name = dn;
    // what
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    // The AKI names the vendor CA; registrar and pledge use it as 'idevid-issuer'.
    params.use_authority_key_identifier_extension = true;
    // RFC 8995 section 2.3.2: id-pe-masa-url, non-critical, MASAURLSyntax ::= IA5String.
    params.custom_extensions = masa_url
        .map(|url| rcgen::CustomExtension::from_oid_content(MASA_URL_OID, ia5_string_der(url)))
        .into_iter()
        .collect();

    // key pair

    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = params
        .signed_by(
            &key_pair,
            &rcgen::Issuer::from_ca_cert_der(ca_cert.der(), &ca_key).unwrap(),
        )
        .unwrap();

    (cert, key_pair)
}
