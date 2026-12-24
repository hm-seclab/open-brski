use core::str::FromStr;

use brski_prm_artifacts::ietf_voucher::pki::X509Req;

use p256::{ecdsa::DerSignature, pkcs8::DecodePrivateKey};

use tracing::info;
use x509_cert::{
    builder::{Builder, RequestBuilder},
    name::Name,
};

use x509_cert::{der::Encode, spki::DynAssociatedAlgorithmIdentifier};
fn ecdsa_signer(privkey: impl AsRef<[u8]>) -> anyhow::Result<p256::ecdsa::SigningKey> {
    //let secret = p256::SecretKey::from_sec1_der(privkey.as_ref()).unwrap();
    info!("Loading private key from sec1 der");
    let secret_key = p256::SecretKey::from_pkcs8_der(privkey.as_ref())?;

    info!("Loaded Secret key");

    let alg = secret_key.algorithm_identifier()?;
    info!("Algorithm: {:?}", alg);

    info!("Building signing key");
    Ok(p256::ecdsa::SigningKey::from(secret_key))
}
pub fn create_csr(privkey: impl AsRef<[u8]>) -> anyhow::Result<X509Req> {
    info!("Building subject");
    let subj_str = "CN=common_name,C=DE,ST=Bavaria,L=Munich,O=University of Applied Sciences Munich,OU=Department of Computer Science";
    info!("Subject: {:?}", subj_str);
    let subject = Name::from_str(subj_str)?;

    info!("Building CSR");
    let builder = RequestBuilder::new(subject)?;

    info!("Building Signer");
    let signer = ecdsa_signer(privkey)?;

    info!("Signing CSR");
    let csr = builder.build::<_, DerSignature>(&signer)?;

    let mut buf = vec![];
    csr.encode_to_vec(&mut buf)?;

    Ok(X509Req::try_from(buf)?)
}
