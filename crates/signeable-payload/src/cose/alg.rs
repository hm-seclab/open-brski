use coset::RegisteredLabelWithPrivate;

use crate::algorithm::Algorithm;

pub fn match_algorithm(alg: Algorithm) -> &'static ring::signature::EcdsaSigningAlgorithm {
    match alg {
        Algorithm::ES256 => &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
    }
}

pub fn match_algorithm_from_str(alg: &str) -> Option<coset::iana::Algorithm> {
    match alg {
        "ES256" => Some(coset::iana::Algorithm::ES256),
        _ => None,
    }
}

pub fn match_cose_algorithm_to_ring(
    alg: RegisteredLabelWithPrivate<coset::iana::Algorithm>,
) -> Option<&'static ring::signature::EcdsaVerificationAlgorithm> {
    // The algorithm comes from untrusted input: unsupported values are an error, not a panic.
    match alg {
        RegisteredLabelWithPrivate::Assigned(coset::iana::Algorithm::ES256) => {
            Some(&ring::signature::ECDSA_P256_SHA256_FIXED)
        }
        _ => None,
    }
}

/// `None` for algorithms this crate does not support. The value comes from untrusted input.
pub fn match_cose_algorithm(
    alg: RegisteredLabelWithPrivate<coset::iana::Algorithm>,
) -> Option<Algorithm> {
    match alg {
        RegisteredLabelWithPrivate::Assigned(coset::iana::Algorithm::ES256) => {
            Some(Algorithm::ES256)
        }
        _ => None,
    }
}
