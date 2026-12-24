//! Names for pledge discovery with DNS-SD over mDNS (BRSKI-PRM section 6.1.2).
//!
//! The pledge advertises the Service Instance Name
//! `<product-serial-number>._brski-pledge._tcp.local`; the service name `brski-pledge` is the one
//! BRSKI-PRM section 10.2 registers with IANA. BRSKI-PRM defines no TXT keys, so the TXT record
//! is a single empty string (RFC 6763 section 6.1).

use anyhow::{bail, Result};

/// Service type and domain the pledge advertises and the registrar-agent browses.
pub const SERVICE_TYPE: &str = "_brski-pledge._tcp.local.";

/// RFC 6763 section 4.1.1: the instance name is a single DNS label of at most 63 octets.
pub const MAX_INSTANCE_NAME_LEN: usize = 63;

/// Checks that a product-serial-number can be used as DNS-SD instance name.
///
/// BRSKI-PRM section 6.1.2 requires the serial number to fit the character set of RFC 6763,
/// because the X520SerialNumber in the IDevID allows more. RFC 6763 section 4.1.1 allows any
/// Net-Unicode text except control characters, at most 63 octets of UTF-8. Normalization to NFC
/// is not checked.
pub fn check_instance_name(serial: &str) -> Result<()> {
    if serial.is_empty() {
        bail!("serial number is empty, it cannot be a DNS-SD instance name");
    }
    if serial.len() > MAX_INSTANCE_NAME_LEN {
        bail!(
            "serial number {serial:?} has {} octets, a DNS-SD instance name at most {MAX_INSTANCE_NAME_LEN}",
            serial.len()
        );
    }
    if serial.chars().any(char::is_control) {
        bail!(
            "serial number {serial:?} contains control characters, a DNS-SD instance name must not"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_type_is_the_registered_service_name() {
        // BRSKI-PRM sections 6.1.2 and 10.2; RFC 6763 section 7.2 limits it to 15 characters.
        let name = SERVICE_TYPE
            .strip_prefix('_')
            .and_then(|s| s.strip_suffix("._tcp.local."))
            .unwrap();
        assert_eq!(name, "brski-pledge");
        assert!(name.len() <= 15);
    }

    #[test]
    fn accepts_serial_numbers_within_rfc_6763() {
        check_instance_name("00-D0-E5-F2-00-02").unwrap();
        // Dots, spaces and non-ASCII text are allowed; the dot is escaped on the wire.
        check_instance_name("vendor.product 42").unwrap();
        check_instance_name("Gerät-ä").unwrap();
        check_instance_name(&"a".repeat(MAX_INSTANCE_NAME_LEN)).unwrap();
    }

    #[test]
    fn rejects_serial_numbers_outside_rfc_6763() {
        assert!(check_instance_name("").is_err());
        assert!(check_instance_name(&"a".repeat(MAX_INSTANCE_NAME_LEN + 1)).is_err());
        // 32 two-octet characters are 64 octets.
        assert!(check_instance_name(&"ä".repeat(32)).is_err());
        assert!(check_instance_name("serial\0").is_err());
        assert!(check_instance_name("serial\n").is_err());
        assert!(check_instance_name("serial\u{7f}").is_err());
        assert!(check_instance_name("serial\u{85}").is_err());
    }
}
