//! The pledge advertises itself with DNS-SD over mDNS (BRSKI-PRM section 6.1.2).
//!
//! Service Instance Name `<product-serial-number>._brski-pledge._tcp.local` (RFC 6763 section
//! 4.1), SRV with the pledge's HTTP port, and an empty TXT record: BRSKI-PRM defines no TXT keys,
//! and RFC 6763 section 6.1 makes that a single empty string. The serial number is the pledge's
//! `idev_id`.
//!
//! Which addresses are advertised follows the listen address: on an unspecified address
//! (`0.0.0.0`, `::`) all addresses of the matching interfaces, kept up to date; on a specific
//! address only that address, and the responder uses only its interface. The default bind
//! address `127.0.0.1` therefore advertises on loopback only, which other hosts never see.

use std::net::SocketAddr;

use anyhow::{Context, Result};
use common::discovery::{check_instance_name, SERVICE_TYPE};
use mdns_sd::{IfKind, ServiceDaemon, ServiceInfo, TxtProperty, MDNS_PORT};
use tracing::{event, Level};

/// A running advertisement; dropping it withdraws the service and stops the mDNS responder.
pub struct Advertisement {
    daemon: ServiceDaemon,
    fullname: String,
}

impl Advertisement {
    /// The Service Instance Name, with dots in the serial number escaped.
    pub fn fullname(&self) -> &str {
        &self.fullname
    }
}

impl Drop for Advertisement {
    fn drop(&mut self) {
        // Goodbye packet (RFC 6762 section 10.1), then stop the daemon thread.
        let _ = self.daemon.unregister(&self.fullname);
        let _ = self.daemon.shutdown();
    }
}

/// Advertises the pledge `serial` listening on `listen` on the mDNS port 5353.
pub fn advertise(serial: &str, listen: SocketAddr) -> Result<Advertisement> {
    advertise_on_port(serial, listen, MDNS_PORT)
}

/// Like [`advertise`], on another UDP port; for tests that should not meet the host's responder.
pub fn advertise_on_port(
    serial: &str,
    listen: SocketAddr,
    mdns_port: u16,
) -> Result<Advertisement> {
    let info = service_info(serial, listen)?;
    let fullname = info.get_fullname().to_owned();
    let daemon = ServiceDaemon::new_with_port(mdns_port).context("Cannot start mDNS responder")?;
    if !listen.ip().is_unspecified() {
        // The responder otherwise joins the group on every interface and reads what arrives
        // there, although it answers on one only.
        daemon.disable_interface(IfKind::All)?;
        daemon.enable_interface(IfKind::Addr(listen.ip()))?;
    }
    daemon
        .register(info)
        .with_context(|| format!("Cannot advertise {fullname}"))?;
    event!(Level::INFO, "Advertising {fullname} on {listen} via mDNS");
    Ok(Advertisement { daemon, fullname })
}

/// Builds the DNS-SD records for a pledge with serial number `serial` listening on `listen`.
fn service_info(serial: &str, listen: SocketAddr) -> Result<ServiceInfo> {
    check_instance_name(serial)?;
    let host = host_name(serial);
    let txt: Vec<TxtProperty> = Vec::new();
    let ip = listen.ip();

    let info = if ip.is_unspecified() {
        let mut info = ServiceInfo::new(SERVICE_TYPE, serial, &host, (), listen.port(), txt)?
            .enable_addr_auto();
        if ip.is_ipv4() {
            // The socket accepts IPv4 only, so AAAA records would point to nothing.
            info.set_interfaces(vec![IfKind::IPv4]);
        }
        info
    } else {
        let mut info = ServiceInfo::new(SERVICE_TYPE, serial, &host, ip, listen.port(), txt)?;
        info.set_interfaces(vec![IfKind::Addr(ip)]);
        info
    };
    Ok(info)
}

/// Host name for the SRV target: `brski-pledge-<serial>.local.`, reduced to letters, digits and
/// hyphens so it is a valid host label (RFC 6762 section 16 allows more, many resolvers do not).
fn host_name(serial: &str) -> String {
    let label: String = format!("brski-pledge-{serial}")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(63)
        .collect();
    format!("{}.local.", label.trim_end_matches('-'))
}

/// Starts the advertisement if `enabled`. A failure is logged, not returned: the pledge still
/// works at its configured URL.
pub(crate) fn advertise_if_enabled(
    enabled: bool,
    serial: &str,
    listen: SocketAddr,
) -> Option<Advertisement> {
    if !enabled {
        return None;
    }
    if listen.ip().is_loopback() {
        event!(
            Level::INFO,
            "Pledge listens on loopback, so mDNS advertises it to this host only"
        );
    }
    match advertise(serial, listen) {
        Ok(advertisement) => Some(advertisement),
        Err(e) => {
            event!(Level::WARN, "Pledge is not advertised via mDNS: {e:#}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn instance_name_is_serial_under_brski_pledge() {
        let info = service_info("00-D0-E5-F2-00-02", "127.0.0.1:3002".parse().unwrap()).unwrap();
        assert_eq!(
            info.get_fullname(),
            "00-D0-E5-F2-00-02._brski-pledge._tcp.local."
        );
        assert_eq!(info.get_type(), "_brski-pledge._tcp.local.");
        assert_eq!(info.get_port(), 3002);
        assert_eq!(info.get_hostname(), "brski-pledge-00-D0-E5-F2-00-02.local.");
    }

    #[test]
    fn dots_in_the_serial_are_escaped() {
        let info = service_info("vendor.42", "127.0.0.1:3002".parse().unwrap()).unwrap();
        assert_eq!(info.get_fullname(), r"vendor\.42._brski-pledge._tcp.local.");
        assert_eq!(
            mdns_sd::instance_name_unescaped(info.get_fullname()),
            "vendor.42"
        );
        assert_eq!(info.get_hostname(), "brski-pledge-vendor-42.local.");
    }

    #[test]
    fn txt_record_is_empty() {
        // BRSKI-PRM defines no TXT keys; mdns-sd sends a single empty string (RFC 6763 6.1).
        let info = service_info("serial", "127.0.0.1:3002".parse().unwrap()).unwrap();
        assert!(info.get_properties().is_empty());
    }

    #[test]
    fn specific_address_is_advertised_alone() {
        let info = service_info("serial", "192.0.2.7:3002".parse().unwrap()).unwrap();
        let addresses: Vec<_> = info.get_addresses().iter().copied().collect();
        assert_eq!(addresses, ["192.0.2.7".parse::<IpAddr>().unwrap()]);
        assert!(!info.is_addr_auto());
    }

    #[test]
    fn unspecified_address_advertises_interface_addresses() {
        let info = service_info("serial", "0.0.0.0:3002".parse().unwrap()).unwrap();
        assert!(info.get_addresses().is_empty());
        assert!(info.is_addr_auto());
    }

    /// The names of the interfaces the responder behind `advertisement` uses.
    fn interfaces(advertisement: &Advertisement) -> Vec<String> {
        match advertisement.daemon.status().unwrap().recv().unwrap() {
            mdns_sd::DaemonStatus::Running(state) => state
                .enabled_intfs()
                .iter()
                .map(|i| i.name().to_owned())
                .collect(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn responder_for_a_specific_address_uses_its_interface_only() {
        let listen = "127.0.0.1:3002".parse().unwrap();
        let advertisement = advertise_on_port("serial", listen, 5456).unwrap();
        let names = interfaces(&advertisement);
        assert_eq!(names.len(), 1, "{names:?}");
        assert!(names[0].starts_with("lo"), "{names:?}");
    }

    #[test]
    fn serial_outside_rfc_6763_is_refused() {
        assert!(service_info("bad\nserial", "127.0.0.1:3002".parse().unwrap()).is_err());
        assert!(service_info(&"x".repeat(64), "127.0.0.1:3002".parse().unwrap()).is_err());
    }

    #[test]
    fn host_name_is_a_valid_label() {
        assert_eq!(host_name("a b/c"), "brski-pledge-a-b-c.local.");
        let long = host_name(&"x".repeat(63));
        assert_eq!(long.trim_end_matches(".local.").len(), 63);
    }
}
