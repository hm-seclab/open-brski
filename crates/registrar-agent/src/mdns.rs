//! Discovery of pledges with DNS-SD over mDNS (BRSKI-PRM section 6.1.2).
//!
//! The agent browses `_brski-pledge._tcp.local` and resolves each instance
//! `<product-serial-number>._brski-pledge._tcp.local` (SRV for host and port, A/AAAA for the
//! address). The TXT record carries nothing BRSKI-PRM defines and is ignored.
//!
//! Results are untrusted: anyone on the link can advertise any serial number. They only name
//! candidates; trust comes from the signed artifacts the pledge returns. The browse is therefore
//! bounded in time and in the number of pledges it returns.

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use anyhow::{Context, Result};
use common::discovery::{check_instance_name, SERVICE_TYPE};
use mdns_sd::{ServiceDaemon, ServiceEvent, MDNS_PORT};
use tracing::{event, Level};

use crate::pledge_communicator::DiscoveredPledge;

/// Browses for pledges for at most `timeout` and returns at most `max` of them.
///
/// With `serials` non-empty, only pledges with one of these serial numbers count, and the
/// browse ends as soon as all are found. Otherwise every pledge counts and the browse runs
/// until `timeout` or until `max` pledges are found.
pub async fn discover(
    serials: &[String],
    timeout: Duration,
    max: usize,
) -> Result<Vec<DiscoveredPledge>> {
    discover_on_port(serials, timeout, max, MDNS_PORT).await
}

/// Like [`discover`], on another UDP port; for tests that should not meet the host's responder.
pub async fn discover_on_port(
    serials: &[String],
    timeout: Duration,
    max: usize,
    mdns_port: u16,
) -> Result<Vec<DiscoveredPledge>> {
    let daemon =
        Browse(ServiceDaemon::new_with_port(mdns_port).context("Cannot start mDNS querier")?);
    let events = daemon
        .0
        .browse(SERVICE_TYPE)
        .context("Cannot browse for pledges")?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut found: BTreeMap<String, DiscoveredPledge> = BTreeMap::new();

    while let Ok(Ok(event)) = tokio::time::timeout_at(deadline, events.recv_async()).await {
        let ServiceEvent::ServiceResolved(service) = event else {
            continue;
        };
        let addresses = service.addresses.iter().map(|a| a.to_ip_addr());
        let Some(pledge) = pledge_from_service(&service.fullname, service.port, addresses, serials)
        else {
            event!(Level::DEBUG, "Ignoring mDNS service {}", service.fullname);
            continue;
        };
        match found.get(&pledge.serial) {
            // Several answers for one serial: keep the first, the artifacts decide anyway.
            Some(known) if known.url != pledge.url => event!(
                Level::WARN,
                "Pledge {} also advertised at {}, keeping {}",
                pledge.serial,
                pledge.url,
                known.url
            ),
            Some(_) => {}
            None => {
                event!(
                    Level::INFO,
                    "Discovered pledge {} at {} via mDNS",
                    pledge.serial,
                    pledge.url
                );
                found.insert(pledge.serial.clone(), pledge);
            }
        }
        let all_wanted = !serials.is_empty() && serials.iter().all(|s| found.contains_key(s));
        if found.len() >= max || all_wanted {
            break;
        }
    }

    Ok(found.into_values().take(max).collect())
}

/// Stops the daemon's thread and closes its sockets on every way out of a browse, also when
/// the request that started it is cancelled.
struct Browse(ServiceDaemon);

impl Drop for Browse {
    fn drop(&mut self) {
        let _ = self.0.stop_browse(SERVICE_TYPE);
        let _ = self.0.shutdown();
    }
}

/// Turns a resolved DNS-SD service into a pledge, or `None` if it is not one we want.
fn pledge_from_service(
    fullname: &str,
    port: u16,
    addresses: impl IntoIterator<Item = IpAddr>,
    serials: &[String],
) -> Option<DiscoveredPledge> {
    let serial = serial_from_fullname(fullname)?;
    if !serials.is_empty() && !serials.contains(&serial) {
        return None;
    }
    let url = pledge_url(port, addresses)?;
    Some(DiscoveredPledge { serial, url })
}

/// The product-serial-number from `<serial>._brski-pledge._tcp.local.`, unescaped.
fn serial_from_fullname(fullname: &str) -> Option<String> {
    let instance_len = fullname.len().checked_sub(SERVICE_TYPE.len() + 1)?;
    // Names come from the network and may hold any UTF-8: the cut may fall inside a character.
    let (instance, service) = fullname.split_at_checked(instance_len)?;
    // DNS names compare case-insensitively.
    if !service
        .strip_prefix('.')?
        .eq_ignore_ascii_case(SERVICE_TYPE)
    {
        return None;
    }
    let serial = mdns_sd::instance_name_unescaped(fullname);
    // The instance must be one label: an unescaped dot would have ended it early.
    let escaped = serial.replace('\\', r"\\").replace('.', r"\.");
    if escaped != instance || check_instance_name(&serial).is_err() {
        return None;
    }
    Some(serial)
}

/// `http://<address>:<port>`: BRSKI-PRM reaches the pledge over plain HTTP, its artifacts are
/// signed. Prefers IPv4; IPv6 link-local addresses are skipped, a URL cannot carry their zone.
fn pledge_url(port: u16, addresses: impl IntoIterator<Item = IpAddr>) -> Option<String> {
    if port == 0 {
        return None;
    }
    let usable = |ip: &IpAddr| match ip {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast(),
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast() && !v6.is_unicast_link_local(),
    };
    let mut candidates: Vec<IpAddr> = addresses.into_iter().filter(usable).collect();
    candidates.sort_by_key(|ip| (ip.is_ipv6(), *ip));
    let ip = candidates.first()?;
    Some(format!("http://{}", SocketAddr::new(*ip, port)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn parses_the_serial_from_the_instance_name() {
        assert_eq!(
            serial_from_fullname("00-D0-E5-F2-00-02._brski-pledge._tcp.local.").as_deref(),
            Some("00-D0-E5-F2-00-02")
        );
        assert_eq!(
            serial_from_fullname(r"vendor\.42._brski-pledge._tcp.local.").as_deref(),
            Some("vendor.42")
        );
        assert_eq!(
            serial_from_fullname("ABC._BRSKI-PLEDGE._TCP.LOCAL.").as_deref(),
            Some("ABC")
        );
    }

    #[test]
    fn rejects_other_services_and_bad_names() {
        assert_eq!(serial_from_fullname("x._http._tcp.local."), None);
        // The cut before the service type falls inside a multi-byte character.
        let inside_a_character = format!("\u{e9}{}", "a".repeat(SERVICE_TYPE.len()));
        assert_eq!(serial_from_fullname(&inside_a_character), None);
        assert_eq!(serial_from_fullname("_brski-pledge._tcp.local."), None);
        assert_eq!(serial_from_fullname("._brski-pledge._tcp.local."), None);
        // An unescaped dot: the instance would be "a", not "a.b".
        assert_eq!(serial_from_fullname("a.b._brski-pledge._tcp.local."), None);
        assert_eq!(
            serial_from_fullname("bad\u{7}._brski-pledge._tcp.local."),
            None
        );
    }

    #[test]
    fn builds_the_url_from_srv_port_and_address() {
        assert_eq!(
            pledge_url(3002, ips(&["127.0.0.1"])).as_deref(),
            Some("http://127.0.0.1:3002")
        );
        assert_eq!(
            pledge_url(3002, ips(&["2001:db8::7", "192.0.2.9", "192.0.2.3"])).as_deref(),
            Some("http://192.0.2.3:3002")
        );
        assert_eq!(
            pledge_url(3002, ips(&["fe80::1", "2001:db8::7"])).as_deref(),
            Some("http://[2001:db8::7]:3002")
        );
    }

    #[test]
    fn no_url_without_usable_address_or_port() {
        assert_eq!(pledge_url(3002, ips(&[])), None);
        assert_eq!(pledge_url(3002, ips(&["fe80::1", "0.0.0.0"])), None);
        assert_eq!(pledge_url(0, ips(&["192.0.2.3"])), None);
    }

    #[test]
    fn filters_by_bootstrap_serials() {
        let fullname = "00-D0-E5-F2-00-02._brski-pledge._tcp.local.";
        let wanted = vec!["00-D0-E5-F2-00-02".to_owned()];
        let other = vec!["other".to_owned()];
        let addr = ips(&["192.0.2.3"]);

        let pledge = pledge_from_service(fullname, 3002, addr.clone(), &wanted).unwrap();
        assert_eq!(pledge.serial, "00-D0-E5-F2-00-02");
        assert_eq!(pledge.url, "http://192.0.2.3:3002");
        assert!(pledge_from_service(fullname, 3002, addr.clone(), &other).is_none());
        // Without configured serials, every pledge is a candidate.
        assert!(pledge_from_service(fullname, 3002, addr, &[]).is_some());
    }
}
