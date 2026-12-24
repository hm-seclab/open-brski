//! A pledge advertisement found by the registrar-agent's browse, over loopback multicast.
//!
//! Uses UDP port 5454 instead of 5353, so the host's mDNS responder (Bonjour, Avahi) neither
//! answers nor sees the test. Ignored by default: CI runners do not guarantee multicast on
//! loopback, and the macOS application firewall blocks incoming packets to a freshly built test
//! binary until it is allowed.

use std::time::Duration;

const MDNS_TEST_PORT: u16 = 5454;

#[tokio::test]
#[ignore = "needs IPv4 multicast on the loopback interface, which CI runners do not guarantee; run with --ignored"]
async fn agent_discovers_advertised_pledge() {
    let serial = "open-brski-test.serial 1";
    let _advertisement =
        pledge::mdns::advertise_on_port(serial, "127.0.0.1:3902".parse().unwrap(), MDNS_TEST_PORT)
            .unwrap();

    let found = registrar_agent::mdns::discover_on_port(
        &[serial.to_owned()],
        Duration::from_secs(10),
        4,
        MDNS_TEST_PORT,
    )
    .await
    .unwrap();

    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].serial, serial);
    assert_eq!(found[0].url, "http://127.0.0.1:3902");
}

#[tokio::test]
#[ignore = "needs IPv4 multicast on the loopback interface, which CI runners do not guarantee; run with --ignored"]
async fn agent_ignores_other_serials_and_stops_at_the_timeout() {
    let _advertisement = pledge::mdns::advertise_on_port(
        "open-brski-test-other",
        "127.0.0.1:3903".parse().unwrap(),
        MDNS_TEST_PORT + 1,
    )
    .unwrap();

    let started = std::time::Instant::now();
    let found = registrar_agent::mdns::discover_on_port(
        &["open-brski-test-wanted".to_owned()],
        Duration::from_millis(1500),
        4,
        MDNS_TEST_PORT + 1,
    )
    .await
    .unwrap();

    assert!(found.is_empty(), "{found:?}");
    assert!(started.elapsed() < Duration::from_secs(3));
}
