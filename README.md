<img src="openbrski-logo.png" width="380" alt="Open BRSKI Logo; A Lock Icon with multiple connecting lines extending from each vertical plane">

### BRSKI-PRM / cBRSKI-PRM Example Implementation

An example implementation of BRSKI ([RFC 8995](https://datatracker.ietf.org/doc/rfc8995/)) and
[BRSKI-PRM](https://datatracker.ietf.org/doc/draft-ietf-anima-brski-prm/) in Rust. It also offers
a fusion of BRSKI-PRM and cBRSKI ([constrained vouchers](https://datatracker.ietf.org/doc/draft-ietf-anima-constrained-voucher/)),
called cBRSKI-PRM.

BRSKI is a secure zero-touch bootstrapping protocol for new devices. BRSKI-PRM extends it with
server-mode pledges, which only start enrollment when a registrar-agent triggers them.

```
 +-----------+     +-----------+       +--------+   +---------+
   | Registrar-|     | Domain    |       | Domain |   | Vendor  |
   | Agent     |     | Registrar |       | CA     |   | Service |
   | (RegAgt)  |     |  (JRC)    |       |        |   | (MASA)  |
   +-----------+     +-----------+       +--------+   +---------+
       |                   |                  |   Internet |
   [voucher + enrollment]  |                  |            |
   [PVR, PER available ]   |                  |            |
       |                   |                  |            |
       |<----- mTLS ------>|                  |            |
       |           [Reg-Agt authenticated     |            |
       |            and authorized?]          |            |
       |                   |                  |            |
       |--- Voucher-Req -->|                  |            |
       |       (PVR)       |                  |            |
       |           [Reg-Agt authorized?]      |            |
       |           [accept device?]           |            |
       |           [contact vendor]                        |
       |                   |------------- mTLS ----------->|
       |                   |--------- Voucher-Req -------->|
       |                   |             (RVR)             |
       |                   |                   [extract DomainID]
       |                   |                   [update audit log]
       |                   |<---------- Voucher -----------|
       |<---- Voucher -----|                  |            |
       |                   |                  |            |
       |--- Enroll-Req --->|                  |            |
       |      (PER)        |                  |            |
       |                   |<----- mTLS ----->|            |
       |                   |--- Enroll-Req -->|            |
       |                   |     (RER)        |            |
       |                   |<-- Enroll-Resp---|            |
       |<-- Enroll-Resp ---|                  |            |
       |                   |                  |            |
       |--- caCerts-Req -->|                  |            |
       |<-- caCerts-Res ---|                  |            |
       |                   |                  |            |
```


### Status

A research prototype of the [SecLab](https://github.com/hm-seclab) at Munich University of
Applied Sciences. It is meant for experiments and interoperability tests, **not for production
use**: see [known limitations](#known-limitations).

### Quick start

```sh
cargo build
cargo run -- test-certs          # writes example certificates to reference_keys/
cargo run -- all                 # starts MASA, registrar, registrar-agent and pledge
curl -X POST http://localhost:3003/.well-known/brski/init   # bootstraps the pledge
```

`scripts/smoke-test.sh` does the same and checks that voucher, LDevID and status all went
through.

### Usage

```
Usage: open-brski <COMMAND>

Commands:
  registrar-agent
  registrar
  masa
  pledge
  all
  test-certs
  help             Print this message or the help of the given subcommand(s)
```

Each component reads its section of `Config.toml`. The default file works with the certificates
from `test-certs`:

```toml
mode = "PRM" # unspecified "other" mode not implemented

[masa]
ca_certificate = "reference_keys/masa/certificate-authority/vendor-ca.cert"
masa_certificate = "reference_keys/masa/signing-authority/vendor.cert"
masa_key = "reference_keys/masa/signing-authority/vendor.key"
registrar_ee_certificate = "reference_keys/registrar/signing-authority/registrar.cert"

[registrar]
ca_certificate = "reference_keys/registrar/certificate-authority/registrar-ca.cert"
ca_key = "reference_keys/registrar/certificate-authority/registrar-ca.key"
registrar_certificate = "reference_keys/registrar/signing-authority/registrar.cert"
registrar_key = "reference_keys/registrar/signing-authority/registrar.key"
reg_agt_ee_cert = "reference_keys/registrar-agent/registrar-agent.cert"
idevid_ca_certificate = "reference_keys/masa/certificate-authority/vendor-ca.cert"

[registrar_agent]
ee_certificate = "reference_keys/registrar-agent/registrar-agent.cert"
ee_key = "reference_keys/registrar-agent/registrar-agent.key"
registrar_certificate = "reference_keys/registrar/certificate-authority/registrar-ca.cert"
registrar_url = "http://localhost:3001"
bootstrap_serials = ["00-D0-E5-F2-00-02"]

[pledge]
idevid_certificate = "reference_keys/pledge/pledge.cert"
idevid_privkey = "reference_keys/pledge/pledge.key"
vendor_ca_certificate = "reference_keys/masa/certificate-authority/vendor-ca.cert"
idev_id = "00-D0-E5-F2-00-02"
```

Ports default to 3000 (MASA), 3001 (registrar), 3002 (pledge) and 3003 (registrar-agent).

### Trust model

Every signed artifact carries its signer's certificate in an x5c header. That certificate is
only accepted if it chains to a trust anchor from the receiver's configuration:

| Receiver | Artifact | Must chain to |
|---|---|---|
| Registrar | Pledge voucher request, enroll request | `idevid_ca_certificate` (manufacturer CA) |
| Registrar | agent-signed-data | `reg_agt_ee_cert`, itself issued by the registrar CA |
| MASA | Pledge voucher request inside the RVR | `ca_certificate` (vendor CA) |
| MASA | Registrar voucher request | the proximity certificate the pledge signed |
| Pledge | Voucher | `vendor_ca_certificate` |
| Pledge | LDevID, CA certificates | the voucher's pinned-domain-cert |

On top, serial numbers, nonces and the agent-signed-data are checked as in RFC 8995 section 5.5
and BRSKI-PRM. The registrar issues LDevIDs only for the key in the pledge's CSR, signed by its
CA and with the serial number from the verified IDevID.

### Known limitations

- **No TLS.** All components talk plain HTTP and listen on all interfaces. Run them only on an
  isolated test network.
- Endpoints other than voucher and enroll requests (status reports, CA certificates on the
  registrar) do not authenticate the caller.
- COSE vouchers carry no registrar signature: BRSKI-PRM specifies the countersigned voucher only
  for JWS. A COSE pledge therefore has no proof that the registrar holds the pinned domain's key.
- The pledge always announces CBOR/COSE, so the smoke test does not exercise the JWS path; unit
  tests in `crates/pledge-lib/tests/trust.rs` cover it.
- Revocation checks are not supported; vouchers that demand them are refused. Validity periods are only checked by servers and by
  pledges built with the `clock` feature.
- The MASA URI is taken from the configuration, not from the IDevID.
- Pledge discovery over mDNS is only simulated.
- The JWS implementation is not fully standard-conformant; CBOR/COSE is the main format.
- The servers depend on OpenSSL; `pledge-lib` does not.

### Repository layout

| Path | Content |
|---|---|
| `crates/open-brski` | The binary that runs all components |
| `crates/masa`, `crates/registrar`, `crates/registrar-agent`, `crates/pledge` | The four services |
| `crates/pledge-lib` | Pledge logic without OpenSSL, for use on devices |
| `crates/ietf-voucher`, `crates/brski-prm-artifacts`, `crates/signeable-payload` | Artifacts and their JWS/COSE signatures |
| `crates/common`, `crates/cli`, `crates/consts`, `crates/example-certs` | Shared code, configuration, test certificates |
| `experimental/` | Unmaintained work in progress, not built by CI (see below) |

#### Experimental: ESP32 pledge and Android registrar-agent

`experimental/esp32` is a pledge firmware for ESP32-S3 that talks to the registrar-agent over
Bluetooth LE. `experimental/flutter_app` with `experimental/flutter_bridge` is an Android
registrar-agent that uses the `registrar-agent` crate over FFI. Both were left unfinished in
2024. The firmware does not build against the current `pledge-lib`, which now needs trust
anchors the firmware does not pass yet; the Flutter app has not been tested since.

### Development

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-features
scripts/smoke-test.sh
```

CI runs these on every push and pull request, and also checks that every crate builds on its
own.

### Security

Please report vulnerabilities privately, see [SECURITY.md](SECURITY.md).
