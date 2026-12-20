<img src="openbrski-logo.png" width="380" alt="Open BRSKI Logo; A Lock Icon with multiple connecting lines extending from each vertical plane">

[![CI](https://github.com/hm-seclab/open-brski/actions/workflows/ci.yml/badge.svg)](https://github.com/hm-seclab/open-brski/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/hm-seclab/open-brski/badge)](https://scorecard.dev/viewer/?uri=github.com/hm-seclab/open-brski)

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
masa_url = "https://localhost:3000"
masa_ca_certificate = "reference_keys/masa/certificate-authority/vendor-ca.cert"

[registrar_agent]
ee_certificate = "reference_keys/registrar-agent/registrar-agent.cert"
ee_key = "reference_keys/registrar-agent/registrar-agent.key"
registrar_certificate = "reference_keys/registrar/signing-authority/registrar.cert"
registrar_ca_certificate = "reference_keys/registrar/certificate-authority/registrar-ca.cert"
registrar_url = "https://localhost:3001"
pledge_url = "http://localhost:3002"
bootstrap_serials = ["00-D0-E5-F2-00-02"]
autodiscover = false # true: find the pledge via mDNS, pledge_url is the fallback

[pledge]
idevid_certificate = "reference_keys/pledge/pledge.cert"
idevid_privkey = "reference_keys/pledge/pledge.key"
vendor_ca_certificate = "reference_keys/masa/certificate-authority/vendor-ca.cert"
idev_id = "00-D0-E5-F2-00-02"
mdns_advertise = true # as 00-D0-E5-F2-00-02._brski-pledge._tcp.local
```

Ports default to 3000 (MASA), 3001 (registrar), 3002 (pledge) and 3003 (registrar-agent). Every
service listens on `127.0.0.1` unless its section sets `bind_address`. The pledge's
`data_format` is `cbor` (COSE) or `json` (JWS); `scripts/smoke-test.sh` runs both.

### Media types and open-brski extensions

Content-Type and Accept are compared by type and subtype, case-insensitively; Accept may list
several types with weights. Without Accept every endpoint answers in its default type, as
BRSKI-PRM prescribes for the pledge. The Enroll-Response is a certs-only PKCS#7
(`application/pkcs7-mime; smime-type=certs-only`), base64-encoded as in EST (RFC 7030 as updated
by RFC 8951); the pledge also accepts plain DER. At `requestenroll` the registrar takes Accept
`application/pkcs7-mime` as well as the PER's type, which BRSKI-PRM section 7.4 names.

Two pledge endpoints are not part of BRSKI-PRM: `GET /.well-known/brski/dif` returns the
pledge's data format (`application/json` or `application/cbor`), and `GET /.well-known/brski/pi`
the signature formats it uses. If a pledge answers 404 there, the registrar-agent falls back to
`pledge_data_format` from its `[registrar_agent]` section (`json` by default) and to the
signature format that goes with it (JWS for JSON, COSE for CBOR).

#### Pledge discovery (mDNS)

BRSKI-PRM section 6.1.2 makes DNS-SD over mDNS the minimum discovery of pledges:

- The pledge advertises the Service Instance Name `<idev_id>._brski-pledge._tcp.local` with
  its HTTP port in the SRV record and an empty TXT record (BRSKI-PRM defines no TXT keys). The
  service name `brski-pledge` is the one BRSKI-PRM section 10.2 registers. `mdns_advertise`
  (default `true`) switches this off. `idev_id` must then be a valid DNS-SD instance name: at
  most 63 octets of UTF-8, no control characters (RFC 6763 section 4.1.1).
- What is advertised follows `bind_address`. With the default `127.0.0.1` the pledge announces
  itself on loopback only, so only an agent on the same host finds it. With a specific address
  it announces that address on its interface; with `0.0.0.0` or `::` all addresses of the
  host's interfaces (IPv4 only for `0.0.0.0`).
- The registrar-agent browses `_brski-pledge._tcp.local` when `autodiscover = true` (default
  `false`). With `bootstrap_serials` set, it takes only pledges with these serial numbers and
  stops as soon as it has all of them; with an empty list it takes every pledge it finds. The
  browse ends after `autodiscover_timeout_ms` (default 3000, 100 to 60000) or at
  `autodiscover_max_pledges` pledges (default 16, 1 to 1024). The pledge URL is
  `http://<address>:<port>` from the answer, IPv4 preferred; IPv6 link-local addresses are
  skipped.
- If discovery is off, fails or finds nothing, the agent uses `pledge_url` with
  `bootstrap_serials` as before.

Discovery only names candidates: anyone on the link can advertise any serial number. Trust comes
from the signed artifacts, see [Trust model](#trust-model).

mDNS needs incoming UDP on port 5353. With the macOS application firewall on, a freshly built
`open-brski` binary gets no incoming packets until it is allowed, and discovery then finds
nothing. `scripts/smoke-test.sh` therefore accepts the fallback to `pledge_url` in its mDNS run
unless `SMOKE_REQUIRE_MDNS=1` is set; `cargo test -p registrar-agent --test mdns_discovery --
--ignored` runs the discovery test on loopback.

### Transport security

| Connection | Protection |
|---|---|
| Registrar-agent → registrar | TLS 1.3, mutual: the agent trusts only `registrar_ca_certificate`; the registrar accepts only the certificate in `reg_agt_ee_cert` |
| Registrar → MASA | TLS 1.3, mutual: the registrar trusts only `masa_ca_certificate`; the MASA accepts only `registrar_ee_certificate` |
| Registrar-agent → pledge | plain HTTP, as in BRSKI-PRM: every artifact is signed and checked as below |
| Operator → registrar-agent (`/init`) | plain HTTP on loopback |

The registrar uses its EE certificate for TLS and for signing (BRSKI-PRM section 6.3). The system
root store is never used.

### Trust model

Every signed artifact carries its signer's certificate in an x5c header. That certificate is
only accepted if it chains to a trust anchor from the receiver's configuration:

| Receiver | Artifact | Must chain to |
|---|---|---|
| Registrar | Pledge voucher request, enroll request | `idevid_ca_certificate` (manufacturer CA) |
| Registrar | agent-signed-data | `reg_agt_ee_cert`, itself issued by the registrar CA |
| MASA | Pledge voucher request inside the RVR | `ca_certificate` (vendor CA) |
| MASA | Registrar voucher request | signed by the proximity certificate the pledge signed; the MASA pins the domain CA on top of that chain |
| Pledge | Voucher (MASA signature) | `vendor_ca_certificate` |
| Pledge | Voucher (registrar signature, JWS) | the voucher's pinned-domain-cert, signed by the registrar certificate from the PVR trigger |
| Pledge | LDevID, CA certificates | the voucher's pinned-domain-cert |

On top, serial numbers, nonces and the agent-signed-data are checked as in RFC 8995 section 5.5
and BRSKI-PRM. The registrar issues LDevIDs only for the key in the pledge's CSR, signed by its
CA and with the serial number from the verified IDevID.

### Known limitations

- COSE vouchers carry no registrar signature: BRSKI-PRM specifies the countersigned voucher only
  for JWS. A COSE pledge therefore has no proof that the registrar holds the pinned domain's key.
- Peers are pinned by configuration (one registrar-agent per registrar, one registrar per MASA).
  There is no enrollment of further agents and no sales integration on the MASA.
- Revocation checks are not supported; vouchers that demand them are refused. Validity periods
  are only checked by servers and by pledges built with the `clock` feature.
- The MASA URI is taken from the configuration, not from the IDevID.
- Pledge discovery browses the service type and resolves the instances it finds; mdns-sd offers
  no query for a single instance name, so a pledge that answers only queries naming its serial
  number (BRSKI-PRM section 12.4) is not found. The pledge in turn always answers browses.
- The servers depend on OpenSSL; `pledge-lib` does not.
- The MASA audit-log (RFC 8995 section 5.8) is kept in memory: it starts empty with every MASA
  start, holds at most 1024 entries per device and never returns a `Location` URL. The registrar
  fetches it right after the voucher instead of after the voucher status telemetry.
- The registrar keeps the list of accepted pledges in memory. After a restart, a pledge has to
  request a voucher again before it can enroll or report status.
- The pledge status query (`qps`) is verified only with the key from its own x5c, and the answer
  is always the factory-default status. It does not follow the BRSKI-PRM status model yet.
- Not yet interoperable with other BRSKI-PRM implementations: several binary fields are encoded
  as integer arrays instead of base64, and the enroll response is a bare certificate instead of a
  PKCS#7 certs-only message.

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

### Releases

[Releases](https://github.com/hm-seclab/open-brski/releases) carry the `open-brski` binary for
Linux (x86_64 and aarch64) as `open-brski-<version>-<target>.tar.gz`, a CycloneDX SBOM per
archive and `SHA256SUMS`. Each archive has a build provenance and an SBOM attestation, so you
can check that it was built by this repository's release workflow from the tagged commit:

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify open-brski-<version>-x86_64-unknown-linux-gnu.tar.gz -R hm-seclab/open-brski
gh attestation verify open-brski-<version>-x86_64-unknown-linux-gnu.tar.gz -R hm-seclab/open-brski \
  --predicate-type https://cyclonedx.org/bom
```

A release is built by `.github/workflows/release.yml` when a tag `v<version>` matching the
workspace version is pushed.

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

Reporting vulnerabilities, threat model and how open-brski is tested: see [SECURITY.md](SECURITY.md).
