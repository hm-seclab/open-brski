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
# reg_agt_ee_certs = ["agent-2.cert", "agent-3.cert"] # further registrar-agents, see below
idevid_ca_certificate = "reference_keys/masa/certificate-authority/vendor-ca.cert"
masa_url = "https://localhost:3000" # fallback if the IDevID names no MASA
# masa_url_override = false # true: always masa_url, ignore the IDevID
# masa_allowed_hosts = ["masa.example.com"] # MASA hosts an IDevID may name besides masa_url
masa_ca_certificate = "reference_keys/masa/certificate-authority/masa-ca.cert"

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
vendor_ca_certificate = "reference_keys/masa/certificate-authority/masa-ca.cert"
idev_id = "00-D0-E5-F2-00-02"
mdns_advertise = true # as 00-D0-E5-F2-00-02._brski-pledge._tcp.local
```

#### Registrar: MASA and registrar-agents

The registrar takes the MASA from the pledge's IDevID, from the MASA URI extension
id-pe-masa-url (RFC 8995 sections 2.3.2 and 2.8). A value without slash is the authority
(`host[:port]`), with `https://` and `/.well-known/brski` implied; a full URI must be `https`,
without userinfo, query or fragment, and its path empty or `/.well-known/brski`. `masa_url` is the
fallback for IDevIDs without the extension; `masa_url_override = true` uses it for every pledge
(the override RFC 8995 section 5.4 allows). The registrar contacts only the host and port of
`masa_url` and those in `masa_allowed_hosts` (`host` means port 443), follows no redirects, and
the MASA's TLS certificate must chain to `masa_ca_certificate` and match the host name. An IDevID
naming any other MASA is refused with 403. The example IDevID names `localhost:3000`.

Several registrar-agents may work for one registrar (BRSKI-PRM section 6.3): `reg_agt_ee_cert` and
every certificate in `reg_agt_ee_certs` are accepted as TLS clients, and the agent-signed-data in
a PVR must be signed by one of them and name it by its `kid`, the SubjectKeyIdentifier in
standard base64 (BRSKI-PRM sections 7.1.1.1.2 and 7.3). All must be issued by `ca_certificate`
and have distinct SubjectKeyIdentifiers. The RVR's `agent-sign-cert` carries the agent that
signed. A PVR may show the pledge any registrar certificate of the domain (issued by
`ca_certificate`, with id-kp-cmcRA), not only this registrar's own (BRSKI-PRM section 7.3).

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

#### CBOR/COSE mode

The COSE mode follows draft-ietf-anima-constrained-voucher-32 (cBRSKI) and
draft-ietf-anima-rfc8366bis-39:

- Voucher and voucher-request are YANG-CBOR (RFC 9254) with the SIDs of rfc8366bis-39 sections
  8.5 and 9.4: the container keyed by its SID (2451, 2501), the leaves by SID delta, `assertion`
  as its enum value. That includes the BRSKI-PRM leaves agent-provided-proximity-registrar-cert
  (2515), agent-sign-cert (2516) and agent-signed-data (2517). Output always uses SIDs; input
  may use SIDs, absolute SIDs (tag 47), names or a mix, as the draft's section 15.2.2 requires.
  agent-sign-cert stays an array of certificates, as BRSKI-PRM section 7.3.4.1 refines it for
  JSON; a single byte string is read as one certificate.
- Signatures are tagged COSE_Sign1 (RFC 9052) with `alg` protected. The PVR carries the IDevID
  chain in a protected x5chain, because in BRSKI-PRM the registrar has no TLS client
  certificate to identify the pledge (cBRSKI allows this for vendor-specific cases). The RVR
  carries the registrar's chain and the PVR's chain in an unprotected x5bag (cBRSKI section
  9.2.1); the verifier finds the signer in the bag by its key. The MASA puts its chain into a
  protected x5bag, since the pledge stores only the vendor trust anchor (section 9.2.3). Before
  forwarding a COSE voucher the registrar removes unprotected x5bag/x5chain (section 6.8).
- Media types: `application/voucher+cose` for vouchers and voucher-requests, as the draft
  registers it (IANA has it provisionally, with CoAP Content-Format 836). BRSKI-PRM defines its
  other artifacts (status, PER, wrapped CA certificates, agent-signed-data) only as JWS with
  `application/jose+json`; their COSE counterpart here is `application/cose;
  cose-type="cose-sign1"` (RFC 9052 section 2). `application/cose+cbor`, which earlier versions
  sent, is still accepted on input. The payload of these artifacts is CBOR keyed by the JSON
  member names, like the cBRSKI status telemetry (Appendix B); no SIDs exist for them.
- The HTTP Content-Type is set per artifact and no longer copied into a `cty` header: `cty`
  describes the payload (RFC 7515 section 4.1.10, RFC 9052 section 3.1), not the signed object.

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
  browse ends after `autodiscover_timeout_ms` (default 3000, 100 to 10000) or at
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
| Registrar-agent → registrar | TLS 1.3, mutual: the agent trusts only `registrar_ca_certificate`; the registrar accepts only the certificates in `reg_agt_ee_cert` and `reg_agt_ee_certs` |
| Registrar → MASA | TLS 1.3, mutual: the registrar trusts only `masa_ca_certificate` and connects only to allowed MASA hosts; the MASA accepts only `registrar_ee_certificate` and `registrar_ee_certificates` |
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
| Registrar | agent-signed-data | the configured agent certificate its `kid` names, itself issued by the registrar CA |
| Registrar | Proximity registrar certificate in the PVR | `ca_certificate` (registrar CA), with id-kp-cmcRA |
| MASA | Pledge voucher request inside the RVR | `ca_certificate` (vendor CA) |
| MASA | Registrar voucher request | signed by a registrar (id-kp-cmcRA) of the domain the pledge was shown: the proximity certificate the pledge signed and the agent certificate must be issued by a CA of the registrar's own chain; the MASA pins the top of that chain |
| Registrar | Voucher from the MASA | must name the pledge and the nonce of the request and pin a certificate the registrar's own certificate chains to, before the pledge is accepted |
| Pledge | Voucher (MASA signature) | `vendor_ca_certificate`: the MASA's own CA, not the one that issues IDevIDs |
| Pledge | Voucher (registrar signature, JWS) | the voucher's pinned-domain-cert, signed by a registrar certificate (id-kp-cmcRA) of the domain the PVR trigger showed |
| Pledge | LDevID | the voucher's pinned-domain-cert or a CA certificate installed from it |
| Pledge | CA certificates | signed by a registrar (id-kp-cmcRA) under the voucher's pinned-domain-cert, each CA issued below that certificate |

On top, serial numbers, nonces and the agent-signed-data are checked as in RFC 8995 section 5.5
and BRSKI-PRM. The registrar issues LDevIDs only for the key in the pledge's CSR (ECDSA P-256),
signed by its CA, with the serial number from the verified IDevID and the commonName of the CSR,
and without subjectAltName or extendedKeyUsage.

### Known limitations

- COSE vouchers carry no registrar signature: BRSKI-PRM specifies the countersigned voucher only
  for JWS, and cBRSKI (draft-ietf-anima-constrained-voucher-32) defines none either. A COSE pledge
  therefore has no proof that the registrar holds the pinned domain's key.
- Peers are pinned by configuration (a list of registrar-agents per registrar, a list of
  registrars per MASA). There is no enrollment of further agents and no sales integration on the MASA.
- Revocation checks are not supported; vouchers that demand them are refused. Validity periods
  are only checked by servers and by pledges built with the `clock` feature.
- Pledge discovery browses the service type and resolves the instances it finds; mdns-sd offers
  no query for a single instance name, so a pledge that answers only queries naming its serial
  number (BRSKI-PRM section 12.4) is not found. The pledge in turn always answers browses.
- The servers depend on OpenSSL; `pledge-lib` does not.
- The MASA audit-log (RFC 8995 section 5.8) is kept in memory: it starts empty with every MASA
  start, holds at most 1024 entries per device and never returns a `Location` URL. The registrar
  fetches it right after the voucher instead of after the voucher status telemetry.
- The registrar keeps the list of accepted pledges in memory. After a restart, a pledge has to
  request a voucher again before it can enroll or report status.
- Interoperability has not been tested against an independent BRSKI-PRM implementation yet;
  the artifacts follow draft-ietf-anima-brski-prm-23.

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
