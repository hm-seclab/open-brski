# Security policy

open-brski implements the trust decisions of BRSKI ([RFC 8995](https://datatracker.ietf.org/doc/rfc8995/))
and BRSKI-PRM ([draft-ietf-anima-brski-prm-23](https://datatracker.ietf.org/doc/draft-ietf-anima-brski-prm/)):
which voucher a pledge accepts, which pledge a registrar enrolls, which registrar a MASA issues a
voucher for. A mistake in one of these decisions is a security issue, even in a research
prototype.

## Reporting a vulnerability

Please **do not open a public issue.** Report privately through GitHub: **Security → Report a
vulnerability** in this repository, or directly at
<https://github.com/hm-seclab/open-brski/security/advisories/new>.

Include the affected commit or release, the component (pledge, registrar-agent, registrar, MASA
or one of the library crates), the data format (CBOR/COSE or JSON/JWS) and, if you can, the
artifact or request that triggers the problem.

You will get an answer within 14 days. We follow coordinated disclosure: fixes are developed in a
private security advisory and published together with it, at a date agreed with you. Reporters are
credited in the advisory unless they prefer otherwise.

## Acknowledgements

We thank the people who reported vulnerabilities to us:

- JiongHan Wang (王炯涵, [@Wang-jiong-han](https://github.com/Wang-jiong-han)), University of
  Science and Technology of China:
  [GHSA-h9gx-8hf8-6phv](https://github.com/hm-seclab/open-brski/security/advisories/GHSA-h9gx-8hf8-6phv),
  fixed in 0.2.0

## Supported versions

Only `main` and the latest release receive security fixes.

## Scope

open-brski is a research prototype for experiments and interoperability tests, not for production
use. Within that, we treat the following as vulnerabilities:

- A component accepts an artifact, certificate, voucher or TLS peer that the
  [threat model](#threat-model) below says it must reject. Examples: a pledge installs a domain
  trust anchor from a voucher that its manufacturer's MASA did not sign; the registrar issues an
  LDevID for a serial number the requester's IDevID does not carry; the MASA issues a voucher for
  a registrar the pledge was not shown.
- A crash, hang or resource exhaustion caused by network input: a request body, a signed artifact,
  a certificate or a TLS handshake.
- A private key leaks: into a log, a response, an artifact or an error message.

Not vulnerabilities, because they are documented design limits (see
[Known limitations](README.md#known-limitations) and [Transport security](README.md#transport-security)):

- COSE vouchers carry no registrar countersignature, so a COSE pledge has no proof that the
  registrar holds the key of the pinned domain.
- The link between registrar-agent and pledge is plain HTTP, and the registrar-agent's `/init`
  endpoint is plain HTTP without authentication, meant for loopback only.
- Peers are pinned by configuration; there is no enrollment of further registrar-agents and no
  sales integration on the MASA.
- An IDevID issued by the manufacturer CA chooses the MASA within `masa_url` and
  `masa_allowed_hosts`; the registrar then opens a TLS connection there. That the manufacturer
  (or whoever holds its CA key, RFC 8995 section 11.6.1) can pick among these hosts is not a
  vulnerability.
- No revocation checks (vouchers that demand them are refused); pledges check validity periods
  only when built with the `clock` feature.
- The registrar is not discovered.
- Pledge discovery over mDNS returns whatever anyone on the link advertises (see
  [Pledge discovery](#pledge-discovery-dns-sd-over-mdns)): a forged or hijacked advertisement
  that only makes the agent talk to the wrong host is not a vulnerability.
- The test keys in `reference_keys/` and the ones `open-brski test-certs` writes are public test
  material.
- Anyone who can read a component's configuration and key files controls that component.
- An on-path attacker who drops or delays traffic can stop a bootstrap.
- No freshness window: neither registrar nor MASA refuses a voucher request for its age (the
  specifications name none). A replayed request yields a voucher for a nonce the pledge has
  used up.
- The MASA does not tie the TLS client certificate to the signer of the RVR: one pinned
  registrar can pass on another registrar's complete, signed request.
- The servers limit request size, duration, requests in flight and the time to send a header,
  but not the number of open connections.
- Code under `experimental/` (ESP32 pledge, Android registrar-agent) is unmaintained and not built
  by CI.

## Threat model

### Assets

| Key | Held by | Used for |
|---|---|---|
| IDevID private key | pledge | signing voucher requests, enroll requests and status; the LDevID certifies the same key |
| Domain CA key (`ca_key`) | registrar | issuing LDevIDs |
| Registrar EE key (`registrar_key`) | registrar | TLS towards agent and MASA, signing registrar voucher requests, countersigning JWS vouchers |
| MASA key (`masa_key`) | MASA | signing vouchers and TLS towards the registrar |
| Registrar-agent EE key (`ee_key`) | registrar-agent | TLS towards the registrar, signing agent-signed-data |
| Vendor CA key | manufacturer, not part of any running component | issuing IDevIDs |
| MASA CA key | manufacturer, not part of any running component | issuing the MASA certificate, and nothing else |

The MASA does not load the vendor CA key: its configuration holds only the vendor CA *certificate*,
which it uses to verify IDevIDs. `open-brski test-certs` writes a vendor CA key to
`reference_keys/` only to create test certificates.

The MASA certificate comes from a CA of its own, and that CA is the pledge's trust anchor for
vouchers. If the pledge trusted the CA of the IDevIDs instead, the key of any single device could
sign vouchers for all others. A manufacturer that still uses one CA for both is covered by a second
check: the pledge refuses a voucher signer with a subject serialNumber, which every IDevID has
(RFC 8995 section 2.3.1), and warns at start. Any other certificate of that CA can then sign
vouchers, so a CA that issues only the MASA certificate remains the safe setup.

### Actors

- **On-path attacker on the pledge link.** Reads, changes, replays and injects anything between
  registrar-agent and pledge (HTTP here; Bluetooth LE in the experimental firmware). The pledge
  trusts nothing on this link that is not signed and anchored as described below.
- **Malicious registrar-agent.** An agent whose certificate is not one of the configured ones can
  not connect to the registrar and can not produce agent-signed-data the registrar accepts.
  Towards the pledge, any agent is an on-path attacker. The configured agents are trusted to
  decide which pledges to bootstrap: the registrar enrolls every pledge with a genuine IDevID
  that one of them vouches for and the MASA issued a voucher for. A configured agent may submit
  PVRs carrying another configured agent's agent-signed-data.
- **Foreign registrar or domain.** A registrar of another domain that the agent shows to the
  pledge, or that tries to take over a pledge with a voucher or LDevID of its own.
- **Foreign MASA.** A MASA of another manufacturer, or any party signing vouchers with a key that
  is not certified by the pledge's trust anchor for vouchers.
- **Malicious pledge.** A device without a genuine IDevID, or with a genuine IDevID that asks for
  more than its own enrollment (another serial number, a voucher for another device).

### Connections and what each side trusts

#### Registrar-agent → registrar (TLS 1.3, mutual)

- The agent trusts only `registrar_ca_certificate`, never the system root store
  (`crates/common/src/tls.rs`).
- The registrar accepts only the client certificates in `reg_agt_ee_cert` and `reg_agt_ee_certs`,
  compared byte for byte and only within their validity period. Another certificate from the same
  CA is refused. At start the registrar checks that each of them is issued by its domain CA and
  that their SubjectKeyIdentifiers are present and distinct.
- On top of TLS, the registrar checks each Pledge Voucher Request (PVR), see `check_pvr` in
  `crates/registrar/src/server/handlers/requestvoucher.rs`:
  1. The PVR's x5c chain ends in `idevid_ca_certificate` (the manufacturer CA). The PVR's
     `serial-number` equals the subject serialNumber of that IDevID.
  2. Its `agent-provided-proximity-registrar-cert` is a registrar certificate of this domain:
     it chains to `ca_certificate` and carries id-kp-cmcRA. BRSKI-PRM section 7.3 asks for "a
     registrar EE certificate signed by the same domain owner as the registrar EE certificate
     used to sign the RVR", to allow several registrars and certificate renewal. Section 12.2,
     which speaks of the registrar's own certificate, is satisfied in the single-registrar case;
     a PVR shown to another domain's registrar still fails, as its certificate does not chain to
     our CA. id-kp-cmcRA keeps agent certificates and LDevIDs of the domain out.
  3. Its `agent-signed-data` verifies with the public key of one of the configured agent
     certificates (from the configuration, not from the artifact's x5c), its `kid` is that
     certificate's SubjectKeyIdentifier in standard base64 (BRSKI-PRM section 7.3), and it names
     the same serial number. A missing or unknown kid, or a kid naming another agent, is refused.
  4. The agent-signed-data's `created-on` lies within the validity of that agent certificate and
     at most five minutes in the future, and the certificate is valid now (BRSKI-PRM section
     7.3: "still valid"), since the TLS peer may be another agent.
- After the MASA returned a voucher that passed the registrar's check (see below), the registrar
  records the pledge's serial number as accepted. The list lives in memory and its entries do
  not expire; after a restart a pledge has to request a voucher again.
- For a Pledge Enroll Request (PER) the registrar checks that the PER's x5c chain ends in
  `idevid_ca_certificate`, that this pledge is accepted (BRSKI-PRM section 7.4), and that the CSR is signed with the key it asks a certificate for
  (`crates/registrar/src/server/handlers/requestenroll.rs`). The LDevID is signed by the domain CA,
  certifies the key from the CSR, which must be ECDSA P-256, and carries the serial number from
  the verified IDevID, not one from the request. Of the CSR's subject only the first commonName
  is kept; requested extensions are ignored. The LDevID has no subjectAltName and no
  extendedKeyUsage, so it names no host and is no registrar certificate (no id-kp-cmcRA), and it
  is never valid longer than the domain CA (`crates/registrar/src/sign_cert.rs`).
- Voucher status (vStatus) must chain to `idevid_ca_certificate`, enroll status (eStatus) to the
  domain CA or the IDevID CA, and both must come from an accepted pledge (BRSKI-PRM sections 7.9
  and 7.10). Otherwise the registrar answers 403.

#### Registrar → MASA (TLS 1.3, mutual)

- The registrar trusts only `masa_ca_certificate`. The MASA accepts only the client
  certificates in `registrar_ee_certificate` and `registrar_ee_certificates`, byte for byte and
  within their validity.
- Which MASA (`crates/registrar/src/masa_url.rs`): the id-pe-masa-url extension of the PVR's
  IDevID (RFC 8995 sections 2.3.2 and 2.8), read only after the IDevID chained to
  `idevid_ca_certificate`; without the extension, or with `masa_url_override`, `masa_url`.
  Server-side request forgery: a pledge or a manufacturer CA in the wrong hands must not make
  the registrar connect to arbitrary hosts. So the URI must be `https`, without userinfo, query,
  fragment, control characters or a path other than `/.well-known/brski`, and its host and port
  must be those of `masa_url` or listed in `masa_allowed_hosts`; otherwise 403 and no
  connection. Redirects are not followed, and the TLS certificate must chain to
  `masa_ca_certificate` and match the host name, so an allowed host name that resolves
  elsewhere (DNS rebinding) yields only a failed handshake.
- The registrar signs the Registrar Voucher Request (RVR) with its EE key; the x5c carries its EE
  certificate and the domain CA certificate. Nonce, serial number and assertion are copied from
  the verified PVR, which travels along as `prior-signed-voucher-request`. `idevid-issuer` is the
  AuthorityKeyIdentifier of the PVR's IDevID (rfc8366bis section 6.1). `agent-sign-cert`
  carries the certificate of the agent that signed the agent-signed-data and the domain CA.
- The MASA checks the RVR, see `check_rvr` in `crates/masa/src/server/handlers/requestvoucher.rs`:
  1. The RVR's signature verifies with the key of its x5c leaf. The certificate the pledge
     signed as `agent-provided-proximity-registrar-cert` in the PVR is issued by one of the
     registrar's own CAs (the certificates on the validated path of check 4, above the
     registrar certificate) and carries id-kp-cmcRA, so the MASA only answers a registrar of
     the domain the pledge was shown (BRSKI-PRM section 7.3.1: "signed by the same domain
     owner"). If the x5c chain holds only the registrar certificate, that certificate is pinned
     and must be the one shown. "Chains to the pinned CA through certificates of the request"
     is not enough: the domain CA is whatever the requester puts on top of its chain, and it
     can issue a CA certificate with another domain's name and key under its own root. For the
     same reason a domain whose registrars come from different issuing CAs must send a chain
     that contains the CA that issued the certificate the pledge was shown.
  2. The prior-signed PVR's x5c chain ends in the vendor CA (`ca_certificate`).
  3. The serial numbers of RVR, PVR and IDevID subject are equal, the RVR nonce equals the PVR
     nonce, the nonce is 8 to 32 bytes long (rfc8366bis), and the RVR's `idevid-issuer` is that
     of the IDevID.
  4. The last certificate of the RVR's x5c chain must have issued the registrar certificate; it
     becomes the voucher's `pinned-domain-cert`. If the chain holds only the registrar
     certificate, that certificate is pinned.
  5. The registrar certificate carries the extended key usage id-kp-cmcRA (RFC 8995 section
     5.5.4).
  6. Agent proximity (BRSKI-PRM section 7.3.1): the first `agent-sign-cert` is issued by one of
     the registrar's own CAs (as in check 1; further certificates in `agent-sign-cert` are not
     used), the PVR's `agent-signed-data` verifies with its key, and it names the pledge's
     serial number.
- The voucher's serial number and nonce come from the pledge-signed PVR, not from the RVR. Its
  assertion is `agent-proximity`, set by the MASA after check 6, never copied from a request. The MASA signs it with `masa_key`, x5c carrying the MASA certificate.
- Every issued voucher is added to the MASA's audit-log for the device (RFC 8995 sections 5.6
  and 5.8; in memory only). `/.well-known/brski/requestauditlog` takes the same signed RVR,
  checks it with `check_rvr` and answers the JSON log, or 404 if the device is unknown or the
  requesting domain never owned it. The domainID is the pinned certificate's
  SubjectKeyIdentifier only if that is a hash of its key, else the SHA-256 fingerprint of the
  key (`common::pki::domain_id`): an identifier a domain could choose freely would let it read
  another domain's log and write into it. The same voucher request again (same domain and
  nonce) is recorded once.
- After the voucher the registrar posts its RVR to `requestauditlog` and forwards the voucher only
  if the log records it (its own domainID and the PVR's nonce,
  `crates/registrar/src/audit_log.rs`). Other domains, nonceless entries and truncation are logged
  as warnings. If the MASA has no audit-log endpoint, the registrar only warns.
- Before the registrar accepts the pledge and forwards anything, the MASA's answer must be a
  voucher whose signature verifies, that names the pledge and the nonce of the request, and
  that pins a certificate the registrar's own certificate chains to (`check_voucher`);
  otherwise 502. Whether the signer is the manufacturer's MASA, the registrar does not check: it
  relies on the TLS connection to the MASA. The pledge is the party that verifies that.
- Error responses of all services carry a short `text/plain; charset=utf-8` message (RFC 8995
  section 5.6). Only the reasons of the services' own checks go out; internal errors, paths and
  key material stay in the log (`crates/common/src/server_error.rs`).
- For JWS vouchers the registrar adds its own signature (BRSKI-PRM section 7.3.6). For COSE no
  countersigned format is specified (neither in BRSKI-PRM nor in
  draft-ietf-anima-constrained-voucher-32), so the voucher is passed on as the MASA signed it,
  minus unprotected x5bag/x5chain headers (cBRSKI section 6.8), which the signature does not
  cover.

#### Registrar-agent → pledge (plain HTTP)

As BRSKI-PRM specifies, there is no TLS on this link. Every artifact the pledge accepts is signed
and checked against an anchor it already has (`crates/pledge-lib/src/svr.rs`,
`crates/pledge-lib/src/ser.rs`, `crates/pledge/src/handlers/scac.rs`):

- **Trigger (tPVR).** Unauthenticated. The pledge answers with a PVR that it signs with its
  IDevID and that contains a fresh 128-bit random nonce and the registrar certificate from the
  trigger. A forged trigger therefore only produces a PVR naming the registrar the attacker chose;
  the MASA issues a voucher for that PVR to no other registrar.
- **Voucher.** Taken only in the pledge's own voucher format (415 otherwise), so the sender can
  not choose the format and with it the checks. The x5c chain of the signature must end in
  `vendor_ca_certificate`, the MASA's CA, and
  the signer must not be an IDevID (no subject serialNumber). The voucher must
  carry a `pinned-domain-cert`, the pledge's serial number and exactly the nonce of the pledge's
  outstanding request; the nonce is discarded once a voucher is accepted, so a voucher is never
  accepted twice. A voucher with `idevid-issuer` must name the AuthorityKeyIdentifier of the
  pledge's own IDevID. A voucher without nonce is refused when the pledge sent one, a voucher that
  demands revocation checks is refused, and a voucher with `expires-on` needs the `clock` feature.
  The registrar certificate from the trigger must chain to the voucher's `pinned-domain-cert`,
  and a JWS voucher must in addition carry a valid signature by a registrar certificate
  (id-kp-cmcRA) of that domain. A rejected voucher changes the pledge's state only before its
  first accepted one.
- **LDevID.** Must chain to the accepted voucher's `pinned-domain-cert`, carry the pledge's serial
  number and certify the pledge's own key.
- **CA certificates.** The signer's x5c chain must end in the accepted voucher's
  `pinned-domain-cert`, and the signer must be a registrar (id-kp-cmcRA) or the pinned
  certificate itself; an LDevID or agent certificate of the domain is refused. Each of the at
  most 16 CA certificates must be issued below the pinned certificate. A CA above it is taken
  only if the pinned certificate itself signed the list: that the pinned certificate's
  signature verifies with a CA's key says nothing about that CA, as a matching key can be
  computed for any ECDSA signature. Before a voucher is accepted, CA certificates are refused.

Certificate chains in `pledge-lib` are checked without OpenSSL and support ECDSA P-256 with
SHA-256 only (`crates/pledge-lib/src/trust.rs`). A chain has at most 8 certificates;
pathLenConstraint is enforced, and a certificate with a critical extension other than
basicConstraints, keyUsage, extendedKeyUsage and subjectAltName is refused, name constraints
among them.

Signed artifacts (`crates/signeable-payload`): a JWS with an unprotected header or more than 4
signatures is refused, a COSE object must carry its algorithm in the protected header and no
unknown critical header parameter, and x5c, x5chain and x5bag hold at most 16 certificates.

#### Pledge discovery (DNS-SD over mDNS)

The pledge advertises `<serial>._brski-pledge._tcp.local` (BRSKI-PRM section 6.1.2); with
`autodiscover` the agent browses for it (`crates/pledge/src/mdns.rs`,
`crates/registrar-agent/src/mdns.rs`). mDNS has no authentication: anyone on the link can
advertise any serial number at any address, or answer for a real pledge.

- Discovery only finds candidates. Which serial number a pledge has, and whether it is genuine,
  is decided by the signed PVR and PER: their x5c chain must end in the manufacturer CA and their
  serial number must be the IDevID's (see the registrar checks above). A host that advertises a
  foreign serial number cannot produce these artifacts.
- With `bootstrap_serials` set, the agent takes only those serial numbers; an empty list takes
  any advertised pledge, which an attacker can then add to the candidates.
- The browse is bounded: at most `autodiscover_timeout_ms` (validated, at most 10 s) and at most
  `autodiscover_max_pledges` pledges (at most 1024). Instance names outside RFC 6763 (control
  characters, more than 63 octets), other service types, answers without a usable address and
  further answers for an already found serial number are dropped.
- An attacker on the link can hide a pledge or redirect the agent to another host, which stops
  bootstrapping (denial of service, as for any on-path attacker); the agent falls back to
  `pledge_url` only if nothing is found.
- Advertising reveals the pledge's serial number to the link (BRSKI-PRM section 12.4). The
  pledge answers browses as well as queries for its own name; `mdns_advertise = false` turns
  both off. With the default `bind_address` of `127.0.0.1` it announces itself on loopback only.
  A pledge bound to one address runs its responder on the interface of that address alone and
  reads no mDNS packets from the others.

#### Operator → registrar-agent (`/init`, plain HTTP)

No authentication. Every service listens on `127.0.0.1` unless `bind_address` is set; keep the
registrar-agent there.

### Rule for all signed artifacts

The signature of an artifact is checked with the key from its own x5c header, and that proves
nothing by itself. The x5c chain is then checked against an anchor from the receiver's
configuration or from the accepted voucher. Where the receiver already knows the signer's key
(agent-signed-data on the registrar, the registrar countersignature on the pledge), that key is
passed to the verifier, which then uses only that key, whatever the x5c header says
(`crates/signeable-payload/src/jws/josekit.rs`, `crates/signeable-payload/src/cose/cose.rs`).
A COSE RVR has its certificates in an unprotected x5bag, as cBRSKI prescribes: the verifier
takes the bag certificate whose key verifies the signature and returns the path from it as the
chain to check. The bag is not covered by the signature, so it proves nothing beyond that key;
trust again comes only from the chain check against the configured anchor.

## Repository security measures

- **Workflows.** Every action is pinned to a commit SHA. Workflows run with read-only `contents`
  permission by default and without persisted checkout credentials. [zizmor](https://github.com/zizmorcore/zizmor)
  analyses the workflows on every pull request.
- **Dependencies.** `cargo deny check` runs in CI on every change and weekly
  (`.github/workflows/audit.yml`) with the policy in `deny.toml`: every RustSec advisory fails the
  build, including unmaintained and unsound crates and yanked versions; exceptions are listed in
  `deny.toml` with a reason. Only permissive licenses are allowed, crates come only from crates.io
  (no git dependencies) and wildcard version requirements are refused.
- **Static analysis.** CodeQL (`security-extended` queries) analyses the Rust code and the
  workflows on every pull request, on `main` and weekly.
- **OpenSSF Scorecard** runs on every push to `main` and weekly; results are published to
  [scorecard.dev](https://scorecard.dev/viewer/?uri=github.com/hm-seclab/open-brski).
- **Dependabot** opens weekly update pull requests for crates and actions, with a cooldown of 7
  days after a release. Security updates come immediately.
- **Review.** `main` accepts changes only through pull requests, and a maintainer reviews every
  one (`.github/CODEOWNERS`, [GOVERNANCE.md](GOVERNANCE.md)). Changes to verification code must
  say which key or trust anchor they use and add a test with an artifact that must be rejected
  ([CONTRIBUTING.md](CONTRIBUTING.md)).
- **Releases** carry GitHub build provenance and an SBOM attestation. Verify a downloaded artifact
  with:

  ```sh
  gh attestation verify <file> --repo hm-seclab/open-brski
  ```

## How it is tested

- **Rejection tests.** Each trust decision has unit tests with forged inputs that must be refused:
  - `crates/registrar/src/server/handlers/requestvoucher.rs`: PVR with an IDevID from another CA,
    mismatching serial number, foreign proximity certificate, agent-signed-data from another
    agent, for another pledge, or missing.
  - `crates/masa/src/server/handlers/requestvoucher.rs`: RVR from a registrar the pledge was not
    shown, a foreign CA on top of the shown registrar, a PVR from a foreign IDevID, a missing PVR,
    swapped serial number or nonce, a missing or foreign `idevid-issuer`.
  - `crates/registrar/src/audit_log.rs`: an audit-log that does not record the voucher for this
    domain and nonce.
  - `crates/common/src/server_error.rs`: error bodies are plain text without internal details.
  - `crates/registrar/src/sign_cert.rs`: the LDevID certifies the CSR's key, is signed by the
    domain CA and carries the IDevID's serial number.
  - `crates/pledge-lib/tests/trust.rs`: vouchers from a foreign MASA, for another pledge, for an
    earlier request, without nonce or naming another `idevid-issuer`; JWS vouchers countersigned by another domain or not at all;
    LDevIDs from another domain, for another key or serial number.
  - `crates/pledge/src/handlers/scac.rs`: CA certificates before a voucher was accepted.
  - `crates/signeable-payload/tests/trusted_key.rs`: a trusted key wins over an attacker's x5c, for
    COSE and JWS; malformed COSE input is an error, not a panic.
  - `crates/common/src/pki.rs`: chains to a foreign CA, also with that CA shipped as intermediate.
  - `crates/common/src/tls.rs`: client certificates other than the pinned one, or outside their
    validity.
- **End-to-end.** `scripts/smoke-test.sh` starts MASA, registrar, registrar-agent and pledge,
  bootstraps the pledge once with CBOR/COSE and once with JSON/JWS, and checks that voucher,
  LDevID and status went through. CI runs it on every change.
- **Fuzzing.** cargo-fuzz targets for the parsers that take network input live under `fuzz/`;
  `.github/workflows/fuzz.yml` runs them nightly.

Run the tests locally:

```sh
cargo test --workspace --all-features
scripts/smoke-test.sh
```
