# Example artifacts from the specifications

Interoperability evidence: the examples published in the drafts, fed through open-brski's
own code paths. The JSON files are the figures as printed, unfolded per RFC 8792 (single
backslash rule) and with the page headers and footers removed, then re-indented. The values
of `payload`, `protected` and `signature` are unchanged, so every signature verifies as in
the draft.

| File | Source |
|------|--------|
| `prm23-fig53-pvr.json` | draft-ietf-anima-brski-prm-23, Appendix A.1, Figure 53 (PVR) |
| `prm23-fig54-rvr.json` | draft-ietf-anima-brski-prm-23, Appendix A.2, Figure 54 (RVR) |
| `prm23-fig55-voucher.json` | draft-ietf-anima-brski-prm-23, Appendix A.3, Figure 55 (voucher, MASA only) |
| `prm23-fig56-voucher-countersigned.json` | draft-ietf-anima-brski-prm-23, Appendix A.4, Figure 56 (voucher, MASA and registrar) |
| `prm23-fig10-agent-signed-data.json` | draft-ietf-anima-brski-prm-23, section 7.1.1.1.1, Figure 10 |
| `prm23-fig11-asd-header.json` | section 7.1.1.1.2, Figure 11 (JWS Protected Header of agent-signed-data) |
| `prm23-fig13-pvr-data.json` | section 7.1.2.1, Figure 13 |
| `prm23-fig17-csr-data.json` | section 7.2.2.1, Figure 17 |
| `prm23-fig18-per-header.json` | section 7.2.2.2, Figure 18 |
| `prm23-fig21-rvr-data.json` | section 7.3.4.1, Figure 21 |
| `prm23-fig22-voucher-data.json` | section 7.3.5, Figure 22 (captioned "JSON RVR Data Example") |
| `prm23-fig28-ca-data.json` | section 7.5.2.1, Figure 28 |
| `prm23-fig29-cacerts-header.json` | section 7.5.2.2, Figure 29 (captioned "... within PER") |
| `prm23-fig32-vstatus-success.json`, `prm23-fig33-vstatus-failure.json` | section 7.6.2.1, Figures 32, 33 |
| `prm23-fig34-vstatus-header.json` | section 7.6.2.2, Figure 34 |
| `prm23-fig38-estatus-success.json`, `prm23-fig39-estatus-failure.json` | section 7.8.2.1, Figures 38, 39 |
| `prm23-fig40-estatus-header.json` | section 7.8.2.2, Figure 40 |
| `prm23-fig46-tstatus-data.json` | section 7.11.1.1, Figure 46 |
| `prm23-fig47-tstatus-header.json` | section 7.11.1.2, Figure 47 |
| `prm23-fig50-pstatus-bootstrap.json`, `prm23-fig51-pstatus-operation.json` | section 7.11.2.1, Figures 50, 51 |
| `prm23-fig52-pstatus-header.json` | section 7.11.2.2, Figure 52 |
| `jws16-fig4-pvr.json` | draft-ietf-anima-jws-voucher-16, section 8.1, Figure 4 (PVR) |
| `jws16-fig5-rvr.json` | draft-ietf-anima-jws-voucher-16, section 8.2, Figure 5 (RVR); a page break inside the folded payload is removed |
| `jws16-fig6-voucher.json` | draft-ietf-anima-jws-voucher-16, section 8.3, Figure 6 (voucher) |

The section 7 figures carry placeholders such as `"base64encodedvalue=="`; only their member
names and value types are compared.

Trust anchors in `certs/`, as the examples' x5c headers carry only the end-entity
certificate:

| File | Source |
|------|--------|
| `jws16-manufacturerca.pem` | draft-ietf-anima-jws-voucher-16, section 8.1/8.3: issuer of the IDevID and the MASA certificate |
| `jws16-mysiteca.pem` | draft-ietf-anima-jws-voucher-16, section 8.2: issuer of the registrar certificates, the pinned-domain-cert of Figure 6 |
| `prm05-testca.pem` | draft-ietf-anima-brski-prm-05; byte-identical to the pinned-domain-cert of brski-prm-23 Figures 55 and 56. Issuer of the registrar certificates in Figures 53, 54, 56 |
| `prm05-testpushmodelca.pem` | draft-ietf-anima-brski-prm-05: issuer of the agent-sign-cert in brski-prm-23 Figure 54, issued by TestCA |

The issuer of the brski-prm-23 IDevID and MASA certificates ("JingJingTestCA") is not
published in any draft revision; tests pin those end-entity certificates instead.
