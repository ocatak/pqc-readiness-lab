# PQC migration tooling landscape (December 2026)

What exists for *checking* and *inventorying* post-quantum readiness, which of it this lab
integrates, and what each tool can and cannot see. Versions are the ones pinned in
`images/tools/Dockerfile`.

## 1. Network assessment (TLS / SSH endpoints)

| Tool | Lab | Protocols | What it reports about PQC | Notes |
|---|---|---|---|---|
| [testssl.sh](https://github.com/testssl/testssl.sh) 3.3dev | yes | TLS (+STARTTLS) | `FS_KEMs`: every hybrid and pure ML-KEM group | KEM support added for draft-kwiatkowski-tls-ecdhe-mlkem; PQ does not change its rating |
| [sslyze](https://github.com/nabla-c0d3/sslyze) 7.0 | yes | TLS | `supported_post_quantum_groups` | Earlier versions bundled a pre-ML-KEM OpenSSL and saw nothing |
| [pqcscan](https://github.com/anvilsecure/pqcscan) 0.8 (Anvil Secure) | yes | TLS, SSH | hybrid / pure PQC algorithms, JSON + HTML report | TLS 1.3 only |
| [pqaudit](https://github.com/YasogaN/pqaudit) 0.4 | yes | TLS (+STARTTLS) | negotiated group, HRR to hybrid, score vs NIST IR 8547 / CNSA 2.0, CBOM + SARIF | Only reports the negotiated group, not the full list |
| [qprobe](https://www.npmjs.com/package/@quantakrypto/qprobe) 0.12 (quantakrypto) | yes | TLS, SSH, SMTP, IMAP, POP3, PostgreSQL | hybrid selected y/n, cert posture, CBOM | Requires ownership attestation; tests X25519MLKEM768 only |
| [ssh-audit](https://github.com/jtesta/ssh-audit) 3.9 | yes | SSH | full KEX list, warns on non-PQ KEX | |
| nmap `ssl-enum-ciphers` / `ssh2-enum-algos` | yes | TLS, SSH | SSH KEX list; TLS groups only classical | Negative control for TLS |
| [sslscan](https://github.com/rbsec/sslscan) (Debian) | yes | TLS | key-exchange groups it knows | Negative control in older builds |
| Cloudflare Radar / DigiCert PQC checker | no | TLS | hybrid y/n | Web services, cannot reach a private lab |

## 2. Code, files and CBOM (inventory)

| Tool | Lab | Scope | Notes |
|---|---|---|---|
| [qscan](https://www.npmjs.com/package/@quantakrypto/qscan) 0.12 | yes | Source code (many languages) + configs; JSON, SARIF, CycloneDX CBOM; can merge external CBOMs | Used in `make code` and `make cbom` |
| [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) 1.1.2 (PQCA) | yes | Certificates, keys, OpenSSL and java.security config in directories / container images | Used in `make cbom` |
| [sonar-cryptography / CBOMkit-hyperion](https://github.com/PQCA/sonar-cryptography) (PQCA) | no | Java, Python, Go source via SonarQube | Needs a SonarQube server; candidate for a later lab profile |
| [CBOMkit / coeus](https://github.com/PQCA/cbomkit) | no | CBOM viewer + compliance checks | Can open the CBOMs `make cbom` produces |
| pqc-posture 0.3.0 / 0.4.0 (PyPI) | no | Regex code scanner | Both releases fail on import (`No module named 'html_report'`, Dec 2026) |
| [qryx](https://pkg.go.dev/github.com/TAIPANBOX/qryx) | no | Code, binaries, containers, TLS, certificates, cloud KMS -> CBOM | Not yet integrated |

## 3. Libraries and stacks (hybrid key exchange by default?)

| Stack | Hybrid ML-KEM | Default? |
|---|---|---|
| OpenSSL 3.5+ | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, pure ML-KEM; ML-DSA, SLH-DSA | Yes (X25519MLKEM768 strictly preferred) |
| BoringSSL / AWS-LC / s2n-tls | yes | Yes in Chrome, AWS endpoints |
| Go `crypto/tls` | X25519MLKEM768 | Yes since Go 1.24; ML-DSA proposed for Go 1.27 |
| rustls | X25519MLKEM768 (aws-lc-rs) | Yes since 0.23.22 |
| Java JSSE | X25519MLKEM768 | Yes from JDK 27 (JEP 527); JDK 21 and earlier classical |
| Node.js / Python / curl | whatever the linked OpenSSL offers | Yes when linked against OpenSSL 3.5 |
| GnuTLS | with leancrypto (3.8.9+) | Depends on build |
| wolfSSL | ML-KEM incl. MQTT, (D)TLS 1.3 | Configurable |
| Botan 3.7+, liboqs / oqs-provider, Bouncy Castle | yes | Library-specific |
| OpenSSH | sntrup761x25519 (9.0 default), mlkem768x25519 (9.9, default in 10.0) | 10.1 warns on non-PQ KEX |

`make clients` measures the defaults of the stacks installed in the tools image directly.

## 4. Standards the lab follows

- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)
- draft-ietf-tls-ecdhe-mlkem (X25519MLKEM768 = 0x11EC, SecP256r1MLKEM768 = 0x11EB, SecP384r1MLKEM1024 = 0x11ED)
- draft-ietf-tls-mlkem (pure ML-KEM: 0x0200 / 0x0201 / 0x0202)
- RFC 10042, ML-KEM hybrids for SSH (mlkem768x25519-sha256, mlkem768nistp256-sha256, mlkem1024nistp384-sha384)
- EU Coordinated Implementation Roadmap: start by end of 2026, high-risk use cases by end of 2030, everything by end of 2035

## 5. Related measurement and tooling studies

- *Nothing Breaks: No Single Peer Can Soundly Gate Post-Quantum Delivery* (arXiv 2609.07849): testssl.sh and ssh-audit name PQ groups, but PQ does not affect their grades
- *Detecting Post-Quantum and Hybrid TLS Deployments via Raw TLS Record Inspection* (IACR ePrint 2026/834): false-positive failure mode of subprocess-based probing
- Large-scale TLS readiness scans: arXiv 2606.16473 (32,011 domains), arXiv 2611.09707 (X25519MLKEM768 in 2.6% of connections)
- *Operationalising Post Quantum TLS* (arXiv 2605.17955): zero hybrid adoption in 8,443 public nginx configs

## 6. Observations from validating the adapters (before the first Docker run)

These come from the local validation environment (OpenSSL 3.5.10, tools as listed). Your
`make eval` results are the ones to report.

- testssl.sh and sslyze 7.0 were correct on every field they report, including pure ML-KEM and
  the P-256 / P-384 hybrids.
- pqcscan missed X25519MLKEM768 on the server with an **ML-DSA certificate** (reported no PQC at
  all): a post-quantum certificate can blind a scanner to post-quantum key exchange.
- qprobe reported the P-256 hybrid and pure ML-KEM servers as classical key exchange (it only
  tests X25519MLKEM768) and gave the ML-DSA server a readiness score of 100 after its hybrid probe
  failed.
- pqaudit reported the CNSA-style P-384 + ML-KEM-1024 server as classical. On the pure ML-KEM
  server it negotiated X25519 but correctly reported that ML-KEM-768 is supported (PQA016).
  *Corrected 29 December 2026: this survey first said that pqaudit had missed the pure ML-KEM
  server. That was an error in our adapter.*
- Only pqaudit and the baseline detect a server that forces a HelloRetryRequest to hybrid.
- Overall pattern: **testssl.sh and sslyze 7.0 enumerate every PQ group; the newer PQC-specific
  tools (pqcscan, pqaudit, qprobe) each missed post-quantum support on at least one server.**
- nmap `ssl-enum-ciphers` and Ubuntu's sslscan 2.1.2 report no PQ group anywhere; sslscan also
  misreports TLS 1.3 on hybrid-only and ML-DSA servers and TLS 1.2 on the pure ML-KEM server.
- Client defaults: OpenSSL 3.5, curl, Python, Node and Go negotiated X25519MLKEM768; Java 21 stayed
  on X25519.
- qscan found all 10 planted quantum-vulnerable usages with no false alarms on PQ-safe code.

## 7. Not covered yet

IKEv2/IPsec (strongSwan ML-KEM), SMTP/IMAP STARTTLS servers, OPC UA, QUIC/HTTP3, composite
(hybrid) certificates, SonarQube-based code scanning, hardware security modules.
