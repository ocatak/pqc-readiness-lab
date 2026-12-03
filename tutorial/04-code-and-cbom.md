# 4. Code scanning and a Cryptography Bill of Materials (CBOM)

Endpoint scans show what is exposed on the network. Migration also needs to know where
quantum-vulnerable cryptography lives in **code**, **configuration** and **files**, which is
what a CBOM (CycloneDX 1.6) records.

## 4.1 Code scanner against planted findings

`code-samples/` contains Python, Java, Go and JavaScript files with deliberately planted RSA,
ECDSA, ECDH and DH usage, a TLS config pinned to classical groups, and code that is already
post-quantum safe (AES-256-GCM, SHA3, Go's `crypto/mlkem`). `code-ground-truth.yaml` lists them.

```sh
make code     # -> results/code-<time>.md : recall, missed findings, false alarms
```

A scanner should find every planted usage (recall) and stay silent on the PQ-safe code.

## 4.2 Tools working together: one combined CBOM

```sh
make cbom     # -> results/cbom-<time>/
```

| Step | Tool | Inventory |
|---|---|---|
| 1 | qprobe | every live TLS/SSH endpoint in the lab |
| 2 | CBOMkit-theia | certificates and keys on disk (`ca/out`) |
| 3 | qscan | the source code, merging steps 1 and 2 into `combined.cbom.json` |

`results/cbom-<time>/README.md` summarises the assets by type and posture. You can open
`combined.cbom.json` in any CycloneDX viewer, for example PQCA CBOMkit-coeus.

## Questions for discussion

1. Which quantum-vulnerable assets appear in the code but would never show up in a network scan?
2. Which post-quantum assets (ML-KEM groups, the ML-DSA certificate) are missing from the CBOM,
   and why does that matter for proving migration progress?
3. How would you turn the CBOM into a prioritised migration plan (data lifetime, exposure,
   effort)?
