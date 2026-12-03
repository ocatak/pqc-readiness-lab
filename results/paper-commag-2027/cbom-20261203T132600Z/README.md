# Combined CBOM - cbom-20261203T132600Z

## Pipeline

1. qprobe (tls): 12 endpoints -> endpoints-tls.cbom.json
1. qprobe (ssh): 4 endpoints -> endpoints-ssh.cbom.json
1. cbomkit-theia: 104 components -> certificates.cbom.json
1. qscan: code-samples + 3 merged CBOM(s) -> combined.cbom.json

## Assets in `combined.cbom.json` (112 components)

| Asset type | Name | Posture | Count |
|---|---|---|---|
| algorithm | DH (key-agree) | quantum-vulnerable | 1 |
| algorithm | ECDH (key-agree) | quantum-vulnerable | 1 |
| algorithm | ECDSA | quantum-vulnerable | 29 |
| algorithm | ECDSA (signature) | quantum-vulnerable | 1 |
| algorithm | ECDSA-SHA256 | quantum-vulnerable | 15 |
| algorithm | RSA | quantum-vulnerable | 1 |
| algorithm | RSA (kem) | quantum-vulnerable | 1 |
| algorithm | SHA256 | symmetric/hash (not affected by Shor) | 15 |
| algorithm | X25519 (key-agree) | quantum-vulnerable | 1 |
| algorithm | unknown (key-agree) | unknown | 1 |
| certificate | ECDSA (certificate) | quantum-vulnerable | 1 |
| certificate | PQC Readiness Lab CA (ECDSA P-256) | quantum-vulnerable | 2 |
| certificate | RSA (certificate) | quantum-vulnerable | 1 |
| certificate | cdn-edge | quantum-vulnerable | 1 |
| certificate | client-observer | quantum-vulnerable | 1 |
| certificate | custom | quantum-vulnerable | 1 |
| certificate | mqtt-broker | quantum-vulnerable | 1 |
| certificate | tls-classical | quantum-vulnerable | 1 |
| certificate | tls-cnsa | quantum-vulnerable | 1 |
| certificate | tls-default | quantum-vulnerable | 1 |
| certificate | tls-hybrid | quantum-vulnerable | 1 |
| certificate | tls-hybrid-hrr | quantum-vulnerable | 1 |
| certificate | tls-hybrid-only | quantum-vulnerable | 1 |
| certificate | tls-legacy12 | quantum-vulnerable | 1 |
| certificate | tls-nist-hybrid | quantum-vulnerable | 1 |
| certificate | tls-pure-mlkem | quantum-vulnerable | 1 |
| related-crypto-material | ECDSA | quantum-vulnerable | 27 |
| related-crypto-material | RSA-2048 | quantum-vulnerable | 2 |

## Assets in `endpoints-tls.cbom.json`

| Asset type | Name | Posture | Count |
|---|---|---|---|
| algorithm | ECDH (key-agree) | quantum-vulnerable | 1 |
| algorithm | X25519 (key-agree) | quantum-vulnerable | 1 |
| certificate | ECDSA (certificate) | quantum-vulnerable | 1 |
| certificate | RSA (certificate) | quantum-vulnerable | 1 |

## Assets in `endpoints-ssh.cbom.json`

| Asset type | Name | Posture | Count |
|---|---|---|---|
| algorithm | ECDH (key-agree) | quantum-vulnerable | 1 |

## Assets in `certificates.cbom.json`

| Asset type | Name | Posture | Count |
|---|---|---|---|
| algorithm | ECDSA | quantum-vulnerable | 29 |
| algorithm | ECDSA-SHA256 | quantum-vulnerable | 15 |
| algorithm | RSA | quantum-vulnerable | 1 |
| algorithm | SHA256 | symmetric/hash (not affected by Shor) | 15 |
| certificate | PQC Readiness Lab CA (ECDSA P-256) | quantum-vulnerable | 2 |
| certificate | cdn-edge | quantum-vulnerable | 1 |
| certificate | client-observer | quantum-vulnerable | 1 |
| certificate | custom | quantum-vulnerable | 1 |
| certificate | mqtt-broker | quantum-vulnerable | 1 |
| certificate | tls-classical | quantum-vulnerable | 1 |
| certificate | tls-cnsa | quantum-vulnerable | 1 |
| certificate | tls-default | quantum-vulnerable | 1 |
| certificate | tls-hybrid | quantum-vulnerable | 1 |
| certificate | tls-hybrid-hrr | quantum-vulnerable | 1 |
| certificate | tls-hybrid-only | quantum-vulnerable | 1 |
| certificate | tls-legacy12 | quantum-vulnerable | 1 |
| certificate | tls-nist-hybrid | quantum-vulnerable | 1 |
| certificate | tls-pure-mlkem | quantum-vulnerable | 1 |
| related-crypto-material | ECDSA | quantum-vulnerable | 27 |
| related-crypto-material | RSA-2048 | quantum-vulnerable | 2 |
