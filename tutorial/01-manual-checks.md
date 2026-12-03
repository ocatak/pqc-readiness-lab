# 1. Checking post-quantum readiness by hand

Before using any dedicated tool, it helps to see what these tools actually do. Everything here is
an ordinary client handshake, so you can run it with `openssl` (version 3.5 or newer) and a few
lines of Python.

Open a shell on the lab network:

```sh
make shell
cd /lab
```

## 1.1 Does the server support hybrid ML-KEM?

Offer **only** the hybrid group. If the handshake succeeds, the server supports it.

```sh
openssl s_client -connect tls-hybrid:443 -CAfile ca/out/ca-bundle.crt \
  -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -E "Negotiated|Protocol"
```

Expected: `Negotiated TLS1.3 group: X25519MLKEM768`. Try the same against `tls-classical`
and `tls-legacy12` and compare the failures.

## 1.2 What does a modern browser get?

Browsers send two key shares, hybrid and X25519. `*` marks a group that gets a key share:

```sh
openssl s_client -connect cdn-edge:443 -CAfile ca/out/ca-bundle.crt \
  -groups '*X25519MLKEM768:*X25519' </dev/null 2>&1 | grep Negotiated
```

`cdn-edge` reports hybrid, yet its origin server only speaks TLS 1.2. An external scan
cannot see this: post-quantum protection ends at the edge.

## 1.3 HelloRetryRequest

Support hybrid but send only an X25519 key share, and count the ServerHello messages:

```sh
for h in tls-hybrid tls-hybrid-hrr; do
  echo "== $h"
  openssl s_client -connect $h:443 -CAfile ca/out/ca-bundle.crt -tls1_3 \
    -groups 'X25519:X25519MLKEM768' -msg </dev/null 2>&1 \
    | grep -cE "<<< .*ServerHello"
done
```

Two ServerHellos mean the server sent a HelloRetryRequest to move the client to hybrid. Tools
that only look at the first ServerHello can misreport such servers.

## 1.4 Certificates: the part that is not migrated yet

```sh
openssl s_client -connect tls-mldsa:443 -CAfile ca/out/ca-bundle.crt </dev/null 2>&1 \
  | grep -E "Peer signature type|Server public key"
```

The ML-DSA-65 public key is about 15,600 bits, compared with 256 bits for ECDSA P-256. Size is one
reason post-quantum certificates are not yet used on the web.

## 1.5 SSH key exchange

The server's algorithm list is sent in clear before any key exchange, so no login is needed:

```sh
ssh -vv -o BatchMode=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null nobody@ssh-mlkem true 2>&1 \
  | grep -A1 "peer server KEXINIT proposal" | tail -1
```

Compare `ssh-mlkem`, `ssh-sntrup` and `ssh-classical`. `runner/run_checks.py` does the same
by parsing the KEXINIT packet directly.

## 1.6 Score everything against ground truth

```sh
python3 runner/run_checks.py
```

The next chapters run third-party tools against the same lab and compare their answers with
`ground-truth.yaml`.
