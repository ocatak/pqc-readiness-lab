#!/bin/sh
# Generates the lab PKI into ca/out/ (idempotent: existing files are kept).
#   - ECDSA P-256 lab CA signing the classical leaves (ECDSA P-256, ECDSA P-384, RSA-2048)
#   - ML-DSA-65 lab CA + leaf for the tls-mldsa case (needs OpenSSL >= 3.5)
#   - ca-bundle.crt with both CA certificates, used by the toolbox/runner
set -eu

OUT="${1:-/lab/ca/out}"
mkdir -p "$OUT"
cd "$OUT"

ECDSA_HOSTS="tls-hybrid tls-classical tls-legacy12 tls-hybrid-hrr tls-hybrid-only cdn-edge
             tls-pure-mlkem tls-default mqtt-broker client-observer custom"
# Extra names for client-observer when it is exposed to real devices (make observer-cert),
# e.g. OBSERVER_SANS="IP:192.168.1.20,DNS:pqclab.local"
OBSERVER_SANS="${OBSERVER_SANS:-}"

san_extra() {
  case "$1" in
    client-observer) printf ',DNS:localhost,IP:127.0.0.1%s' "${OBSERVER_SANS:+,$OBSERVER_SANS}" ;;
    custom) printf ',DNS:*.custom.lab' ;;   # test-config cases run as <name>.custom.lab
  esac
}
P384_HOSTS="tls-cnsa"
RSA_HOSTS="tls-nist-hybrid"
MLDSA_HOSTS="tls-mldsa"

ext_file() {
  # $1 = hostname, $2 = keyUsage (default: digitalSignature)
  cat > "$1.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,${2:-digitalSignature}
extendedKeyUsage=serverAuth
subjectAltName=DNS:$1$(san_extra "$1")
EOF
}

# --- ECDSA CA ---------------------------------------------------------------
if [ ! -f ca-ecdsa.crt ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout ca-ecdsa.key -out ca-ecdsa.crt -days 825 \
    -subj "/CN=PQC Readiness Lab CA (ECDSA P-256)" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
fi

issue_classical() {
  # $1 = hostname, remaining args = -newkey options for the leaf key
  h="$1"; shift
  [ -f "$h.crt" ] && return 0
  case "$*" in *rsa*) ext_file "$h" "digitalSignature,keyEncipherment" ;; *) ext_file "$h" ;; esac
  openssl req -new "$@" -nodes -keyout "$h.key" -out "$h.csr" -subj "/CN=$h"
  openssl x509 -req -in "$h.csr" -CA ca-ecdsa.crt -CAkey ca-ecdsa.key \
    -CAcreateserial -days 397 -sha256 -out "$h.crt" -extfile "$h.ext"
  rm -f "$h.csr" "$h.ext"
}

for h in $ECDSA_HOSTS; do issue_classical "$h" -newkey ec -pkeyopt ec_paramgen_curve:P-256; done
for h in $P384_HOSTS;  do issue_classical "$h" -newkey ec -pkeyopt ec_paramgen_curve:P-384; done
for h in $RSA_HOSTS;   do issue_classical "$h" -newkey rsa:2048; done

# --- ML-DSA CA (post-quantum signatures) ------------------------------------
if [ ! -f ca-mldsa.crt ]; then
  openssl req -x509 -newkey ML-DSA-65 -nodes \
    -keyout ca-mldsa.key -out ca-mldsa.crt -days 825 \
    -subj "/CN=PQC Readiness Lab CA (ML-DSA-65)" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
fi

for h in $MLDSA_HOSTS; do
  [ -f "$h.crt" ] && continue
  ext_file "$h"
  openssl req -new -newkey ML-DSA-65 -nodes \
    -keyout "$h.key" -out "$h.csr" -subj "/CN=$h"
  openssl x509 -req -in "$h.csr" -CA ca-mldsa.crt -CAkey ca-mldsa.key \
    -CAcreateserial -days 397 -out "$h.crt" -extfile "$h.ext"
  rm -f "$h.csr" "$h.ext"
done

cat ca-ecdsa.crt ca-mldsa.crt > ca-bundle.crt
chmod 644 ./*.crt ./*.key
echo "Lab PKI ready in $OUT"
