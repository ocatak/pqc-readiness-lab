# Tools image: third-party PQC assessment tools + client stacks, all versions pinned.
# Build context is the repository root (see docker-compose.yml, service "tools").
ARG DEBIAN_IMAGE=debian:trixie-slim
ARG GO_IMAGE=golang:1.26

# ---------------------------------------------------------------- Rust tools (same Debian as runtime)
FROM ${DEBIAN_IMAGE} AS rust
ARG PQCSCAN_REV=fc74c8201e661de2f78e5cd98d14686164bab30f
ARG PQAUDIT_REV=5197576ab5affcf3fb9088360e4f3b9b584ebc57
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl build-essential pkg-config cmake perl git \
 && rm -rf /var/lib/apt/lists/*
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
ENV PATH=/root/.cargo/bin:$PATH
RUN mkdir -p /out \
 && (cargo install --locked --git https://github.com/anvilsecure/pqcscan.git --rev ${PQCSCAN_REV} \
        pqcscan --root /tmp/a && cp /tmp/a/bin/pqcscan /out/ || echo "WARNING: pqcscan build failed") \
 && (cargo install --locked --git https://github.com/YasogaN/pqaudit.git --rev ${PQAUDIT_REV} \
        --root /tmp/b && cp /tmp/b/bin/pqaudit /out/ || echo "WARNING: pqaudit build failed")

# ---------------------------------------------------------------- Go tools (static binaries)
FROM ${GO_IMAGE} AS go
ARG THEIA_VERSION=v1.1.2
ENV CGO_ENABLED=0
COPY clients/go /src/pqclient
RUN mkdir -p /out \
 && (cd /src/pqclient && go build -o /out/pqclient-go . || echo "WARNING: Go client build failed") \
 && (GOBIN=/out go install github.com/cbomkit/cbomkit-theia@${THEIA_VERSION} \
        || echo "WARNING: cbomkit-theia build failed")

# ---------------------------------------------------------------- runtime
FROM ${DEBIAN_IMAGE}
ARG TESTSSL_REV=3c1889377f6ab64bc8db09a68374a5edb9e016b4
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      openssl ca-certificates openssh-client python3 python3-yaml python3-pip \
      nmap sslscan curl wget git jq bsdextrautils dnsutils procps netcat-openbsd \
      mosquitto-clients nodejs npm default-jdk-headless \
 && rm -rf /var/lib/apt/lists/*

# Python tools
RUN pip3 install --no-cache-dir --break-system-packages ssh-audit==3.9.0 \
 && (pip3 install --no-cache-dir --break-system-packages sslyze==7.0.0 || echo "WARNING: sslyze install failed")

# Node tools (quantakrypto: qscan for code, qprobe for endpoints)
RUN npm install -g --no-audit --no-fund @quantakrypto/qscan@0.12.0 @quantakrypto/qprobe@0.12.0 \
 || echo "WARNING: quantakrypto install failed"

# testssl.sh, pinned commit (3.3dev with ML-KEM support)
RUN git clone -q https://github.com/testssl/testssl.sh.git /opt/testssl \
 && git -C /opt/testssl checkout -q ${TESTSSL_REV}
ENV TESTSSL=/opt/testssl/testssl.sh

COPY --from=rust /out/ /usr/local/bin/
COPY --from=go /out/ /usr/local/bin/
COPY clients/java /opt/clients/java

RUN { echo "openssl: $(openssl version)"; \
      echo "openssh: $(ssh -V 2>&1)"; \
      echo "python: $(python3 --version)"; \
      echo "node: $(node --version)"; \
      echo "java: $(java -version 2>&1 | head -n1)"; \
      echo "curl: $(curl --version | head -n1)"; \
      echo "wget: $(wget --version | head -n1)"; \
      echo "nmap: $(nmap --version | head -n1)"; \
      echo "sslscan: $(sslscan --version 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | tr -s ' \n' ' ')"; \
      echo "testssl.sh: ${TESTSSL_REV}"; \
      echo "ssh-audit: $(pip3 show ssh-audit 2>/dev/null | grep ^Version)"; \
      echo "sslyze: $(pip3 show sslyze 2>/dev/null | grep ^Version)"; \
      echo "pqcscan: $(pqcscan --version 2>/dev/null | tail -n1)"; \
      echo "pqaudit: $(pqaudit --version 2>/dev/null)"; \
      echo "qscan/qprobe: 0.12.0"; \
      echo "cbomkit-theia: $(test -x /usr/local/bin/cbomkit-theia && echo installed || echo missing)"; \
      echo "debian: $(cat /etc/debian_version)"; } > /etc/pqc-lab-versions; cat /etc/pqc-lab-versions
