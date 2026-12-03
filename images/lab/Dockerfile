# One image for every lab container (servers, cert generator, toolbox).
# Debian 13 "trixie" ships OpenSSL 3.5 (ML-KEM / ML-DSA built in) and OpenSSH 10.
# For a paper run, pin the base image by digest, e.g.:
#   DEBIAN_IMAGE=debian:trixie-slim@sha256:<digest> docker compose build
ARG DEBIAN_IMAGE=debian:trixie-slim
FROM ${DEBIAN_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      openssl ca-certificates nginx openssh-server openssh-client mosquitto \
      python3 python3-yaml procps \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd

# Record exact component versions inside the image (read by the runner).
RUN { echo "openssl: $(openssl version)"; \
      echo "openssh: $(ssh -V 2>&1)"; \
      echo "nginx: $(nginx -v 2>&1)"; \
      echo "mosquitto: $(mosquitto -h 2>&1 | head -n1)"; \
      echo "python: $(python3 --version)"; \
      echo "debian: $(cat /etc/debian_version)"; } > /etc/pqc-lab-versions
