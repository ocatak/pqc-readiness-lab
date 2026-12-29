# PQC Readiness Lab: a testbed for post-quantum cryptography migration tools

PQC Readiness Lab is an open-source Docker testbed for learning, demonstrating and **evaluating**
post-quantum cryptography (PQC) migration checks. It measures how accurately scanners such as
testssl.sh, sslyze, ssh-audit and nmap detect post-quantum key exchange (ML-KEM, X25519MLKEM768)
in TLS, SSH and MQTT services, and what a cryptography bill of materials (CBOM) misses.
Every server in the lab is deliberately configured, so the correct answer for each one is known
in advance (`ground-truth.yaml`). Real tools are run against the lab and scored.

Author: Ferhat Özgur Catak, University of Stavanger

Paper: [arXiv:2612.35590](https://arxiv.org/abs/2612.35590)

## Key findings

Measured on 3 December 2026 on 16 server configurations with 108 known properties
([archived results](results/paper-commag-2027/), [paper](https://arxiv.org/abs/2612.35590)).

### The inventory missed the migration

13 of the 16 services support post-quantum key exchange, but the combined CBOM of 112 assets listed
no post-quantum algorithm among its 66 algorithm entries.

<p class="chart"><a href="assets/charts/inventory-gap-light.svg"><picture>
<source media="(prefers-color-scheme: dark)" srcset="assets/charts/inventory-gap-dark.svg">
<img src="assets/charts/inventory-gap-light.svg" width="720" alt="13 of 16 servers support post-quantum key exchange, but 0 of 66 algorithm entries in the combined CBOM are post-quantum.">
</picture></a></p>

### Tools disagree about the same servers

testssl.sh and sslyze were correct about post-quantum key exchange on every TLS server, and
ssh-audit on every SSH server. The other tools gave a wrong answer or no answer on at least one post-quantum
server.

<p class="chart"><a href="assets/charts/detection-matrix-light.svg"><picture>
<source media="(prefers-color-scheme: dark)" srcset="assets/charts/detection-matrix-dark.svg">
<img src="assets/charts/detection-matrix-light.svg" width="720" alt="Grid of 16 servers and 8 tools. testssl.sh, sslyze and ssh-audit were correct on every server they cover. pqaudit missed the P-384 hybrid server, pqcscan the server with an ML-DSA certificate, and qprobe the P-256 hybrid and pure ML-KEM servers. nmap and sslscan recognised no post-quantum TLS server.">
</picture></a></p>

Tools also differ in how much they report. Accuracy is the share of reported answers that were
correct; coverage is the share of applicable properties the tool reported at all.

<p class="chart"><a href="assets/charts/tool-answers-light.svg"><picture>
<source media="(prefers-color-scheme: dark)" srcset="assets/charts/tool-answers-dark.svg">
<img src="assets/charts/tool-answers-light.svg" width="720" alt="Stacked bars showing the share of properties each tool reported correctly, reported wrongly or did not report. ssh-audit 100% correct; testssl.sh 88%; pqaudit 86%; sslyze 85%; sslscan 54%; nmap 52%; pqcscan 50%; qprobe 46%.">
</picture></a></p>

| Tool | Version | Accuracy | Coverage |
|---|---|---|---|
| testssl.sh | 3.3dev | 100% | 88% |
| sslyze | 7.0.0 | 100% | 85% |
| ssh-audit (SSH only) | 3.9.0 | 100% | 100% |
| pqaudit | 0.4.0 | 99% | 88% |
| qprobe | 0.12.0 | 96% | 48% |
| pqcscan | 0.8.0 | 95% | 53% |
| nmap | 7.95 | 75% | 69% |
| sslscan | 2.1.5 | 62% | 88% |

These results describe the versions tested. sslscan 2.1.5 is the Debian 13 package; newer releases
have added post-quantum support.

Correction, 29 December 2026: pqaudit's accuracy is 99%, not 98% as first published here and in
version 1 of the paper. Our adapter had ignored its correct report on the pure ML-KEM server
([details](results/paper-commag-2027/)).

### Client defaults differ on the same machine

6 of 8 client stacks in the lab negotiated post-quantum key exchange by default; wget (GnuTLS) and
Java 21 did not. On a macOS 26 desktop, three browsers did, while the system curl and a conda Python
did not.

<p class="chart"><a href="assets/charts/client-defaults-light.svg"><picture>
<source media="(prefers-color-scheme: dark)" srcset="assets/charts/client-defaults-dark.svg">
<img src="assets/charts/client-defaults-light.svg" width="720" alt="Lab clients: OpenSSL, curl, Python, Node.js, Go and OpenSSH negotiated post-quantum key exchange; wget and Java did not. Desktop clients: Safari, Chrome and Opera did; the system curl and conda Python did not.">
</picture></a></p>

The charts are drawn from the archived results by `scripts/make_charts.py`.

## What is in the lab

**17 server cases** on an internal Docker network (no internet access, nothing published):

| Case | What it demonstrates |
|---|---|
| `tls-hybrid` | Hybrid X25519MLKEM768 next to classical groups |
| `tls-classical` | Modern TLS 1.3, classical key exchange only |
| `tls-legacy12` | TLS 1.2 only, so hybrid is impossible |
| `tls-hybrid-hrr` | Server strictly prefers hybrid and forces a HelloRetryRequest |
| `tls-hybrid-only` | Hybrid only; classical clients locked out |
| `tls-nist-hybrid` | P-256 + ML-KEM-768 hybrid, RSA-2048 certificate (FIPS-style) |
| `tls-cnsa` | CNSA 2.0-style: TLS 1.3, P-384 + ML-KEM-1024, ECDSA P-384 |
| `tls-pure-mlkem` | Pure (non-hybrid) ML-KEM-1024 / ML-KEM-768 |
| `tls-default` | No group config at all: OpenSSL 3.5 defaults make it post-quantum |
| `tls-mldsa` | ML-DSA-65 certificate chain (post-quantum signatures) |
| `cdn-edge` | Hybrid at the edge, TLS 1.2 to the origin |
| `mqtt-broker` | Mosquitto MQTT over TLS on 8883 (OT/IoT messaging) |
| `client-observer` | Echoes the group each client negotiated (client-side test) |
| `ssh-mlkem` / `ssh-sntrup` / `ssh-classical` / `ssh-default` | SSH key-exchange variants |

**Evaluations:**

| Command | Question it answers | Output |
|---|---|---|
| `make check` | Does the baseline checker match ground truth? | `results/baseline-*.json` |
| `make eval` | How accurate are real PQC tools? (testssl.sh, sslyze, pqcscan, pqaudit, qprobe, ssh-audit, nmap, sslscan) | `results/tools-*.md/.json/.csv` |
| `make clients` | Which client stacks offer post-quantum by default? (OpenSSL, curl, wget, Python, Node, Go, Java, OpenSSH) | `results/clients-*.md` |
| `make code` | Does a code scanner find planted quantum-vulnerable crypto? (qscan) | `results/code-*.md` |
| `make cbom` | Tools working together: one combined CBOM (qprobe + CBOMkit-theia + qscan) | `results/cbom-*/` |

## Testing your own systems

| Command | Use |
|---|---|
| `make test-config CONFIG=/path/to/nginx.conf` | Run your own nginx, sshd or Mosquitto settings in the lab and see if they are post-quantum (`TOOLS=1` also runs every tool) |
| `make expose` / `make observer-log` | Let real clients and devices connect to the TLS (8443) and SSH (2222) observers and log which key exchange each negotiates |
| `make observer-cert SANS="IP:..."` | Add the address devices use to the observer certificate |

See `tutorial/05-test-your-own-systems.md` and the examples in `examples/configs/`.

## Quick start

Requirements: Docker with Compose v2 (Docker Desktop on macOS/Windows works; arm64 and amd64).

```sh
cp Makefile.example Makefile   # first time only
make up          # get the server image, create the lab PKI, start all servers
make check       # baseline checker vs ground truth
make tools       # get the tools image
make all         # check + eval + clients + code + cbom
make down
```

Both images are prebuilt for amd64 and arm64 and pulled from GitHub Container Registry
(`ghcr.io/ocatak/pqc-readiness-lab` and `ghcr.io/ocatak/pqc-readiness-lab-tools`), so nothing
has to be compiled. `make pull` updates them to the newest version. To build them yourself from
`images/` (for example after changing a Dockerfile), add `BUILD=1`: `make up BUILD=1`,
`make tools BUILD=1` (the tools image takes about 10 minutes). If an image cannot be pulled,
it is built automatically.

## Layout

```
docker-compose.yml     all services (servers, toolbox, tools)
.github/workflows/     builds and publishes the two images (amd64 + arm64)
docker-compose.expose.yml  expose mode for the client observers
ground-truth.yaml      expected result for every server case
code-ground-truth.yaml planted findings for code scanners
images/lab/            server image: Debian 13, OpenSSL 3.5, OpenSSH 10, nginx, Mosquitto
images/tools/          tools image: all third-party tools and client stacks, versions pinned
ca/gen-certs.sh        lab PKI: ECDSA CA (P-256, P-384, RSA leaves) and ML-DSA-65 CA
servers/               nginx, sshd and Mosquitto configs, one per case
clients/               Go and Java test clients (library defaults)
scripts/               host helpers: test_config.py (your configs), observer_log.py (your clients)
examples/configs/      sample real-world configs for make test-config
code-samples/          source files with planted quantum-vulnerable crypto
runner/                checker, tool adapters, evaluations, CBOM pipeline
tutorial/              01 manual checks, 02 tool comparison, 03 client side, 04 code and CBOM,
                       05 testing your own systems
docs/tool-landscape.md survey of PQC migration tools, libraries and standards
results/               output of every run
```

## Reproducibility

Every image records its component versions in `/etc/pqc-lab-versions` (`make versions`), and
every results file includes them. Third-party tools are pinned by version or commit in
`images/tools/Dockerfile`.

The published images are built by `.github/workflows/images.yml` and tagged `latest` (main
branch), `sha-<commit>`, and with every release tag. To rerun with exactly the images of a
release or commit, select them by tag:

```sh
LAB_IMAGE=ghcr.io/ocatak/pqc-readiness-lab:<tag> \
TOOLS_IMAGE=ghcr.io/ocatak/pqc-readiness-lab-tools:<tag> make up all
```

When building locally, you can also pin the base image:

```sh
DEBIAN_IMAGE=debian:trixie-slim@sha256:<digest> make up tools BUILD=1
```

## Status

- Baseline checker: 51/51 on the first 10 cases in Docker; the extended cases and all adapters
  were validated against OpenSSL 3.5.10 test servers before the first Docker run of this version.
- Not covered yet: IKEv2/IPsec, SMTP STARTTLS servers, OPC UA, QUIC, composite certificates,
  SonarQube-based code scanning (see `docs/tool-landscape.md`).

## Frequently asked questions

### How do I check whether a server supports post-quantum TLS?

With OpenSSL 3.5 or newer, offer only the hybrid group and see whether the handshake succeeds:

```sh
openssl s_client -connect example.org:443 -tls1_3 -groups X25519MLKEM768 </dev/null
```

This tests one group only. A server can fail it and still support another post-quantum group,
such as SecP256r1MLKEM768 or SecP384r1MLKEM1024. In our tests, testssl.sh 3.3dev and sslyze 7.0.0
identified every post-quantum TLS group correctly.

### How do I check whether an SSH server supports post-quantum key exchange?

Run `ssh-audit <host>` and look for `mlkem768x25519-sha256` or `sntrup761x25519-sha512` in the
key-exchange list. In our tests, ssh-audit 3.9.0 was correct on all four SSH configurations.

### Can nmap or sslscan detect ML-KEM in TLS?

Not in the versions we tested. nmap 7.95 and sslscan 2.1.5 did not report the post-quantum groups
on any of the post-quantum TLS servers they were scored on. nmap did list post-quantum SSH key
exchange correctly.

### Does a CBOM show my post-quantum migration status?

Not necessarily. In our experiment, the merged CBOM from qprobe, CBOMkit-theia and qscan contained
no post-quantum algorithm, although 13 of the 16 services supported post-quantum key exchange.
Compare the inventory with direct endpoint tests.

### Can I test my own nginx, OpenSSH or Mosquitto configuration?

Yes: `make test-config CONFIG=/path/to/nginx.conf`. See
[Test your own systems](tutorial/05-test-your-own-systems.md).

## License and citation

Released under the [MIT License](LICENSE). The third-party tools installed in the images keep
their own licenses.

If you use this lab in your research, please cite this repository (with the commit or release
you used) and the paper:

> F. O. Catak and M. Kuzlu, "Can You Track Your Post-Quantum Migration? Lessons from a
> Ground-Truth Testbed for PQC Readiness Tools," arXiv:2612.35590, 2026.
> <https://arxiv.org/abs/2612.35590>

```bibtex
@misc{catak2026trackpostquantummigrationlessons,
      title={Can You Track Your Post-Quantum Migration? Lessons from a Ground-Truth Testbed for PQC Readiness Tools},
      author={Ferhat Ozgur Catak and Murat Kuzlu},
      year={2026},
      eprint={2612.35590},
      archivePrefix={arXiv},
      primaryClass={cs.CR},
      url={https://arxiv.org/abs/2612.35590},
}
```
