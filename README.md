# PQC Readiness Lab

A Docker testbed for learning, demonstrating and **evaluating** post-quantum migration checks.
Every server in the lab is deliberately configured, so the correct answer for each one is known
in advance (`ground-truth.yaml`). Real tools are run against the lab and scored.

Author: Ferhat Özgur Catak, University of Stavanger

Paper: [arXiv:2612.35590](https://arxiv.org/abs/2612.35590)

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
