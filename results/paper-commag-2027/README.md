# Results used in the IEEE Communications Magazine manuscript

These are the exact result files behind the figures and numbers of the article
"Can You Track Your Post-Quantum Migration? Lessons from a Ground-Truth Testbed for PQC Readiness
Tools" ([arXiv:2612.35590](https://arxiv.org/abs/2612.35590)), prepared for the IEEE Communications Magazine special issue on post-quantum cryptography
for real-world deployment (submission deadline 15 February 2027). They were produced on 3 Dec 2026 with this repository on Debian 13.8,
OpenSSL 3.5.9 and OpenSSH 10.0p2; every file records the exact tool versions.

| File | Used for |
|---|---|
| `tools-20261203T132452Z.json` / `.md` | Fig. 2 (tool x case matrix), Fig. 3 (accuracy and coverage), Section IV |
| `clients-20261203T132707Z.json` / `.md` | Fig. 4(a) (lab clients), Section V |
| `desktop-clients.csv` | Fig. 4(b) (desktop clients, macOS 26, measured with `make expose` / `make observer-log`) |
| `code-20261203T130412Z.json` / `.md` | Section VII and Fig. 5 (code scan: 10 of 10 planted uses, no false alarm) |
| `cbom-20261203T132600Z/` | Section VII and Fig. 5 (merged CBOM: 112 assets, none post-quantum) |

The figures are regenerated from these files with `scripts/make_figures.py` in the paper sources:

    python3 scripts/make_figures.py --results <this folder>

Running the lab again (`make eval`, `make clients`, `make code`, `make cbom`) writes new
timestamped files to `results/`; tool versions change over time, so new runs may differ.
