# Results used in the IEEE Communications Magazine manuscript

These are the exact result files behind the figures and numbers of the article
"Can You Track Your Post-Quantum Migration? Lessons from a Ground-Truth Testbed for PQC Readiness
Tools" ([arXiv:2612.35590](https://arxiv.org/abs/2612.35590)), prepared for the IEEE Communications Magazine special issue on post-quantum cryptography
for real-world deployment (submission deadline 15 February 2027). They were produced on 3 Dec 2026 with this repository on Debian 13.8,
OpenSSL 3.5.9 and OpenSSH 10.0p2; every file records the exact tool versions.

## Correction, 29 December 2026

pqaudit's `pq_any` answer on `tls-pure-mlkem` was scored as wrong by mistake. pqaudit had reported
post-quantum support there (finding PQA016, "Server supports PQC (MLKEM768) but negotiated classical
x25519"), but our adapter ignored that finding. The adapter is fixed, and the score was recalculated
from the recorded output; a new run on 29 December 2026 confirmed it.

| pqaudit 0.4.0 | As first published | Corrected |
|---|---|---|
| Correct / wrong answers | 82 / 2 | 83 / 1 |
| Accuracy | 98% | 99% |
| Coverage | 88% | 88% |

Its remaining wrong answer is on `tls-cnsa`. No other tool, case or finding changed. Version 1 of the
arXiv paper shows the earlier values in Figs. 2 and 3 and in Section IV.
The `tools-*` files here contain the corrected values; the
[original files](https://github.com/ocatak/pqc-readiness-lab/tree/ade930e/results/paper-commag-2027) remain available.

## Files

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
