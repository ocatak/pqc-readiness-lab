# 2. Comparing PQC assessment tools against ground truth

Every server in the lab has a known correct answer (`ground-truth.yaml`). Running real tools
against it shows what each tool can see, what it misses, and where it is wrong.

```sh
make tools    # once: pulls the prebuilt tools image (BUILD=1 builds it, ~10 minutes)
make eval     # runs every tool against every case -> results/tools-<time>.md / .json / .csv
```

## Reading the report

- **Accuracy**: correct answers / answers given. A tool that answers little but correctly
  scores high.
- **Coverage**: answers given / fields that apply. Low coverage means the tool cannot see that
  aspect at all (for example, HRR behaviour or the full list of PQ groups).
- **Case x tool**: where each tool goes wrong. These cells are the interesting ones.

## What to look for

| Case | Why tools trip |
|---|---|
| `tls-nist-hybrid`, `tls-cnsa` | The server is post-quantum, but not with X25519MLKEM768. Tools that only offer that one group report "classical". |
| `tls-pure-mlkem` | Pure ML-KEM (no hybrid). Many tools do not even offer these codepoints. |
| `tls-hybrid-hrr`, `tls-default` | The server forces a HelloRetryRequest to hybrid. Tools that only look at the first ServerHello misreport, or pass without ever seeing it. |
| `tls-mldsa` | The certificate is ML-DSA. Tools whose TLS stack cannot verify or parse it often fail the whole handshake and then report nothing, or report "no PQC". |
| `tls-hybrid-only` | No classical group. Tools that need a classical handshake first see nothing. |
| `tls-legacy12` | TLS-1.3-only tools cannot tell "TLS 1.2 only" apart from "hybrid only". |
| `cdn-edge` | Every tool is "right", yet the origin behind it is TLS 1.2. External scans only see the edge. |
| `mqtt-broker` | Non-HTTP TLS on port 8883. |

## Run a subset

```sh
docker compose run --rm tools python3 /lab/runner/evaluate_tools.py --tools pqcscan sslyze \
    --only tls-cnsa tls-pure-mlkem
```

## Adding a tool

Write a class in `runner/adapters.py` with `name`, `protocols`, `available()`, `version()` and
`run(target, ctx) -> (observed, evidence)`. Map only the fields the tool really measures; leave
the others out so they count as "not reported" rather than "wrong". Add the class to `ALL`, and
install the tool in `images/tools/Dockerfile` with a pinned version.
