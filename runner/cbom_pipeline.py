#!/usr/bin/env python3
"""Tools working together: build one Cryptography Bill of Materials (CycloneDX 1.6 CBOM).

  1. qprobe        -> CBOM of every live TLS/SSH endpoint in the lab   (network inventory)
  2. cbomkit-theia -> CBOM of certificates and keys on disk (ca/out)   (file inventory)
  3. qscan         -> CBOM of the source code, merging 1 and 2         (code inventory + merge)

The merged CBOM is the input a migration plan starts from: every quantum-vulnerable asset,
where it lives, and what it should become. Output: results/cbom-<timestamp>/
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from collections import Counter
from pathlib import Path

import labcore as lc

PQ_SAFE_HINTS = ("ML-KEM", "MLKEM", "ML-DSA", "MLDSA", "SLH-DSA", "AES-256", "SHA3", "SHA-384", "SHA-512")


def components(path: Path) -> list[dict]:
    try:
        return json.loads(path.read_text()).get("components", [])
    except (OSError, ValueError):
        return []


def summarise(comps: list[dict]) -> list[str]:
    rows = Counter()
    for c in comps:
        cp = c.get("cryptoProperties") or {}
        name = c.get("name", "?")
        safe = any(h in name.upper().replace("_", "-") for h in PQ_SAFE_HINTS)
        rows[(cp.get("assetType", c.get("type", "?")), name, "PQ-safe" if safe else "quantum-vulnerable")] += 1
    return [f"| {a} | {n} | {s} | {k} |" for (a, n, s), k in sorted(rows.items())]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ground-truth", default="/lab/ground-truth.yaml")
    ap.add_argument("--samples", default="/lab/code-samples")
    ap.add_argument("--certs", default="/lab/ca/out")
    ap.add_argument("--cafile", default="/lab/ca/out/ca-bundle.crt")
    ap.add_argument("--out-dir", default="/lab/results")
    args = ap.parse_args()

    out = Path(args.out_dir) / f"cbom-{lc.timestamp()}"
    out.mkdir(parents=True, exist_ok=True)
    steps, merges = [], []

    # 1. endpoints
    if shutil.which("qprobe"):
        targets = lc.load_targets(args.ground_truth)
        for proto in ("tls", "ssh"):
            hosts = [f"{t['host']}:{t['port']}" for t in targets if t["protocol"] == proto
                     and not lc.reachability_error(t["host"], int(t["port"]), 5)]
            if not hosts:
                continue
            p = out / f"endpoints-{proto}.cbom.json"
            rc, txt = lc.run(["env", f"NODE_EXTRA_CA_CERTS={args.cafile}", "qprobe", "--i-own-this",
                              f"--{proto}", "--cbom", *hosts], 600)
            try:
                p.write_text(json.dumps(lc.first_json(txt), indent=2))
                merges.append(p)
                steps.append(f"qprobe ({proto}): {len(hosts)} endpoints -> {p.name}")
            except ValueError:
                steps.append(f"qprobe ({proto}): failed (rc={rc})")
    else:
        steps.append("qprobe: not installed")

    # 2. certificates and keys on disk
    if shutil.which("cbomkit-theia"):
        p = out / "certificates.cbom.json"
        rc, txt = lc.run(["cbomkit-theia", "dir", args.certs], 600)
        try:
            p.write_text(json.dumps(lc.first_json(txt), indent=2))
            merges.append(p)
            steps.append(f"cbomkit-theia: {len(components(p))} components -> {p.name}")
        except ValueError:
            steps.append(f"cbomkit-theia: no CBOM produced (rc={rc}): {txt.strip()[-200:]}")
    else:
        steps.append("cbomkit-theia: not installed")

    # 3. source code + merge
    final = out / "combined.cbom.json"
    if shutil.which("qscan"):
        cmd = ["qscan", args.samples, "--cbom"]
        for m in merges:
            cmd += ["--merge", str(m)]
        rc, txt = lc.run(cmd, 600)
        try:
            final.write_text(json.dumps(lc.first_json(txt), indent=2))
            steps.append(f"qscan: code-samples + {len(merges)} merged CBOM(s) -> {final.name}")
        except ValueError:
            # merging is best effort: fall back to code-only CBOM
            rc, txt = lc.run(["qscan", args.samples, "--cbom"], 600)
            final.write_text(json.dumps(lc.first_json(txt), indent=2))
            steps.append(f"qscan: merge failed, wrote code-only CBOM -> {final.name}")
    else:
        steps.append("qscan: not installed")

    comps = components(final)
    md = ["# Combined CBOM - " + out.name, "", "## Pipeline", "", *[f"1. {s}" for s in steps], "",
          f"## Assets in `{final.name}` ({len(comps)} components)", "",
          "| Asset type | Name | Posture | Count |", "|---|---|---|---|", *summarise(comps), ""]
    for m in merges:
        md += [f"## Assets in `{m.name}`", "", "| Asset type | Name | Posture | Count |",
               "|---|---|---|---|", *summarise(components(m)), ""]
    (out / "README.md").write_text("\n".join(md))
    print("\n".join(steps))
    print(f"\nCBOM: {final}\nSummary: {out / 'README.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
