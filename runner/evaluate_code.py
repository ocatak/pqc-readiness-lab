#!/usr/bin/env python3
"""Score source-code crypto scanners against code-ground-truth.yaml (planted findings).

Recall    = planted quantum-vulnerable usages found (file + algorithm family)
False alarms = findings on code that is already post-quantum safe

  python3 runner/evaluate_code.py
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

import yaml

import labcore as lc

FAMILY_ALIASES = {"RSA": "RSA", "ECDSA": "ECDSA", "ECDH": "ECDH", "DH": "DH", "DSA": "DSA",
                  "EC": "ECDH", "X25519": "ECDH", "ED25519": "EDDSA", "MD5": "MD5"}


def family(alg: str | None, category: str | None, file: str) -> str | None:
    a = (alg or "").upper().replace("-", "")
    if a in FAMILY_ALIASES:
        return FAMILY_ALIASES[a]
    if file.endswith(".conf") and (category or "") in ("key-exchange", "tls", "protocol"):
        return "TLS-KEX"
    return a or None


class Qscan:
    name = "qscan"
    homepage = "https://www.npmjs.com/package/@quantakrypto/qscan"

    def available(self): return shutil.which("qscan") is not None

    def run(self, root: Path):
        rc, out = lc.run(["qscan", str(root), "--format", "json"], 300)
        d = lc.first_json(out)
        found = []
        for f in d.get("findings", []):
            loc = f.get("location") or {}
            rel = str(Path(loc.get("file", "")).resolve().relative_to(root.resolve())) \
                if loc.get("file", "").startswith(("/", ".")) else loc.get("file", "")
            found.append({"file": rel, "line": loc.get("line"), "rule": f.get("ruleId"),
                          "algorithm": f.get("algorithm"), "category": f.get("category"),
                          "family": family(f.get("algorithm"), f.get("category"), rel)})
        return found, d.get("toolVersion")


SCANNERS = [Qscan()]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--samples", default="/lab/code-samples")
    ap.add_argument("--ground-truth", default="/lab/code-ground-truth.yaml")
    ap.add_argument("--out-dir", default="/lab/results")
    args = ap.parse_args()

    gt = yaml.safe_load(Path(args.ground_truth).read_text())
    root = Path(args.samples)
    report = {"timestamp_utc": lc.timestamp(), "scanners": {}}
    md = [f"# Code scanner evaluation - {report['timestamp_utc']}", "",
          "| Scanner | Version | Recall | Missed | False alarms |", "|---|---|---|---|---|"]
    for sc in SCANNERS:
        if not sc.available():
            print(f"[skip] {sc.name}: not installed")
            md.append(f"| {sc.name} | not installed | - | - | - |")
            continue
        found, ver = sc.run(root)
        got = {(f["file"], f["family"]) for f in found}
        hits = [p for p in gt["planted"] if (p["file"], p["family"]) in got]
        missed = [p for p in gt["planted"] if (p["file"], p["family"]) not in got]
        false_alarms = []
        for c in gt["clean"]:
            src = (root / c["file"]).read_text().splitlines()
            for f in found:
                if f["file"] != c["file"]:
                    continue
                line = src[f["line"] - 1].lower() if f.get("line") and f["line"] <= len(src) else ""
                if "pattern" not in c or c["pattern"] in line:
                    false_alarms.append({**f, "why": c["note"]})
        recall = len(hits) / len(gt["planted"])
        report["scanners"][sc.name] = {"version": ver, "recall": recall, "hits": [h["id"] for h in hits],
                                       "missed": [m["id"] for m in missed], "false_alarms": false_alarms,
                                       "findings": found}
        print(f"[{sc.name}] {ver}: recall {recall:.0%} ({len(hits)}/{len(gt['planted'])}), "
              f"missed {[m['id'] for m in missed]}, false alarms {len(false_alarms)}")
        md.append(f"| {sc.name} | {ver} | {recall:.0%} | {', '.join(m['id'] for m in missed) or '-'} | "
                  f"{len(false_alarms)} |")
    jp = lc.write_json(args.out_dir, f"code-{report['timestamp_utc']}.json", report)
    jp.with_suffix(".md").write_text("\n".join(md) + "\n")
    print(f"\nReport: {jp.with_suffix('.md')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
