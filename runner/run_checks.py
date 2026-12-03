#!/usr/bin/env python3
"""Baseline PQC readiness checker for the lab, scored against ground truth.

Uses only the openssl CLI (>= 3.5), the Python standard library and PyYAML.
Every probe is a normal client handshake.

  python3 runner/run_checks.py                       # inside the toolbox container
  python3 runner/run_checks.py --only tls-hybrid -v  # one target, show raw evidence
  python3 runner/run_checks.py --target mysrv=mysrv:443:tls   # any server, no ground truth
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys

import labcore as lc


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ground-truth", default="/lab/ground-truth.yaml")
    ap.add_argument("--cafile", default="/lab/ca/out/ca-bundle.crt")
    ap.add_argument("--openssl", default="openssl")
    ap.add_argument("--out-dir", default="/lab/results")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--only", nargs="*", help="target ids to check")
    ap.add_argument("-v", "--verbose", action="store_true", help="print raw evidence")
    ap.add_argument("--target", action="append", default=[],
                    help="name=host:port:tls|ssh - check a server that has no ground truth")
    args = ap.parse_args()

    targets = lc.adhoc_targets(args.target) if args.target else \
        lc.load_targets(args.ground_truth, args.only)
    results, checked, wrong, down_ids = [], 0, 0, []
    for t in targets:
        down = lc.reachability_error(t["host"], int(t["port"]), args.timeout)
        if down:
            down_ids.append(t["id"])
            print(f"[DOWN] {t['id']:<18} unreachable: {down}")
            results.append({"id": t["id"], "error": down})
            continue
        try:
            if t["protocol"] == "tls":
                obs, ev = lc.baseline_tls(t, args.openssl, args.cafile, args.timeout)
            else:
                obs, ev = lc.baseline_ssh(t, args.timeout)
        except Exception as e:  # noqa: BLE001
            obs, ev = {}, {"error": repr(e)}
        sc = lc.score(t["expect"], obs)
        diffs = {k: v for k, v in sc.items() if v["status"] != "correct"}
        checked += len(sc)
        wrong += len(diffs)
        results.append({"id": t["id"], "protocol": t["protocol"], "observed": obs,
                        "expected": t["expect"], "score": sc, "evidence": ev})
        if not t["expect"]:  # ad-hoc target: report what was observed
            print(f"[INFO] {t['id']:<18} {json.dumps(obs)}")
            if args.verbose:
                print(json.dumps(ev, indent=2))
            continue
        shown = {k: v for k, v in obs.items() if k in t["expect"]}
        print(f"[{'OK  ' if not diffs else 'DIFF'}] {t['id']:<18} {json.dumps(shown)}")
        for k, d in diffs.items():
            print(f"         {k}: expected {d['expected']!r}, observed {d['observed']!r}")
        if args.verbose:
            print(json.dumps(ev, indent=2))

    ossl = subprocess.run([args.openssl, "version"], capture_output=True, text=True).stdout.strip()
    stamp = lc.timestamp()
    prefix = "check-" + "-".join(t["id"] for t in targets) if args.target else "baseline"
    out = lc.write_json(args.out_dir, f"{prefix}-{stamp}.json", {
        "tool": "baseline-openssl", "timestamp_utc": stamp,
        "versions": lc.lab_versions({"openssl": ossl}),
        "summary": {"targets": len(targets), "fields_checked": checked, "mismatches": wrong,
                    "unreachable": down_ids},
        "results": results})
    if down_ids:
        print(f"\n{len(down_ids)} target(s) unreachable: {', '.join(down_ids)}")
    if args.target:
        print(f"\nObserved results -> {out}")
        return 0 if not down_ids else 1
    print(f"\n{checked - wrong}/{checked} fields match ground truth -> {out}")
    return 0 if wrong == 0 and not down_ids else 1


if __name__ == "__main__":
    sys.exit(main())
