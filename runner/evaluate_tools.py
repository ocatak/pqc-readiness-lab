#!/usr/bin/env python3
"""Run every installed PQC assessment tool against the lab and score it against ground truth.

Writes results/tools-<timestamp>.json, .csv (one row per tool/case/field, for plotting)
and .md (summary, tool x field accuracy, case x tool matrix, every wrong answer).

  python3 runner/evaluate_tools.py                    # all tools, all cases
  python3 runner/evaluate_tools.py --tools pqcscan sslyze --only tls-cnsa tls-pure-mlkem
  python3 runner/evaluate_tools.py --target mysrv=mysrv:443:tls   # what each tool says, unscored
"""
from __future__ import annotations

import argparse
import csv
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import adapters as ad
import labcore as lc


def evaluate(tool, targets, ctx, workers):
    def one(t):
        if t["protocol"] not in tool.protocols:
            return {"id": t["id"], "applicable": False}
        down = lc.reachability_error(t["host"], int(t["port"]), ctx.timeout)
        if down:
            return {"id": t["id"], "applicable": True, "error": f"target down: {down}",
                    "score": lc.score(t["expect"], {})}
        try:
            obs, ev = tool.run(t, ctx)
        except Exception as e:  # noqa: BLE001
            obs, ev = {}, {"error": repr(e)}
        return {"id": t["id"], "applicable": True, "observed": obs, "evidence": ev,
                "error": ev.get("error") if isinstance(ev, dict) else None,
                "score": lc.score(t["expect"], obs)}

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(one, targets))


def summarise(rows):
    c = w = n = 0
    for r in rows:
        for f in (r.get("score") or {}).values():
            c += f["status"] == "correct"
            w += f["status"] == "wrong"
            n += f["status"] == "not_reported"
    total = c + w + n
    return {"correct": c, "wrong": w, "not_reported": n, "total": total,
            "accuracy": round(c / (c + w), 3) if c + w else None,
            "coverage": round((c + w) / total, 3) if total else None}


def markdown(report, targets) -> str:
    tools = report["tools"]
    L = [f"# PQC tool evaluation - {report['timestamp_utc']}", "",
         "Each tool was run against every lab case it supports and scored against "
         "`ground-truth.yaml`. *Accuracy* = correct / answered; *coverage* = answered / "
         "all applicable fields.", "",
         "## Summary", "", "| Tool | Version | Accuracy | Coverage | Wrong | Not reported |",
         "|---|---|---|---|---|---|"]
    for name, t in tools.items():
        if not t.get("available"):
            L.append(f"| {name} | not installed | - | - | - | - |")
            continue
        s = t["summary"]
        acc = f"{s['accuracy']:.0%}" if s["accuracy"] is not None else "-"
        cov = f"{s['coverage']:.0%}" if s["coverage"] is not None else "-"
        L.append(f"| {name} | {t['version']} | {acc} | {cov} | {s['wrong']} | {s['not_reported']} |")

    fields = lc.TLS_FIELDS + lc.SSH_FIELDS
    L += ["", "## Accuracy per field", "",
          "Cells: correct / answered (`-` = the tool never reports this field).", "",
          "| Tool | " + " | ".join(fields) + " |", "|---" * (len(fields) + 1) + "|"]
    for name, t in tools.items():
        if not t.get("available"):
            continue
        cells = []
        for f in fields:
            st = [r["score"][f]["status"] for r in t["results"]
                  if r.get("applicable") and f in (r.get("score") or {})]
            ans = [s for s in st if s != "not_reported"]
            cells.append(f"{ans.count('correct')}/{len(ans)}" if ans else "-")
        L.append(f"| {name} | " + " | ".join(cells) + " |")

    names = [n for n, t in tools.items() if t.get("available")]
    L += ["", "## Case x tool", "",
          "`ok` = every answered field correct, `n/a` = protocol not supported, "
          "otherwise the wrong fields are listed.", "",
          "| Case | " + " | ".join(names) + " |", "|---" * (len(names) + 1) + "|"]
    for t in targets:
        cells = []
        for n in names:
            r = next(x for x in tools[n]["results"] if x["id"] == t["id"])
            if not r.get("applicable"):
                cells.append("n/a")
            elif r.get("error") and not r.get("observed"):
                cells.append("error")
            else:
                bad = [f for f, v in r["score"].items() if v["status"] == "wrong"]
                cells.append("ok" if not bad else "**" + ", ".join(bad) + "**")
        L.append(f"| {t['id']} | " + " | ".join(cells) + " |")

    L += ["", "## Wrong answers", ""]
    for n in names:
        for r in tools[n]["results"]:
            for f, v in (r.get("score") or {}).items():
                if v["status"] == "wrong":
                    L.append(f"- **{n}** on `{r['id']}` - {f}: expected `{v['expected']}`, "
                             f"reported `{v['observed']}`")
    errs = [(n, r["id"], r["error"]) for n in names for r in tools[n]["results"] if r.get("error")]
    if errs:
        L += ["", "## Errors", ""] + [f"- **{n}** on `{i}`: {e}" for n, i, e in errs]
    L += ["", "## Lab versions", "", "```", *report["versions"].get("lab_image", []), "```", ""]
    return "\n".join(L)


def markdown_unscored(report, targets) -> str:
    """For servers without ground truth: what each tool reports, side by side."""
    tools = {n: t for n, t in report["tools"].items() if t.get("available")}
    L = [f"# What each tool reports - {report['timestamp_utc']}", "",
         "No ground truth: compare the tools with each other and with the baseline "
         "(the baseline is 108/108 correct on the lab's reference cases).", ""]
    for t in targets:
        fields = lc.TLS_FIELDS if t["protocol"] == "tls" else lc.SSH_FIELDS
        names = [n for n, d in tools.items() if any(r["id"] == t["id"] and r.get("applicable")
                                                    for r in d["results"])]
        L += [f"## {t['id']} ({t['host']}:{t['port']}, {t['protocol']})", "",
              "| Field | " + " | ".join(names) + " |", "|---" * (len(names) + 1) + "|"]
        for f in fields:
            cells = []
            for n in names:
                r = next(x for x in tools[n]["results"] if x["id"] == t["id"])
                v = lc.derive(r.get("observed") or {}).get(f)
                cells.append("-" if v is None else (", ".join(v) or "none") if isinstance(v, list) else str(v))
            vals = {c for c in cells if c != "-"}
            mark = " **(tools disagree)**" if len(vals) > 1 else ""
            L.append(f"| {f}{mark} | " + " | ".join(cells) + " |")
        errs = [(n, r["error"]) for n in names for r in tools[n]["results"]
                if r["id"] == t["id"] and r.get("error")]
        if errs:
            L += [""] + [f"- **{n}**: {e}" for n, e in errs]
        L.append("")
    return "\n".join(L)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ground-truth", default="/lab/ground-truth.yaml")
    ap.add_argument("--cafile", default="/lab/ca/out/ca-bundle.crt")
    ap.add_argument("--openssl", default="openssl")
    ap.add_argument("--out-dir", default="/lab/results")
    ap.add_argument("--tools", nargs="*", help=f"subset of: {', '.join(ad.BY_NAME)}")
    ap.add_argument("--only", nargs="*", help="target ids")
    ap.add_argument("--workers", type=int, default=4, help="parallel targets per tool")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--target", action="append", default=[],
                    help="name=host:port:tls|ssh - a server without ground truth (unscored)")
    args = ap.parse_args()

    targets = lc.adhoc_targets(args.target) if args.target else \
        lc.load_targets(args.ground_truth, args.only)
    ctx = ad.Ctx(cafile=args.cafile, openssl=args.openssl, timeout=args.timeout)
    chosen = [ad.BY_NAME[n] for n in args.tools] if args.tools else ad.ALL
    report = {"timestamp_utc": lc.timestamp(), "versions": lc.lab_versions(), "tools": {}}
    for tool in chosen:
        if not tool.available(ctx):
            print(f"[skip] {tool.name}: not installed")
            report["tools"][tool.name] = {"available": False, "homepage": tool.homepage}
            continue
        ver = tool.version(ctx)
        print(f"[run ] {tool.name} {ver}", flush=True)
        rows = evaluate(tool, targets, ctx, args.workers)
        s = summarise(rows)
        report["tools"][tool.name] = {"available": True, "version": ver, "homepage": tool.homepage,
                                      "summary": s, "results": rows}
        if args.target:
            for r in rows:
                if r.get("applicable"):
                    print(f"       {r['id']}: {lc.derive(r.get('observed') or {})}"
                          + (f"  error: {r['error']}" if r.get("error") else ""))
            continue
        acc = f"{s['accuracy']:.0%}" if s["accuracy"] is not None else "-"
        print(f"       accuracy {acc}  wrong {s['wrong']}  not reported {s['not_reported']}")

    stamp = report["timestamp_utc"]
    if args.target:
        name = "custom-" + "-".join(t["id"] for t in targets) + f"-{stamp}"
        jp = lc.write_json(args.out_dir, f"{name}.json", report)
        mp = jp.with_suffix(".md")
        mp.write_text(markdown_unscored(report, targets))
        print(f"\nReport: {mp}")
        return 0
    jp = lc.write_json(args.out_dir, f"tools-{stamp}.json", report)
    out = Path(args.out_dir)
    with open(out / f"tools-{stamp}.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["tool", "version", "case", "field", "status", "expected", "observed"])
        for name, t in report["tools"].items():
            for r in t.get("results", []):
                for f, v in (r.get("score") or {}).items():
                    w.writerow([name, t["version"], r["id"], f, v["status"], v["expected"], v["observed"]])
    (out / f"tools-{stamp}.md").write_text(markdown(report, targets))
    print(f"\nReport: {out / f'tools-{stamp}.md'}\nData:   {jp} (+ .csv)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
