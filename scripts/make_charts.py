#!/usr/bin/env python3
"""Draw the charts in assets/charts/ from the archived results (standard library only).

  python3 scripts/make_charts.py      # reads results/paper-commag-2027, writes light + dark SVG
"""
import csv
import json
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "results" / "paper-commag-2027"
OUT = ROOT / "assets" / "charts"
FONT = "system-ui,-apple-system,'Segoe UI',Roboto,sans-serif"
W = 720
CITE = ('F. O. Catak and M. Kuzlu, "Can You Track Your Post-Quantum Migration? Lessons from a Ground-Truth Testbed',
        'for PQC Readiness Tools," arXiv:2612.35590, 2026.')
THEMES = {
    "light": dict(bg="#ffffff", ink="#191919", dim="#666666", line="#e7e7e7", none="#d4d4d4",
                  yes="#257de0", no="#f47230"),
    "dark": dict(bg="#191919", ink="#efefef", dim="#9c9c9c", line="#303030", none="#4a4a4a",
                 yes="#338ced", no="#e76624"),
}
TOOLS = ["testssl.sh", "sslyze", "ssh-audit", "pqaudit", "qprobe", "pqcscan", "nmap", "sslscan"]
CASES = [  # id, label
    ("tls-hybrid", "X25519 hybrid"), ("tls-hybrid-hrr", "X25519 hybrid, forced retry"),
    ("tls-hybrid-only", "X25519 hybrid only"), ("tls-default", "OpenSSL 3.5 defaults"),
    ("cdn-edge", "CDN edge"), ("mqtt-broker", "MQTT broker"),
    ("tls-mldsa", "ML-DSA certificate"), ("tls-nist-hybrid", "P-256 hybrid"),
    ("tls-cnsa", "P-384 hybrid (CNSA style)"), ("tls-pure-mlkem", "Pure ML-KEM"),
    ("ssh-mlkem", "SSH, ML-KEM"), ("ssh-sntrup", "SSH, sntrup761"), ("ssh-default", "SSH, OpenSSH 10 defaults"),
    ("tls-classical", "TLS 1.3, classical"), ("tls-legacy12", "TLS 1.2 only"), ("ssh-classical", "SSH, classical"),
]


class Svg:
    def __init__(self, t, h, title, desc):
        self.t, self.h, self.title, self.desc, self.p = t, h, title, desc, []

    def text(self, x, y, s, size=14, fill="ink", anchor="start", weight=400):
        col = self.t.get(fill, fill)
        self.p.append(f'<text x="{x:g}" y="{y:g}" font-size="{size}" fill="{col}" text-anchor="{anchor}" '
                      f'font-weight="{weight}">{escape(str(s))}</text>')

    def rect(self, x, y, w, h, fill, r=0):
        self.p.append(f'<rect x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}" rx="{r}" fill="{self.t[fill]}"/>')

    def hline(self, y, x1=24, x2=W - 24):
        self.p.append(f'<path d="M{x1} {y:g}H{x2}" stroke="{self.t["line"]}"/>')

    def head(self, sub):
        self.text(24, 38, self.title, 19, weight=600)
        self.text(24, 61, sub, 14, "dim")

    def mark(self, cx, cy, kind, s=20):
        """yes = tick on blue, no = cross on orange, none = grey dash: shape repeats the colour."""
        if kind == "none":
            self.rect(cx - 5, cy - 1.25, 10, 2.5, "dim", 1)
            return
        self.rect(cx - s / 2, cy - s / 2, s, s, kind, 4)
        d = (f"M{cx-4.5:g} {cy+.5:g}l3 3.2l6-7" if kind == "yes"
             else f"M{cx-3.8:g} {cy-3.8:g}l7.6 7.6m0-7.6l-7.6 7.6")
        self.p.append(f'<path d="{d}" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" '
                      f'stroke-linejoin="round"/>')

    def out(self):
        self.hline(self.h + 4)
        for i, line in enumerate(CITE):
            self.text(24, self.h + 24 + i * 16, line, 12, "dim")
        self.h += 54
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {self.h}" width="{W}" height="{self.h}" '
                f'role="img" aria-labelledby="t d" font-family="{FONT}"><title id="t">{escape(self.title)}</title>'
                f'<desc id="d">{escape(self.desc)}</desc><rect width="{W}" height="{self.h}" rx="8" fill="{self.t["bg"]}"/>'
                + "\n".join(self.p) + "</svg>\n")


def load():
    tools = json.loads((SRC / "tools-20261203T132452Z.json").read_text())["tools"]
    clients = json.loads((SRC / "clients-20261203T132707Z.json").read_text())["clients"]
    rows = [r for r in (SRC / "desktop-clients.csv").read_text().splitlines() if not r.startswith("#")]
    cbom = json.loads((SRC / "cbom-20261203T132600Z" / "combined.cbom.json").read_text())["components"]
    return tools, clients, list(csv.DictReader(rows)), cbom


def pq_status(tools, tool, case):
    """Did the tool say correctly whether this server supports post-quantum key exchange?"""
    r = next(x for x in tools[tool]["results"] if x["id"] == case)
    if not r.get("applicable"):
        return None
    f = r["score"].get("pq_any") or r["score"].get("pq_kex")
    return f


def inventory(t, tools, cbom):
    exp = [(pq_status(tools, "baseline-openssl", c) or {})["expected"] for c, _ in CASES]
    algos = [c for c in cbom if (c.get("cryptoProperties") or {}).get("assetType") == "algorithm"]
    pq = [c for c in algos if any(k in c["name"].lower() for k in ("mlkem", "ml-kem", "mldsa", "ml-dsa", "sntrup"))]
    n, total, a, z = sum(exp), len(exp), len(algos), len(pq)
    assert (n, total, a, z, len(cbom)) == (13, 16, 66, 0, 112)
    s = Svg(t, 306, "The servers support post-quantum, but the inventory misses it",
            f"{n} of {total} servers support post-quantum key exchange. {z} of the {a} algorithm entries in the "
            "combined inventory are post-quantum.")
    s.head("Each square is one server or one algorithm entry in the combined inventory (CBOM)")
    for x, head, sub, k, tot, cols in ((24, f"{n} of {total} servers", "support post-quantum key exchange", n, total, 11),
                                       (384, f"{z} of {a} algorithm entries", "in the inventory are post-quantum", z, a, 11)):
        s.text(x, 104, head, 22, weight=600)
        s.text(x, 126, sub, 14, "dim")
        for i in range(tot):
            s.rect(x + (i % cols) * 24, 144 + (i // cols) * 20, 20, 16, "yes" if i < k else "none", 3)
    s.rect(24, 279, 12, 12, "yes", 3); s.text(42, 290, "Post-quantum", 13, "dim")
    s.rect(146, 279, 12, 12, "none", 3); s.text(164, 290, "Not post-quantum", 13, "dim")
    return s


def matrix(t, tools, _):
    x0, dx, y0, dy = 258, 59, 134, 26
    ok = {k: [pq_status(tools, k, c) for c, _ in CASES[:13]] for k in TOOLS}
    full = [k for k in TOOLS if all(v is None or v["status"] == "correct" for v in ok[k])]
    s = Svg(t, 634, "Which tools recognised post-quantum key exchange?",
            "Grid of 16 servers and 8 tools. Correct on every post-quantum server they could test: " + ", ".join(full)
            + ". The others gave a wrong answer or no answer on at least one.")
    s.head("One row per server; blank means the tool does not cover that protocol")
    for i, k in enumerate(TOOLS):
        s.text(x0 + i * dx, 98, k, 12, anchor="middle", weight=600)
        s.text(x0 + i * dx, 114, tools_version(tools, k), 11, "dim", "middle")
    y = y0
    for i, (cid, label) in enumerate(CASES):
        if i in (0, 13):
            y += 10 if i else 4
            s.hline(y - 6)
            s.text(24, y + 13, "Post-quantum servers" if i == 0 else "Classical servers", 13, "dim", weight=600)
            y += 34
        s.text(24, y + 5, label, 14)
        for j, k in enumerate(TOOLS):
            f = pq_status(tools, k, cid)
            if f:
                s.mark(x0 + j * dx, y, {"correct": "yes", "wrong": "no", "not_reported": "none"}[f["status"]])
        y += dy
    s.h = y + 30
    for x, k, lab in ((34, "yes", "Correct"), (134, "no", "Wrong"), (224, "none", "No answer")):
        s.mark(x, y + 5, k, 16); s.text(x + 15, y + 10, lab, 13, "dim")
    return s


def tools_version(tools, k):
    return {"testssl.sh": "3.3dev", "pqaudit": "0.4.0", "nmap": "7.95", "sslscan": "2.1.5"}.get(k, tools[k]["version"])


def answers(t, tools, _):
    x0, w, y0, dy = 122, 480, 122, 34
    order = sorted(TOOLS, key=lambda k: -tools[k]["summary"]["correct"] / tools[k]["summary"]["total"])
    s = Svg(t, 432, "How much did each tool report, and was it right?",
            "Share of applicable properties per tool: " + "; ".join(
                "{} {correct} correct, {wrong} wrong, {not_reported} not reported".format(k, **tools[k]["summary"])
                for k in order))
    s.head("Share of the properties each tool could have reported; the column on the right counts them")
    for x, k, lab in ((24, "yes", "Correct"), (106, "no", "Wrong"), (180, "none", "Not reported")):
        s.rect(x, 82, 12, 12, k, 3); s.text(x + 18, 93, lab, 13, "dim")
    s.text(W - 24, 93, "Properties", 12, "dim", "end")
    bottom = y0 + dy * len(order) - 6
    for p in range(0, 101, 25):
        x = x0 + w * p / 100
        s.p.append(f'<path d="M{x:g} {y0-12}V{bottom}" stroke="{t["line"]}"/>')
        s.text(x, bottom + 18, f"{p}%", 12, "dim", "middle")
    for i, k in enumerate(order):
        m, y, x = tools[k]["summary"], y0 + i * dy, x0
        s.text(x0 - 12, y + 14, k, 14, anchor="end")
        for key, col, ink in (("correct", "yes", "#fff"), ("wrong", "no", "#fff"), ("not_reported", "none", "ink")):
            if not m[key]:
                continue
            seg = w * m[key] / m["total"]
            s.rect(x, y, max(seg - 2, 2), 18, col, 2)
            pct = f"{m[key]/m['total']:.0%}"
            if seg > 44:
                s.text(x + 8, y + 13.5, pct, 12, ink, weight=600)
            x += seg
        s.text(W - 24, y + 14, m["total"], 13, "dim", "end")
    return s


def clients_chart(t, clients, desktop):
    lab = [(c["client"], c["negotiated"], bool(c["post_quantum"])) for c in clients]
    desk = [(c["client"], c["negotiated"], c["post_quantum"].strip() == "yes") for c in desktop]
    n = lambda rows: sum(r[2] for r in rows)
    s = Svg(t, 372, "Same computer, different answers: client defaults",
            f"{n(lab)} of {len(lab)} lab clients and {n(desk)} of {len(desk)} desktop clients negotiated post-quantum "
            "key exchange by default. " + "; ".join(f"{a}: {b}" for a, b, _ in lab + desk))
    s.head("Key exchange each client negotiated with its default settings")
    short = {"mlkem768x25519-sha256": "mlkem768x25519"}
    for x, head, rows in ((24, "Lab, Debian 13", lab), (384, "Desktop, macOS 26", desk)):
        s.text(x, 98, f"{head}: {n(rows)} of {len(rows)}", 15, weight=600)
        s.hline(109, x, x + 312)
        for i, (name, group, pq) in enumerate(sorted(rows, key=lambda r: not r[2])):
            y = 129 + i * 26
            s.mark(x + 9, y, "yes" if pq else "no", 18)
            s.text(x + 28, y + 5, name, 14)
            s.text(x + 312, y + 5, short.get(group, group), 13, "dim", "end")
    s.mark(33, 351, "yes", 16); s.text(48, 356, "Post-quantum", 13, "dim")
    s.mark(155, 351, "no", 16); s.text(170, 356, "Classical", 13, "dim")
    return s


def main():
    tools, clients, desktop, cbom = load()
    OUT.mkdir(parents=True, exist_ok=True)
    for mode, t in THEMES.items():
        for name, svg in (("inventory-gap", inventory(t, tools, cbom)), ("detection-matrix", matrix(t, tools, None)),
                          ("tool-answers", answers(t, tools, None)), ("client-defaults", clients_chart(t, clients, desktop))):
            p = OUT / f"{name}-{mode}.svg"
            p.write_text(svg.out(), encoding="utf-8")
            print(p.relative_to(ROOT))


if __name__ == "__main__":
    main()
