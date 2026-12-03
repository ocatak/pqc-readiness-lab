#!/usr/bin/env python3
"""Client-side readiness: which key exchange does each client stack negotiate *by default*?

Every client connects with its default settings to `client-observer`, an nginx server that
accepts all common hybrid and classical groups without forcing any and echoes the group it
negotiated. The OpenSSH client is tested against `ssh-default`.

A server can only use post-quantum key exchange if the client offers it, so this is the
other half of migration. Results: results/clients-<timestamp>.json and .md.
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys

import labcore as lc

PROXY_VARS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy",
              "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS")

NODE_JS = ("const https=require('https'),fs=require('fs');"
           "https.get(process.argv[1],{ca:fs.readFileSync(process.argv[2])},r=>{let b='';"
           "r.on('data',d=>b+=d);r.on('end',()=>process.stdout.write(b))})"
           ".on('error',e=>{console.error(e.message);process.exit(1)})")
PY = ("import ssl,sys,urllib.request;"
      "c=ssl.create_default_context(cafile=sys.argv[2]);"
      "print(urllib.request.urlopen(sys.argv[1],context=c).read().decode(),end='')")


def clients(url: str, ca: str, ssh_target: str):
    host_port = url.split("//", 1)[1].split("/", 1)[0]
    if ":" not in host_port:  # s_client defaults to port 4433, not 443
        host_port += ":443"
    ssh_host, _, ssh_port = ssh_target.partition(":")
    return [
        {"name": "openssl s_client", "library": "OpenSSL (system)",
         # group read from the handshake itself (-brief), not from the HTTP reply
         "cmd": ["openssl", "s_client", "-connect", host_port, "-servername", host_port.split(":")[0],
                 "-CAfile", ca, "-brief"],
         "version": ["openssl", "version"]},
        {"name": "curl", "library": "libcurl + OpenSSL (system)",
         "cmd": ["curl", "-sS", "--cacert", ca, url], "version": ["curl", "--version"]},
        {"name": "wget", "library": "GnuTLS or OpenSSL (as packaged)",
         "cmd": ["wget", "-qO-", f"--ca-certificate={ca}", url],
         # first lines include the TLS backend, e.g. "+ssl/gnutls"
         "version": ["sh", "-c", "wget --version | head -n 4 | tr '\\n' ' '"]},
        {"name": "python3 urllib", "library": "Python ssl module",
         "cmd": ["python3", "-c", PY, url, ca],
         "version": ["python3", "-c", "import ssl,sys; print(sys.version.split()[0], ssl.OPENSSL_VERSION)"]},
        {"name": "node https", "library": "Node.js TLS",
         "cmd": ["node", "-e", NODE_JS, url, ca],
         "version": ["node", "-p", "process.version+' openssl '+process.versions.openssl"]},
        {"name": "go net/http", "library": "Go crypto/tls (defaults)",
         "cmd": ["pqclient-go", url, ca], "version": ["sh", "-c", f"pqclient-go {url} {ca} 2>&1 >/dev/null"]},
        {"name": "java HttpClient", "library": "JDK JSSE (defaults)",
         "cmd": ["java", "/opt/clients/java/PqClient.java", url], "version": ["java", "-version"]},
        {"name": "OpenSSH client", "library": "OpenSSH (defaults)", "ssh": True,
         "cmd": ["ssh", "-vv", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                 "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5",
                 "-p", ssh_port or "22", f"nobody@{ssh_host}", "true"],
         "version": ["ssh", "-V"]},
    ]


def first_line(text: str) -> str:
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith(("Picked up", "NOTE:")):
            return line[:240]
    return ""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="https://client-observer/")
    ap.add_argument("--cafile", default="/lab/ca/out/ca-bundle.crt")
    ap.add_argument("--ssh-target", default="ssh-default", help="host or host:port")
    ap.add_argument("--out-dir", default="/lab/results")
    ap.add_argument("--timeout", type=float, default=30.0)
    args = ap.parse_args()

    for v in PROXY_VARS:  # lab traffic must never go through a proxy
        os.environ.pop(v, None)

    rows = []
    for c in clients(args.url, args.cafile, args.ssh_target):
        if shutil.which(c["cmd"][0]) is None:
            rows.append({"client": c["name"], "library": c["library"], "status": "not installed"})
            print(f"[skip] {c['name']}: not installed")
            continue
        ver = first_line(lc.run(c["version"], 20)[1])
        rc, out = lc.run(c["cmd"], args.timeout)
        if c.get("ssh"):
            group = lc.find(r"kex: algorithm: (\S+)", out)
            pq = bool(group and (group.startswith("mlkem") or group.startswith("sntrup")))
        else:
            raw = (lc.find(r"group=(\S+)", out) or lc.find(r"Negotiated TLS1\.3 group: (\S+)", out)
                   or lc.find(r"Temp Key: (?:ECDH, )?([^,\s]+)", out))
            group = lc.group_name(raw)
            pq = group in lc.PQ_GROUPS
        status = "ok" if group else f"failed (rc={rc})"
        rows.append({"client": c["name"], "library": c["library"], "version": ver,
                     "negotiated": group, "post_quantum": pq if group else None, "status": status,
                     "evidence": out[-600:] if not group else None})
        print(f"[{'PQ  ' if pq else 'CLAS' if group else 'FAIL'}] {c['name']:<18} {group or status:<24} {ver}")

    stamp = lc.timestamp()
    jp = lc.write_json(args.out_dir, f"clients-{stamp}.json",
                       {"timestamp_utc": stamp, "url": args.url, "ssh_target": args.ssh_target,
                        "versions": lc.lab_versions(), "clients": rows})
    md = ["# Client defaults - " + stamp, "",
          f"Every client connected with default settings to `{args.url}` (TLS) or "
          f"`{args.ssh_target}` (SSH).", "",
          "| Client | Library | Version | Negotiated | Post-quantum |", "|---|---|---|---|---|"]
    for r in rows:
        pq = {True: "yes", False: "**no**", None: "-"}[r.get("post_quantum")]
        md.append(f"| {r['client']} | {r['library']} | {r.get('version', '')} | "
                  f"{r.get('negotiated') or r['status']} | {pq} |")
    mdp = jp.with_suffix(".md")
    mdp.write_text("\n".join(md) + "\n")
    print(f"\nReport: {mdp}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
