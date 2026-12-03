#!/usr/bin/env python3
"""Show which key exchange every real client negotiated with the exposed observers.

  python3 scripts/observer_log.py            # table of all connections so far
  python3 scripts/observer_log.py --follow   # live, one line per new connection

Reads `docker logs` of the client-observer (TLS) and ssh-observer (SSH) containers.
Runs on the host; needs only Python 3 and the docker CLI.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import threading

# IANA codepoints of post-quantum TLS groups (nginx prints them as 0x....)
PQ = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
      0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024", 0x6399: "X25519Kyber768Draft00"}

TLS_RE = re.compile(r'pqclab-tls client=(\S+) group=(\S+) protocol=(\S+) cipher=\S+ '
                    r'offered=(\S*) ua="([^"]*)"')
SSH_CONN = re.compile(r"Connection from (\S+) port (\d+)")
SSH_VER = re.compile(r"remote software version (\S+)")
SSH_KEX = re.compile(r"kex: algorithm: (\S+)")


def name(g: str) -> str:
    if g.lower().startswith("0x"):
        try:
            return PQ.get(int(g, 16), g)
        except ValueError:
            return g
    return g


def is_pq(g: str) -> bool:
    return g in PQ.values() or g.startswith(("mlkem", "sntrup"))


class SshState:
    def __init__(self):
        self.client, self.version = "?", "?"


def tls_line(line: str):
    m = TLS_RE.search(line)
    if not m:
        return None
    client, group, proto, offered, ua = m.groups()
    g = name(group)
    offered_pq = [name(o) for o in offered.split(":") if is_pq(name(o))]
    return ("TLS", client, ua or "-", proto, g, is_pq(g), ",".join(offered_pq) or "none")


def ssh_line(line: str, st: SshState):
    if m := SSH_CONN.search(line):
        st.client, st.version = m.group(1), "?"
    elif m := SSH_VER.search(line):
        st.version = m.group(1)
    elif m := SSH_KEX.search(line):
        g = m.group(1)
        return ("SSH", st.client, st.version, "SSH-2", g, is_pq(g), "-")
    return None


def fmt(row) -> str:
    kind, client, who, proto, group, pq, offered = row
    flag = "PQ  " if pq else "CLAS"
    return f"[{flag}] {kind:<3} {client:<16} {group:<34} {proto:<8} offered-PQ={offered:<22} {who}"


def logs(container: str, follow: bool):
    cmd = ["docker", "logs"] + (["-f", "--since", "0s"] if follow else []) + [container]
    try:
        return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    except FileNotFoundError:
        sys.exit("docker CLI not found")


def container_id(service: str) -> str | None:
    out = subprocess.run(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.service={service}"],
                         capture_output=True, text=True).stdout.split()
    return out[0] if out else None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--follow", "-f", action="store_true")
    args = ap.parse_args()
    tls_c, ssh_c = container_id("client-observer"), container_id("ssh-observer")
    if not tls_c:
        sys.exit("client-observer is not running - start the lab with `make up` and `make expose`")
    print("[PQ  ] = post-quantum key exchange, [CLAS] = classical. offered-PQ lists the PQ groups "
          "the client offered.\n")

    def pump(container, parser):
        st = SshState()
        p = logs(container, args.follow)
        for line in p.stdout:
            row = parser(line) if parser is tls_line else parser(line, st)
            if row:
                print(fmt(row), flush=True)

    threads = [threading.Thread(target=pump, args=(tls_c, tls_line), daemon=True)]
    if ssh_c:
        threads.append(threading.Thread(target=pump, args=(ssh_c, ssh_line), daemon=True))
    for t in threads:
        t.start()
    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
