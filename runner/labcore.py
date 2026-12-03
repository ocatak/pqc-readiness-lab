"""Shared lab code: ground truth, baseline probes (openssl CLI + raw SSH KEXINIT), scoring."""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import platform
import re
import socket
import struct
import subprocess
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    raise SystemExit("PyYAML is required (apt install python3-yaml / pip install pyyaml)")

HYBRID = "X25519MLKEM768"
# Post-quantum TLS groups known to OpenSSL 3.5 (IANA name -> codepoint)
PQ_GROUPS = {
    "X25519MLKEM768": 0x11EC,
    "SecP256r1MLKEM768": 0x11EB,
    "SecP384r1MLKEM1024": 0x11ED,
    "MLKEM512": 0x0200,
    "MLKEM768": 0x0201,
    "MLKEM1024": 0x0202,
}
LEGACY_PQ = {"X25519Kyber768Draft00": 0x6399}
CODEPOINT_NAMES = {v: k for k, v in {**PQ_GROUPS, **LEGACY_PQ}.items()}
CLASSICAL_GROUPS = "X25519:prime256v1:secp384r1"
# Everything we can speak, key shares for hybrid + X25519 (browser-like); server may HRR to any.
BROAD_GROUPS = "*X25519MLKEM768:*X25519:prime256v1:secp384r1:secp521r1:" + ":".join(
    g for g in PQ_GROUPS if g != HYBRID)

TLS_FIELDS = ["tls13", "tls12", "hybrid_mlkem", "pq_groups", "pq_any", "hrr_to_hybrid",
              "classical_client_ok", "cert_sig"]
SSH_FIELDS = ["mlkem_kex", "sntrup_kex", "pq_kex"]


# --------------------------------------------------------------------------- helpers
def load_targets(path: str, only: list[str] | None = None) -> list[dict]:
    gt = yaml.safe_load(Path(path).read_text())
    return [t for t in gt["targets"] if not only or t["id"] in only]


def adhoc_targets(specs: list[str]) -> list[dict]:
    """--target name=host:port:proto (proto tls|ssh) -> target dicts without ground truth."""
    out = []
    for spec in specs:
        name, _, rest = spec.partition("=")
        host, port, proto = (rest or name).rsplit(":", 2)
        if proto not in ("tls", "ssh"):
            raise SystemExit(f"--target {spec}: protocol must be tls or ssh")
        out.append({"id": name if rest else host, "host": host, "port": int(port),
                    "protocol": proto, "expect": {}})
    return out


def find(pattern: str, text: str, group: int = 1):
    m = re.search(pattern, text)
    return m.group(group) if m else None


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def group_name(raw: str | None) -> str | None:
    """Normalise a group as printed by tools/servers (names or 0x.... codepoints)."""
    if not raw:
        return None
    raw = raw.strip()
    if raw.lower().startswith("0x"):
        try:
            return CODEPOINT_NAMES.get(int(raw, 16), raw)
        except ValueError:
            return raw
    for name in {**PQ_GROUPS, **LEGACY_PQ}:
        if raw.lower() == name.lower():
            return name
    return raw


def sig_family(text) -> str | None:
    if isinstance(text, dict):  # e.g. pqaudit {"Rsa": {...}}
        text = next(iter(text), None)
    if not text:
        return None
    s = text.lower().replace("-", "").replace("_", "")
    for fam in ("mldsa", "slhdsa", "ecdsa", "ed25519", "ed448", "rsa"):
        if fam in s:
            return fam
    if s in ("ec", "ecpublickey", "idecpublickey", "ellipticcurvepublickey") or s.startswith("ecp"):
        return "ecdsa"
    return s


def reachability_error(host: str, port: int, timeout: float) -> str | None:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return None
    except socket.gaierror:
        return "name does not resolve (is the container running? try: docker compose ps)"
    except OSError as e:
        return f"TCP connect failed: {e.strerror or e}"


def first_json(text: str):
    """Decode the first JSON object in text (tools often print warnings around it)."""
    i = text.index("{")
    return json.JSONDecoder().raw_decode(text[i:])[0]


def run(cmd: list[str], timeout: float, input_: bytes = b"") -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, input=input_, capture_output=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).decode(errors="replace")
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except FileNotFoundError as e:
        return 127, f"not installed: {e}"


# --------------------------------------------------------------------------- TLS baseline
def s_client(openssl: str, host: str, port: int, cafile: str, extra: list[str],
             timeout: float) -> dict:
    cmd = [openssl, "s_client", "-connect", f"{host}:{port}", "-CAfile", cafile,
           "-verify_return_error", "-msg"]
    if not is_ip(host):
        cmd += ["-servername", host]
    cmd += extra
    rc, out = run(cmd, timeout)
    cipher = find(r"New, (TLSv[\d.]+), Cipher is (\S+)", out, group=0)
    ok = rc == 0 and cipher is not None and "(NONE)" not in cipher
    group = find(r"Negotiated TLS1\.3 group: (\S+)", out)
    if group in (None, "<NULL>"):
        group = find(r"(?:Peer|Server) Temp Key: (?:ECDH, )?([^,\s]+)", out)
    return {
        "ok": ok,
        "protocol": find(r"Protocol\s*: (\S+)", out) if ok else None,
        "group": group_name(group) if ok else None,
        "peer_sig": find(r"Peer signature type: (\S+)", out) if ok else None,
        "server_hellos": len(re.findall(
            r"<<< TLS [\d.]+, Handshake \[length [0-9a-f]+\], ServerHello", out)),
        "cmd": " ".join(cmd),
    }


def baseline_tls(t: dict, openssl: str, cafile: str, timeout: float) -> tuple[dict, dict]:
    h, port = t["host"], int(t["port"])

    def sc(extra):
        return s_client(openssl, h, port, cafile, extra, timeout)

    ev = {
        "tls13": sc(["-tls1_3", "-groups", BROAD_GROUPS]),
        "tls12": sc(["-tls1_2"]),
        # Hybrid supported, but the only key share sent is X25519 (first group, no '*').
        "x25519_share": sc(["-tls1_3", "-groups", f"X25519:{HYBRID}"]),
        "classical_client": sc(["-groups", CLASSICAL_GROUPS]),
    }
    pq = []
    for g in PQ_GROUPS:
        e = sc(["-tls1_3", "-groups", g])
        ev[f"pq:{g}"] = e
        if e["ok"] and e["group"] == g:
            pq.append(g)
    hs = ev["x25519_share"]
    sig_src = next((e for e in (ev["tls13"], ev["tls12"], ev["classical_client"]) if e["ok"]), {})
    obs = {
        "tls13": ev["tls13"]["ok"],
        "tls12": ev["tls12"]["ok"],
        "hybrid_mlkem": HYBRID in pq,
        "pq_groups": sorted(pq),
        "pq_any": bool(pq),
        "hrr_to_hybrid": bool(hs["ok"] and hs["group"] == HYBRID and hs["server_hellos"] >= 2),
        "classical_client_ok": ev["classical_client"]["ok"],
        "cert_sig": sig_family(sig_src.get("peer_sig")),
        "info_browser_like_group": ev["tls13"]["group"],
    }
    return obs, ev


# --------------------------------------------------------------------------- SSH baseline
def ssh_kexinit(host: str, port: int, timeout: float) -> dict:
    """Read the server's SSH_MSG_KEXINIT (sent in clear before any key exchange)."""
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(b"SSH-2.0-pqc_readiness_lab_probe\r\n")
        buf, banner = b"", None
        while banner is None:
            chunk = s.recv(4096)
            if not chunk:
                raise ConnectionError("connection closed before banner")
            buf += chunk
            while b"\n" in buf and banner is None:
                line, buf = buf.split(b"\n", 1)
                if line.startswith(b"SSH-"):
                    banner = line.rstrip(b"\r").decode(errors="replace")
        while len(buf) < 5:
            buf += _recv(s)
        pkt_len = struct.unpack(">I", buf[:4])[0]
        if pkt_len > 256 * 1024:
            raise ValueError("implausible packet length")
        while len(buf) < 4 + pkt_len:
            buf += _recv(s)
    pad_len = buf[4]
    payload = buf[5:4 + pkt_len - pad_len]
    if payload[0] != 20:
        raise ValueError(f"expected KEXINIT (20), got message {payload[0]}")
    pos, lists = 17, []
    for _ in range(10):
        n = struct.unpack(">I", payload[pos:pos + 4])[0]
        lists.append(payload[pos + 4:pos + 4 + n].decode().split(",") if n else [])
        pos += 4 + n
    return {"banner": banner, "kex_algorithms": lists[0], "host_key_algorithms": lists[1]}


def _recv(s: socket.socket) -> bytes:
    chunk = s.recv(65536)
    if not chunk:
        raise ConnectionError("connection closed early")
    return chunk


def ssh_fields_from_kex(kex: list[str]) -> dict:
    mlkem = any(k.startswith("mlkem") for k in kex)
    sntrup = any(k.startswith("sntrup") for k in kex)
    return {"mlkem_kex": mlkem, "sntrup_kex": sntrup, "pq_kex": mlkem or sntrup}


def baseline_ssh(t: dict, timeout: float) -> tuple[dict, dict]:
    ev = ssh_kexinit(t["host"], int(t["port"]), timeout)
    return ssh_fields_from_kex(ev["kex_algorithms"]), ev


# --------------------------------------------------------------------------- scoring
def normalise(field: str, value):
    if field == "pq_groups" and value is not None:
        return sorted(set(value))
    return value


def derive(observed: dict) -> dict:
    """Fill fields that follow from others (a tool that lists PQ groups answers pq_any too)."""
    o = dict(observed)
    if o.get("pq_groups") is not None and o.get("pq_any") is None:
        o["pq_any"] = len(o["pq_groups"]) > 0
    if o.get("pq_groups") is not None and o.get("hybrid_mlkem") is None:
        o["hybrid_mlkem"] = HYBRID in o["pq_groups"]
    return o


def score(expect: dict, observed: dict) -> dict:
    """Per field: correct / wrong / not_reported (tool cannot measure it or gave no answer)."""
    observed = derive(observed)
    out = {}
    for field, exp in expect.items():
        if field not in observed or observed[field] is None:
            out[field] = {"status": "not_reported", "expected": exp, "observed": None}
            continue
        got = normalise(field, observed[field])
        ok = got == normalise(field, exp)
        out[field] = {"status": "correct" if ok else "wrong", "expected": exp, "observed": got}
    return out


def timestamp() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def lab_versions(extra: dict | None = None) -> dict:
    v = {"python": platform.python_version()}
    lab = Path("/etc/pqc-lab-versions")
    if lab.exists():
        v["lab_image"] = lab.read_text().strip().splitlines()
    if extra:
        v.update(extra)
    return v


def write_json(out_dir: str, name: str, data: dict) -> Path:
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    p = d / name
    p.write_text(json.dumps(data, indent=2, default=str))
    return p
