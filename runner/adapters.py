"""Adapters: run a third-party tool against one lab target and map its output to lab fields.

Every adapter returns (observed, evidence). A field the tool cannot measure is left out
(scored as "not_reported"); a field it measured wrongly is scored "wrong".
"""
from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

import labcore as lc

PQ_NAMES = set(lc.PQ_GROUPS)


@dataclass
class Ctx:
    cafile: str = "/lab/ca/out/ca-bundle.crt"
    openssl: str = "openssl"
    timeout: float = 10.0
    tool_timeout: float = 300.0
    testssl: str = os.environ.get("TESTSSL", "/opt/testssl/testssl.sh")
    workdir: Path = field(default_factory=lambda: Path(tempfile.mkdtemp(prefix="pqclab-")))


def pq_from_names(names) -> list[str]:
    out = set()
    for n in names:
        g = lc.group_name(n)
        if g in PQ_NAMES:
            out.add(g)
    return sorted(out)


def _tmp(ctx: Ctx, t: dict, suffix: str) -> Path:
    p = ctx.workdir / f"{t['id']}{suffix}"
    if p.exists():
        p.unlink()
    return p


# ============================================================================ baseline
class Baseline:
    name, protocols = "baseline-openssl", {"tls", "ssh"}
    homepage = "this repository (openssl s_client + raw SSH KEXINIT parser)"

    def available(self, ctx): return shutil.which(ctx.openssl) is not None

    def version(self, ctx): return lc.run([ctx.openssl, "version"], 10)[1].strip()

    def run(self, t, ctx):
        if t["protocol"] == "tls":
            return lc.baseline_tls(t, ctx.openssl, ctx.cafile, ctx.timeout)
        return lc.baseline_ssh(t, ctx.timeout)


# ============================================================================ testssl.sh
class Testssl:
    name, protocols = "testssl.sh", {"tls"}
    homepage = "https://github.com/testssl/testssl.sh"

    def available(self, ctx): return Path(ctx.testssl).exists()

    def version(self, ctx):
        src = Path(ctx.testssl).read_text(errors="replace")
        ver = lc.find(r'VERSION="([^"]+)"', src) or "?"
        rc, commit = lc.run(["git", "-C", str(Path(ctx.testssl).parent), "rev-parse", "--short", "HEAD"], 10)
        if rc == 0:
            ver += f" @{commit.strip()}"
        return ver + f" (openssl: {lc.run([ctx.openssl, 'version'], 10)[1].split('(')[0].strip()})"

    def run(self, t, ctx):
        jf = _tmp(ctx, t, ".testssl.json")
        cmd = ["bash", ctx.testssl, "--openssl", shutil.which(ctx.openssl) or ctx.openssl,
               "--quiet", "--color", "0", "--warnings", "off", "--ip", "one",
               "-p", "-f", "-S", "--jsonfile", str(jf), f"{t['host']}:{t['port']}"]
        rc, out = lc.run(cmd, ctx.tool_timeout)
        if not jf.exists():
            return {}, {"error": f"no JSON output (rc={rc})", "tail": out[-800:]}
        items = {e["id"]: e.get("finding", "") for e in json.loads(jf.read_text())}
        kems = items.get("FS_KEMs", "")
        pq = pq_from_names(kems.split()) if "not" not in kems.lower() else []
        curves = items.get("FS_ECDHE_curves", "")
        obs = {
            "tls13": items.get("TLS1_3", "").startswith("offered"),
            "tls12": items.get("TLS1_2", "").startswith("offered"),
            "pq_groups": pq,
            "hybrid_mlkem": lc.HYBRID in pq,
            "classical_client_ok": bool(curves.strip()) and "not" not in curves.lower(),
            "cert_sig": lc.sig_family((items.get("cert_keySize") or "").split(" ")[0]
                                      .replace("EC", "ecdsa") or None),
        }
        keep = {k: v for k, v in items.items()
                if k.startswith(("TLS1", "FS_", "cert_keySize", "cert_signatureAlgorithm"))}
        return obs, {"findings": keep}


# ============================================================================ sslyze
class Sslyze:
    name, protocols = "sslyze", {"tls"}
    homepage = "https://github.com/nabla-c0d3/sslyze"

    def available(self, ctx): return lc.run(["python3", "-m", "sslyze", "--help"], 60)[0] == 0

    def version(self, ctx):
        return lc.run(["python3", "-c", "import importlib.metadata as m; print(m.version('sslyze'))"],
                      30)[1].strip()

    def run(self, t, ctx):
        jf = _tmp(ctx, t, ".sslyze.json")
        cmd = ["python3", "-m", "sslyze", f"{t['host']}:{t['port']}", "--supported_groups",
               "--tlsv1_2", "--tlsv1_3", "--certinfo", f"--json_out={jf}"]
        rc, out = lc.run(cmd, ctx.tool_timeout)
        if not jf.exists():
            return {}, {"error": f"no JSON output (rc={rc})", "tail": out[-800:]}
        sr = json.loads(jf.read_text())["server_scan_results"][0]
        if sr.get("scan_status") != "COMPLETED":
            return {}, {"error": sr.get("connectivity_error_trace", "")[-500:]}
        r = sr["scan_result"]

        def accepted(k):
            res = (r.get(k) or {}).get("result") or {}
            return len(res.get("accepted_cipher_suites") or []) > 0

        obs = {"tls13": accepted("tls_1_3_cipher_suites"), "tls12": accepted("tls_1_2_cipher_suites")}
        groups = (r.get("supported_groups") or {}).get("result")
        if groups:
            pq = pq_from_names(groups.get("supported_post_quantum_groups") or [])
            obs["pq_groups"] = pq
            obs["hybrid_mlkem"] = lc.HYBRID in pq
            ec = groups.get("supported_elliptic_curve_groups")
            ff = groups.get("supported_finite_field_dh_groups")
            if ec or ff:
                obs["classical_client_ok"] = True
            elif ec is not None:  # tested and nothing classical accepted (None = could not test)
                obs["classical_client_ok"] = False
        ci = (r.get("certificate_info") or {}).get("result")
        if ci:
            leaf = ci["certificate_deployments"][0]["received_certificate_chain"][0]
            obs["cert_sig"] = lc.sig_family(leaf["public_key"]["algorithm"].replace("PublicKey", ""))
        ev = {"supported_groups": groups, "status": {k: (r.get(k) or {}).get("status") for k in r}}
        return obs, ev


# ============================================================================ pqcscan
class Pqcscan:
    name, protocols = "pqcscan", {"tls", "ssh"}
    homepage = "https://github.com/anvilsecure/pqcscan"

    def available(self, ctx): return shutil.which("pqcscan") is not None

    def version(self, ctx):
        return lc.find(r"(\d+\.\d+\.\d+)", lc.run(["pqcscan", "--version"], 10)[1]) or "?"

    def run(self, t, ctx):
        jf = _tmp(ctx, t, ".pqcscan.json")
        target = f"{t['host']}:{t['port']}"
        if t["protocol"] == "tls":
            cmd = ["pqcscan", "tls-scan", "-t", target, "--test-nonpqc-algos", "-o", str(jf)]
        else:
            cmd = ["pqcscan", "ssh-scan", "-t", target, "-o", str(jf)]
        rc, out = lc.run(cmd, ctx.tool_timeout)
        if not jf.exists():
            return {}, {"error": f"no JSON output (rc={rc})", "tail": out[-800:]}
        res = json.loads(jf.read_text())["results"][0]
        r = res.get("Tls") or res.get("Ssh") or {}
        if r.get("error"):
            return {}, {"error": r["error"], "raw": r}
        if t["protocol"] == "tls":
            pq = pq_from_names((r.get("hybrid_algos") or []) + (r.get("pqc_algos") or []))
            obs = {"pq_groups": pq, "hybrid_mlkem": lc.HYBRID in pq}
            # pqcscan only speaks TLS 1.3: an empty non-PQC list cannot distinguish
            # "hybrid only" from "TLS 1.2 only", so only a non-empty list is an answer.
            if r.get("nonpqc_algos"):
                obs["classical_client_ok"] = True
        else:
            obs = lc.ssh_fields_from_kex(r.get("pqc_algos") or [])
        return obs, {"raw": r}


# ============================================================================ pqaudit
class Pqaudit:
    name, protocols = "pqaudit", {"tls"}
    homepage = "https://github.com/YasogaN/pqaudit"

    def available(self, ctx): return shutil.which("pqaudit") is not None

    def version(self, ctx): return lc.run(["pqaudit", "--version"], 10)[1].strip()

    def run(self, t, ctx):
        cmd = ["pqaudit", "-o", "json", "--insecure", "--full-scan",
               "--timeout", str(int(ctx.timeout * 1000)), f"{t['host']}:{t['port']}"]
        rc, out = lc.run(cmd, ctx.tool_timeout)
        try:
            tr = lc.first_json(out)["targets"][0]
        except (ValueError, KeyError, IndexError):
            return {}, {"error": f"unparseable output (rc={rc})", "tail": out[-800:]}
        if tr.get("error"):
            return {}, {"error": tr["error"]}
        kinds, hrr_groups, pqc_groups = [], [], []
        for f in tr.get("findings") or []:
            k = f.get("kind")
            name = next(iter(k)) if isinstance(k, dict) else k
            kinds.append(name)
            if name == "HybridKeyExchangeHrrRequired":
                hrr_groups.append(((k[name] or {}).get("group") or {}).get("name"))
            elif name == "PqcSupportedButClassicalNegotiated":
                # PQA016: the default offer ended in a classical group, but the PQC-only probe
                # succeeded, so pqaudit does report post-quantum support
                pqc_groups.append(((k[name] or {}).get("pqc_group") or {}).get("name"))
        ng = tr.get("negotiated_group") or {}
        suite = (tr.get("negotiated_suite") or {}).get("id") or 0
        dg = tr.get("downgrade")
        is13 = 0x1301 <= suite <= 0x1305
        # TLS 1.2: either the downgrade probe was accepted, or 1.2 was the best the server offered
        tls12 = (isinstance(dg, dict) and (dg.get("Accepted") or {}).get("negotiated_version") == "Tls12") \
            or (suite != 0 and not is13)
        leaf = ((tr.get("cert_chain") or {}).get("entries") or [{}])[0]
        obs = {
            "tls13": is13,
            "tls12": tls12,
            "hybrid_mlkem": lc.HYBRID in [ng.get("name"), *pqc_groups],
            "pq_any": bool(ng.get("is_pqc") or pqc_groups) if ng else None,
            # lab field = HRR to X25519MLKEM768 specifically (pqaudit also reports HRR to other hybrids)
            "hrr_to_hybrid": lc.HYBRID in hrr_groups,
            "classical_client_ok": bool(tr.get("classical_fallback"))
            or "ClassicalKeyExchangeOnly" in kinds,
            "cert_sig": lc.sig_family(leaf.get("algorithm")),
        }
        return obs, {"negotiated_group": ng, "downgrade": dg, "findings": kinds, "hrr_groups": hrr_groups,
                     "pqc_groups": pqc_groups,
                     "score": (tr.get("score") or {}).get("total")}


# ============================================================================ ssh-audit
class SshAudit:
    name, protocols = "ssh-audit", {"ssh"}
    homepage = "https://github.com/jtesta/ssh-audit"

    def available(self, ctx): return shutil.which("ssh-audit") is not None

    def version(self, ctx):
        out = lc.run(["ssh-audit", "-h"], 10)[1]
        return lc.find(r"ssh-audit v([\d.]+)", out) or lc.run(
            ["python3", "-c", "import importlib.metadata as m; print(m.version('ssh-audit'))"], 10)[1].strip()

    def run(self, t, ctx):
        rc, out = lc.run(["ssh-audit", "-j", "-p", str(t["port"]), t["host"]], ctx.tool_timeout)
        try:
            d = lc.first_json(out)
        except ValueError:
            return {}, {"error": f"unparseable output (rc={rc})", "tail": out[-500:]}
        kex = [k["algorithm"] for k in d.get("kex", [])]
        pq_warned = [k["algorithm"] for k in d.get("kex", [])
                     if "post-quantum" in json.dumps(k.get("notes", {})).lower()
                     and "warn" in (k.get("notes") or {})]
        return lc.ssh_fields_from_kex(kex), {"kex": kex, "flagged_not_pq": pq_warned}


# ============================================================================ nmap
class Nmap:
    name, protocols = "nmap", {"tls", "ssh"}
    homepage = "https://nmap.org (ssl-enum-ciphers, ssl-cert, ssh2-enum-algos)"

    def available(self, ctx): return shutil.which("nmap") is not None

    def version(self, ctx): return lc.run(["nmap", "--version"], 10)[1].splitlines()[0].strip()

    def run(self, t, ctx):
        xf = _tmp(ctx, t, ".nmap.xml")
        scripts = "ssl-enum-ciphers,ssl-cert" if t["protocol"] == "tls" else "ssh2-enum-algos"
        rc, out = lc.run(["nmap", "-Pn", "-n", "-p", str(t["port"]), "--script", scripts,
                          "-oX", str(xf), t["host"]], ctx.tool_timeout)
        if not xf.exists():
            return {}, {"error": f"no XML output (rc={rc})", "tail": out[-500:]}
        root = ET.parse(xf).getroot()
        scripts_by_id = {s.get("id"): s for s in root.iter("script")}
        if t["protocol"] == "ssh":
            s = scripts_by_id.get("ssh2-enum-algos")
            if s is None:
                return {}, {"error": "ssh2-enum-algos produced no output"}
            kex = [e.text for tb in s.findall("table") if tb.get("key") == "kex_algorithms"
                   for e in tb.findall("elem")]
            return lc.ssh_fields_from_kex(kex), {"kex": kex}
        s = scripts_by_id.get("ssl-enum-ciphers")
        if s is None:
            return {}, {"error": "ssl-enum-ciphers produced no output"}
        versions = {tb.get("key") for tb in s.findall("table")}
        kex_info = {e.text for e in s.iter("elem") if e.get("key") == "kex_info" and e.text}
        pq = pq_from_names(kex_info)
        obs = {"tls13": "TLSv1.3" in versions, "tls12": "TLSv1.2" in versions,
               "pq_groups": pq, "hybrid_mlkem": lc.HYBRID in pq,
               "classical_client_ok": any(lc.group_name(k) not in PQ_NAMES for k in kex_info)}
        cert = scripts_by_id.get("ssl-cert")
        if cert is not None:
            pk = {e.get("key"): e.text for tb in cert.findall("table") if tb.get("key") == "pubkey"
                  for e in tb.findall("elem")}
            if pk.get("type"):
                obs["cert_sig"] = lc.sig_family(pk["type"])
        return obs, {"versions": sorted(v for v in versions if v), "kex_info": sorted(kex_info)}


# ============================================================================ sslscan
class Sslscan:
    name, protocols = "sslscan", {"tls"}
    homepage = "https://github.com/rbsec/sslscan"

    def available(self, ctx): return shutil.which("sslscan") is not None

    def version(self, ctx):
        out = re.sub(r"\x1b\[[0-9;]*m", "", lc.run(["sslscan", "--version"], 10)[1])
        return " ".join(out.split())

    def run(self, t, ctx):
        rc, out = lc.run(["sslscan", "--no-colour", "--xml=-", f"{t['host']}:{t['port']}"],
                         ctx.tool_timeout)
        try:
            root = ET.fromstring(out[out.index("<?xml"):])
        except (ValueError, ET.ParseError):
            return {}, {"error": f"unparseable XML (rc={rc})", "tail": out[-500:]}
        protos = {(p.get("type"), p.get("version")): p.get("enabled") == "1" for p in root.iter("protocol")}
        groups = [g.get("name", "").split(" ")[0] for g in root.iter("group")]
        group_ids = [g.get("id") for g in root.iter("group")]
        pq = pq_from_names(groups + [i for i in group_ids if i])
        obs = {"tls13": protos.get(("tls", "1.3"), False), "tls12": protos.get(("tls", "1.2"), False),
               "pq_groups": pq, "hybrid_mlkem": lc.HYBRID in pq,
               "classical_client_ok": any(lc.group_name(g) not in PQ_NAMES for g in groups if g)}
        pk = next(root.iter("pk"), None)
        if pk is not None and pk.get("type"):
            obs["cert_sig"] = lc.sig_family(pk.get("type"))
        return obs, {"groups": sorted(set(groups))}


# ============================================================================ qprobe (quantakrypto)
class Qprobe:
    name, protocols = "qprobe", {"tls", "ssh"}
    homepage = "https://www.npmjs.com/package/@quantakrypto/qprobe"
    MLDSA_OIDS = {"2.16.840.1.101.3.4.3.17": "mldsa", "2.16.840.1.101.3.4.3.18": "mldsa",
                  "2.16.840.1.101.3.4.3.19": "mldsa"}

    def available(self, ctx): return shutil.which("qprobe") is not None

    def version(self, ctx):
        p = Path(os.path.realpath(shutil.which("qprobe")))
        for parent in p.parents:
            pj = parent / "package.json"
            if pj.exists() and json.loads(pj.read_text()).get("name") == "@quantakrypto/qprobe":
                return json.loads(pj.read_text())["version"]
        return "?"

    def run(self, t, ctx):
        mode = "--tls" if t["protocol"] == "tls" else "--ssh"
        cmd = ["qprobe", "--i-own-this", mode, "--json", "--timeout", str(int(ctx.timeout * 1000))]
        if t["protocol"] == "tls":
            cmd += ["--servername", t["host"]]
        cmd.append(f"{t['host']}:{t['port']}")
        env_ca = {"NODE_EXTRA_CA_CERTS": ctx.cafile}
        rc, out = lc.run(["env", *[f"{k}={v}" for k, v in env_ca.items()], *cmd], ctx.tool_timeout)
        try:
            d = lc.first_json(out)
            ep = d["endpoints"][0]
        except (ValueError, KeyError, IndexError):
            return {}, {"error": f"unparseable output (rc={rc})", "tail": out[-500:]}
        rules = [f.get("ruleId") for f in d.get("findings", [])]
        if t["protocol"] == "ssh":
            pq = (ep.get("ssh") or {}).get("pqKexOffered")
            return ({"pq_kex": pq} if pq is not None else {}), {"endpoint": ep, "rules": rules}
        tls, hy = ep.get("tls") or {}, ep.get("hybrid") or {}
        obs = {}
        if tls.get("protocol") == "TLSv1.3":
            obs["tls13"] = True
        elif tls.get("protocol") == "TLSv1.2":
            obs["tls13"], obs["tls12"] = False, True
        if "error" not in hy:
            sel = hy.get("selectedGroup")
            obs["hybrid_mlkem"] = bool(hy.get("hybridSelected")) and sel == lc.PQ_GROUPS[lc.HYBRID]
            # qprobe's verdict: a "classical key exchange" finding means "not post-quantum"
            obs["pq_any"] = bool(hy.get("hybridSelected")) or lc.CODEPOINT_NAMES.get(sel) in lc.PQ_GROUPS
        kg = tls.get("kexGroup")
        if kg and lc.group_name(kg) not in PQ_NAMES:
            obs["classical_client_ok"] = True
        if tls.get("certKeyType"):
            obs["cert_sig"] = lc.sig_family(tls["certKeyType"].split("(")[0].replace("EC", "ecdsa"))
        elif tls.get("certSigOid") in self.MLDSA_OIDS:
            obs["cert_sig"] = "mldsa"
        return obs, {"endpoint": ep, "rules": rules, "readinessScore": (d.get("inventory") or {}).get("readinessScore")}


ALL = [Baseline(), Testssl(), Sslyze(), Pqcscan(), Pqaudit(), Qprobe(), SshAudit(), Nmap(), Sslscan()]
BY_NAME = {a.name: a for a in ALL}
