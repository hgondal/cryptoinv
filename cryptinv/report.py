from __future__ import annotations

import csv
import datetime as dt
import io
import json
import uuid
from collections import Counter, defaultdict

from . import __version__
from .model import Finding
from .policy import SEVERITY_ORDER

CSV_FIELDS = ["id", "severity", "status", "quantum_safe", "scanner", "asset_type", "primitive",
              "algorithm", "key_size", "mode", "location", "line", "confidence", "evidence",
              "recommendation"]


def summarize(findings: list[Finding]) -> dict:
    crypto = [f for f in findings if f.asset_type != "library"]
    qv = [f for f in crypto if f.quantum_safe is False and f.primitive in
          ("pke", "signature", "key-agree", "certificate", "cipher-suite")]
    return {
        "total_findings": len(findings),
        "by_severity": {s: sum(f.severity == s for f in findings) for s in reversed(SEVERITY_ORDER)},
        "by_status": dict(Counter(f.status for f in crypto)),
        "by_scanner": dict(Counter(f.scanner for f in findings)),
        "unique_assets": len({f.asset_key for f in crypto}),
        "quantum_vulnerable_public_key_uses": len(qv),
        "pq_ready_assets": sorted({f.asset_key for f in crypto if f.algorithm in
                                   ("ML-KEM", "ML-DSA", "SLH-DSA", "FN-DSA", "LMS", "XMSS",
                                    "HYBRID-PQ-KEM", "SNTRUP761-X25519")}),
        "libraries": sorted({f.algorithm for f in findings if f.asset_type == "library"}),
        "certificates": sum(f.asset_type == "certificate" for f in findings),
        "expired_certificates": sum(f.asset_type == "certificate" and f.details.get("days_until_expiry", 1) < 0
                                    for f in findings),
        "cloud_keys": sum(f.scanner == "cloud" and f.asset_type == "related-crypto-material"
                          and f.algorithm != "scan-error" for f in findings),
        "cloud_scan_errors": sum(f.algorithm == "scan-error" for f in findings),
        "top_algorithms": Counter(f.algorithm for f in crypto).most_common(15),
    }


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITY_ORDER.index(f.severity or "info"),
                                           f.location, f.line or 0, f.algorithm))


def to_json(findings: list[Finding], scope: dict) -> str:
    return json.dumps({
        "tool": "cryptinv", "version": __version__,
        "generated": dt.datetime.now(dt.timezone.utc).isoformat(),
        "scope": scope, "summary": summarize(findings),
        "findings": [f.to_dict() for f in sort_findings(findings)],
    }, indent=2, default=str)


def to_csv(findings: list[Finding]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, extrasaction="ignore")
    w.writeheader()
    for f in sort_findings(findings):
        w.writerow(f.to_dict())
    return buf.getvalue()


# ---- CycloneDX 1.6 CBOM -------------------------------------------------------
_CDX_PRIMITIVE = {"hash": "hash", "xof": "xof", "block-cipher": "block-cipher", "stream-cipher": "stream-cipher",
                  "ae": "ae", "mac": "mac", "kdf": "kdf", "pke": "pke", "signature": "signature",
                  "key-agree": "key-agree", "kem": "kem", "block-cipher-mode": "block-cipher",
                  "cipher-suite": "combiner"}
_QLEVEL = {True: 1, False: 0}


def to_cyclonedx(findings: list[Finding], scope: dict) -> str:
    groups: dict[tuple, list[Finding]] = defaultdict(list)
    for f in findings:
        if f.asset_type == "library":
            key = ("library", f.algorithm)
        elif f.asset_type == "certificate":
            key = ("certificate", f.details.get("sha256_fingerprint", f.id))
        elif f.asset_type == "related-crypto-material":
            key = ("material", f.id)
        else:
            key = (f.asset_type, f.asset_key)
        groups[key].append(f)

    components = []
    for (kind, name), fs in groups.items():
        f0 = fs[0]
        ref = f"crypto/{kind}/{name}"[:200]
        occ = [{"location": f.location, **({"line": f.line} if f.line else {}),
                **({"additionalContext": f.evidence} if f.evidence else {})} for f in fs][:500]
        props = [{"name": "cryptinv:severity", "value": max((f.severity for f in fs), key=SEVERITY_ORDER.index)},
                 {"name": "cryptinv:status", "value": f0.status},
                 {"name": "cryptinv:quantum_safe", "value": str(f0.quantum_safe).lower()},
                 {"name": "cryptinv:occurrences", "value": str(len(fs))}]
        if f0.recommendation:
            props.append({"name": "cryptinv:recommendation", "value": f0.recommendation})
        if kind == "library":
            components.append({"type": "library", "bom-ref": ref, "name": name,
                               "evidence": {"occurrences": occ}, "properties": props})
            continue
        comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": f0.asset_key if kind != "certificate"
                else f0.details.get("subject", f0.evidence), "evidence": {"occurrences": occ}, "properties": props}
        if kind == "certificate":
            comp["cryptoProperties"] = {"assetType": "certificate", "certificateProperties": {
                "subjectName": f0.details.get("subject"), "issuerName": f0.details.get("issuer"),
                "notValidBefore": f0.details.get("not_before"), "notValidAfter": f0.details.get("not_after"),
                "certificateFormat": "X.509", "certificateExtension": "",
            }}
            props.append({"name": "cryptinv:public_key", "value": f"{f0.algorithm}-{f0.key_size}"})
            props.append({"name": "cryptinv:signature_algorithm", "value": str(f0.details.get("signature_algorithm"))})
        elif kind == "material":
            comp["name"] = f"{f0.details.get('key_type', 'key')}-key:{f0.asset_key}"
            comp["cryptoProperties"] = {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {
                "type": {"private": "private-key", "public": "public-key",
                         "secret": "secret-key"}.get(f0.details.get("key_type"), "key"),
                "algorithmRef": f"crypto/algorithm/{f0.algorithm}", **({"size": f0.key_size} if f0.key_size else {}),
                "secured": ({"mechanism": f"{f0.details['provider']} {f0.details.get('service')}"}
                            if f0.details.get("provider") else
                            {"mechanism": "encrypted"} if f0.details.get("encrypted") else {}),
            }}
        elif kind == "protocol":
            ver = f0.algorithm.replace("TLSv", "").replace("SSLv", "")
            comp["cryptoProperties"] = {"assetType": "protocol", "protocolProperties": {
                "type": "ssh" if f0.algorithm.startswith("SSH") else "tls", "version": ver}}
        else:
            ap = {"primitive": _CDX_PRIMITIVE.get(f0.primitive, "other"),
                  "nistQuantumSecurityLevel": _QLEVEL.get(f0.quantum_safe, 0)}
            if f0.key_size:
                ap["parameterSetIdentifier"] = str(f0.key_size)
            if f0.mode:
                ap["mode"] = f0.mode.lower()
            comp["cryptoProperties"] = {"assetType": "algorithm", "algorithmProperties": ap}
        components.append(comp)

    return json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
                     "tools": {"components": [{"type": "application", "name": "cryptinv", "version": __version__}]},
                     "properties": [{"name": f"cryptinv:scope:{k}", "value": json.dumps(v)} for k, v in scope.items()]},
        "components": components,
    }, indent=2, default=str)


# ---- Markdown -----------------------------------------------------------------
def _md_escape(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def to_markdown(findings: list[Finding], scope: dict, max_rows: int = 200) -> str:
    s = summarize(findings)
    L = ["# Cryptographic Inventory Report", "",
         f"Generated {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M UTC} by cryptinv {__version__}", "",
         "## Scope", ""]
    L += [f"- **{k}**: {', '.join(v) if isinstance(v, list) else v}" for k, v in scope.items() if v]
    L += ["", "## Summary", "",
          "| Metric | Value |", "|---|---|",
          f"| Findings | {s['total_findings']} |",
          f"| Unique crypto assets | {s['unique_assets']} |",
          f"| Certificates | {s['certificates']} (expired: {s['expired_certificates']}) |",
          f"| Quantum-vulnerable public-key uses | {s['quantum_vulnerable_public_key_uses']} |",
          f"| PQ-ready assets | {', '.join(s['pq_ready_assets']) or 'none'} |",
          f"| Crypto libraries | {', '.join(s['libraries']) or 'none'} |",
          f"| Cloud KMS keys | {s['cloud_keys']} (scopes not inventoried: {s['cloud_scan_errors']}) |", "",
          "### By severity", "", "| Severity | Count |", "|---|---|"]
    L += [f"| {k} | {v} |" for k, v in s["by_severity"].items()]
    L += ["", "### Most common algorithms", "", "| Algorithm | Occurrences |", "|---|---|"]
    L += [f"| {a} | {n} |" for a, n in s["top_algorithms"]]

    risky = [f for f in sort_findings(findings) if f.severity in ("critical", "high", "medium")]
    L += ["", f"## Findings requiring action ({len(risky)})", "",
          "| Severity | Asset | Location | Status | Recommendation |", "|---|---|---|---|---|"]
    for f in risky[:max_rows]:
        loc = f"{f.location}:{f.line}" if f.line else f.location
        L.append(f"| {f.severity} | {_md_escape(f.asset_key)} | `{_md_escape(loc)}` | {f.status} | "
                 f"{_md_escape(f.recommendation)} |")
    if len(risky) > max_rows:
        L.append(f"\n_{len(risky) - max_rows} more omitted; see JSON/CSV output._")

    certs = [f for f in findings if f.asset_type == "certificate"]
    if certs:
        L += ["", "## Certificates", "", "| Subject | Key | Sig. hash | Expires | Days left | Location |",
              "|---|---|---|---|---|---|"]
        for f in sorted(certs, key=lambda f: f.details.get("days_until_expiry", 0)):
            d = f.details
            L.append(f"| {_md_escape(d.get('subject', ''))[:80]} | {f.algorithm}-{f.key_size} | "
                     f"{d.get('signature_hash')} | {d.get('not_after', '')[:10]} | {d.get('days_until_expiry')} | "
                     f"`{_md_escape(f.location)}` |")

    keys = [f for f in findings if f.scanner == "cloud" and f.asset_type == "related-crypto-material"]
    if keys:
        L += ["", "## Cloud keys", "", "| Provider | Key | Algorithm | Protection | Rotation | Severity |",
              "|---|---|---|---|---|---|"]
        for f in sorted(keys, key=lambda f: (-SEVERITY_ORDER.index(f.severity), f.location)):
            d = f.details
            name = d.get("key_name") or (d.get("aliases") or [None])[0] or f.location.rsplit("/", 1)[-1]
            rot = {True: "yes", False: "**no**"}.get(d.get("rotation_enabled"), d.get("rotation_enabled") or "n/a")
            alg = "not inventoried: " + _md_escape(f.evidence[:80]) if f.algorithm == "scan-error" else f.asset_key
            L.append(f"| {d.get('provider')} {d.get('service', '')} | `{_md_escape(name)}` | {alg} | "
                     f"{d.get('protection', '')} | {rot} | {f.severity} |")

    L += ["", "## Post-quantum migration notes", "",
          "Every RSA, DH, DSA, ECDSA, ECDH and EdDSA use above is breakable by a cryptographically relevant "
          "quantum computer. Prioritise:",
          "1. **Key exchange for long-lived secrets** (TLS, VPN, SSH): enable hybrid ML-KEM "
          "(`X25519MLKEM768`, `mlkem768x25519-sha256`) now to counter harvest-now-decrypt-later.",
          "2. **Long-lived signatures** (code signing, firmware, root CAs): plan ML-DSA / SLH-DSA / LMS.",
          "3. **Crypto agility**: centralise algorithm choices behind configuration so they can be swapped.",
          "", "Reference timelines: NIST IR 8547 (deprecate quantum-vulnerable algorithms by 2030, disallow by "
          "2035); NSA CNSA 2.0."]
    return "\n".join(L) + "\n"


def console_summary(findings: list[Finding]) -> str:
    s = summarize(findings)
    sev = "  ".join(f"{k}={v}" for k, v in s["by_severity"].items())
    lines = [f"cryptinv: {s['total_findings']} findings, {s['unique_assets']} unique crypto assets",
             f"  severity: {sev}",
             f"  certificates: {s['certificates']} (expired {s['expired_certificates']})",
             f"  quantum-vulnerable public-key uses: {s['quantum_vulnerable_public_key_uses']}",
             f"  PQ-ready assets: {', '.join(s['pq_ready_assets']) or 'none'}"]
    if s["cloud_keys"] or s["cloud_scan_errors"]:
        lines.append(f"  cloud KMS keys: {s['cloud_keys']} (scopes not inventoried: {s['cloud_scan_errors']})")
    unreachable = [f.location for f in findings if f.algorithm == "unreachable"]
    if unreachable:
        lines.append(f"  unreachable TLS targets: {', '.join(unreachable)}")
    top = [f for f in sort_findings(findings) if f.severity in ("critical", "high")][:15]
    if top:
        lines.append("  top issues:")
        for f in top:
            loc = f"{f.location}:{f.line}" if f.line else f.location
            lines.append(f"    [{f.severity.upper():8}] {f.asset_key:<22} {loc}")
    return "\n".join(lines)
