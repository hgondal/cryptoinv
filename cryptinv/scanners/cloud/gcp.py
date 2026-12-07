"""Google Cloud KMS: key rings and crypto keys in one or more projects.

Required: Application Default Credentials (gcloud auth application-default login,
or a service account) with roles/cloudkms.viewer on each project.
"""
from __future__ import annotations

import re

from ...model import Finding
from .common import error_finding, flag_rotation, key_finding, require


def map_algorithm(name: str) -> tuple[str, int | None, str | None]:
    """CryptoKeyVersionAlgorithm name -> (algorithm, key_size, mode)."""
    if name in ("GOOGLE_SYMMETRIC_ENCRYPTION", "EXTERNAL_SYMMETRIC_ENCRYPTION"):
        return "AES", 256, "GCM"
    if m := re.fullmatch(r"AES_(\d+)_(GCM|CBC|CTR|KWP)", name):
        return "AES", int(m.group(1)), m.group(2)
    if m := re.match(r"RSA_(?:SIGN_PSS|SIGN_PKCS1|SIGN_RAW_PKCS1|DECRYPT_OAEP)_(\d+)", name):
        return "RSA", int(m.group(1)), None
    if m := re.fullmatch(r"EC_SIGN_(?:P|SECP)(\d+)K?1?_SHA\d+", name):
        return "ECDSA", int(m.group(1)), None
    if name == "EC_SIGN_ED25519":
        return "ED25519", 256, None
    if name == "HMAC_SHA1":
        return "HMAC-SHA1", None, None
    if m := re.fullmatch(r"HMAC_SHA(\d+)", name):
        return "HMAC-SHA2", int(m.group(1)), None
    if m := re.fullmatch(r"ML_KEM_(\d+)", name):
        return "ML-KEM", int(m.group(1)), None
    if name == "KEM_XWING":
        return "HYBRID-PQ-KEM", None, None
    if m := re.match(r"PQ_SIGN_ML_DSA_(\d+)", name):
        return "ML-DSA", int(m.group(1)), None
    if "SLH_DSA" in name:
        return "SLH-DSA", None, None
    return name, None, None


def _name(enum_or_str) -> str:
    return getattr(enum_or_str, "name", str(enum_or_str))


def scan_location(client, parent: str) -> list[Finding]:
    out = []
    for ring in client.list_key_rings(request={"parent": parent}):
        for key in client.list_crypto_keys(request={"parent": ring.name}):
            tmpl = key.version_template
            alg_name = _name(tmpl.algorithm) if tmpl else "UNSPECIFIED"
            purpose = _name(key.purpose)
            alg, size, mode = map_algorithm(alg_name)
            prot = _name(tmpl.protection_level) if tmpl else "SOFTWARE"
            primary = getattr(key, "primary", None)
            state = _name(primary.state) if primary and getattr(primary, "name", "") else None
            rotation = getattr(key, "rotation_period", None)
            rot_secs = rotation.total_seconds() if hasattr(rotation, "total_seconds") else (
                getattr(rotation, "seconds", 0) if rotation else 0)
            f = key_finding("gcp", "kms", key.name, alg, size, mode,
                            key_type="secret" if purpose in ("ENCRYPT_DECRYPT", "RAW_ENCRYPT_DECRYPT", "MAC",
                                                            "AES_WRAPPING") else "private",
                            evidence=f"Cloud KMS {alg_name} ({purpose}, {prot})",
                            details={"algorithm_name": alg_name, "purpose": purpose, "protection": prot,
                                     "primary_state": state, "key_ring": ring.name,
                                     "rotation_period_days": round(rot_secs / 86400) if rot_secs else None})
            if prot == "SOFTWARE" and purpose != "MAC":
                f.recommendation = ("Software protection level; use HSM for high-value keys. "
                                    + f.recommendation).strip()
            if purpose == "ENCRYPT_DECRYPT":
                if rot_secs:
                    f.details["rotation_enabled"] = True
                else:
                    flag_rotation(f)
            out.append(f)
    return out


def scan(projects: list[str], locations: list[str] | None = None, client=None) -> list[Finding]:
    if client is None:
        kms = require("google.cloud.kms_v1", "gcp")
        client = kms.KeyManagementServiceClient()
    out: list[Finding] = []
    for project in projects:
        locs = locations
        if not locs:
            try:
                locs = [l.location_id for l in client.list_locations(request={"name": f"projects/{project}"})]
            except Exception as e:
                out.append(error_finding("gcp", f"kms:projects/{project}:list_locations", e))
                locs = ["global"]
        for loc in locs:
            parent = f"projects/{project}/locations/{loc}"
            try:
                out.extend(scan_location(client, parent))
            except Exception as e:
                out.append(error_finding("gcp", f"kms:{parent}", e))
    return out
