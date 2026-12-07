"""Discover certificates, private/public keys, SSH keys and keystores on disk."""
from __future__ import annotations

import base64
import datetime as dt
import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x448, x25519
from cryptography.hazmat.primitives.serialization import pkcs12

from ..model import Finding
from ..policy import assess, worse_severity, worse_status, BROKEN, DEPRECATED
from ..walk import iter_files

CERT_EXTS = {".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p7b", ".p7c", ".csr", ".req"}
KEYSTORE_EXTS = {".p12", ".pfx", ".jks", ".jceks", ".bks", ".keystore", ".kdb"}
SSH_NAMES = re.compile(r"^(authorized_keys2?|known_hosts|id_[a-z0-9_]+(\.pub)?|ssh_host_.*_key(\.pub)?)$")
PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.*?)-----END \1-----", re.S)
SSH_PUB_RE = re.compile(r"((?:sk-)?(?:ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448|ecdsa-sha2-nistp\d+)(?:@openssh\.com)?)\s+(AAAA[0-9A-Za-z+/=]+)")
EXPIRY_WARN_DAYS = 30


def key_info(key) -> tuple[str, int | None, dict]:
    """Map a cryptography key object to (algorithm, key_size, extra)."""
    if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        return "RSA", key.key_size, {}
    if isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
        return "ECC", key.curve.key_size, {"curve": key.curve.name}
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey)):
        return "ED25519", 256, {}
    if isinstance(key, (ed448.Ed448PrivateKey, ed448.Ed448PublicKey)):
        return "ED448", 456, {}
    if isinstance(key, (x25519.X25519PrivateKey, x25519.X25519PublicKey)):
        return "X25519", 256, {}
    if isinstance(key, (x448.X448PrivateKey, x448.X448PublicKey)):
        return "X448", 448, {}
    if isinstance(key, (dsa.DSAPrivateKey, dsa.DSAPublicKey)):
        return "DSA", key.key_size, {}
    if isinstance(key, (dh.DHPrivateKey, dh.DHPublicKey)):
        return "DH", key.key_size, {}
    name = type(key).__name__.upper()
    for pq in ("MLKEM", "MLDSA", "SLHDSA"):
        if pq in name:
            return {"MLKEM": "ML-KEM", "MLDSA": "ML-DSA", "SLHDSA": "SLH-DSA"}[pq], None, {}
    return type(key).__name__, None, {}


def _sig_hash(cert: x509.Certificate) -> str | None:
    try:
        h = cert.signature_hash_algorithm
        return h.name.upper().replace("SHA", "SHA-") if h else None
    except Exception:
        return None


def cert_finding(cert: x509.Certificate, location: str, line: int | None = None,
                 scanner: str = "certificate", now: dt.datetime | None = None) -> Finding:
    now = now or dt.datetime.now(dt.timezone.utc)
    pub_alg, size, extra = key_info(cert.public_key())
    a = assess(pub_alg, size)
    status, sev, recs = a.status, a.severity, [a.recommendation] if a.recommendation else []

    sig_hash = _sig_hash(cert)
    sig_oid_name = getattr(cert.signature_algorithm_oid, "_name", cert.signature_algorithm_oid.dotted_string)
    self_signed = cert.issuer == cert.subject
    if sig_hash and not self_signed:   # signature hash on self-signed roots is irrelevant
        h = assess(sig_hash)
        if h.status in (BROKEN, DEPRECATED):
            status, sev = worse_status(status, h.status), worse_severity(sev, h.severity)
            recs.insert(0, f"Certificate signed with {sig_hash}; reissue with SHA-256+.")

    not_after = cert.not_valid_after_utc
    days_left = (not_after - now).days
    if days_left < 0:
        status, sev = worse_status(status, BROKEN), worse_severity(sev, "high")
        recs.insert(0, f"Certificate EXPIRED {-days_left} days ago.")
    elif days_left <= EXPIRY_WARN_DAYS:
        sev = worse_severity(sev, "medium")
        recs.insert(0, f"Certificate expires in {days_left} days.")

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans = [str(n.value) for n in san][:20]
    except Exception:
        sans = []
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = bc.ca
    except Exception:
        is_ca = False

    f = Finding(scanner, "certificate", pub_alg, location, line, size,
                evidence=cert.subject.rfc4514_string()[:200])
    f.primitive, f.status, f.severity = "certificate", status, sev
    f.quantum_safe = a.quantum_safe
    f.recommendation = " ".join(recs)
    f.details = {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": hex(cert.serial_number),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": not_after.isoformat(),
        "days_until_expiry": days_left,
        "signature_algorithm": sig_oid_name,
        "signature_hash": sig_hash,
        "self_signed": self_signed,
        "is_ca": is_ca,
        "san": sans,
        "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        **extra,
    }
    return f


def _key_finding(key, location, line, private: bool, encrypted: bool = False, fmt: str = "") -> Finding:
    alg, size, extra = key_info(key)
    f = Finding("key", "related-crypto-material", alg, location, line, size,
                evidence=f"{'private' if private else 'public'} key ({fmt})").assess()
    f.details = {"key_type": "private" if private else "public", "encrypted": encrypted, "format": fmt, **extra}
    if private and not encrypted:
        f.severity = worse_severity(f.severity, "medium")
        f.recommendation = ("Unencrypted private key on disk: restrict permissions, move to a "
                            "KMS/HSM/secret store, or encrypt it. " + f.recommendation).strip()
    return f


def _line_of(data: bytes, offset: int) -> int:
    return data.count(b"\n", 0, offset) + 1


def scan_bytes(path: str, data: bytes) -> list[Finding]:
    out: list[Finding] = []
    for m in PEM_RE.finditer(data):
        label = m.group(1).decode()
        block = m.group(0)
        line = _line_of(data, m.start())
        try:
            if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
                out.append(cert_finding(x509.load_pem_x509_certificate(block.replace(b"TRUSTED ", b"")), path, line))
            elif label == "CERTIFICATE REQUEST" or label == "NEW CERTIFICATE REQUEST":
                csr = x509.load_pem_x509_csr(block)
                alg, size, extra = key_info(csr.public_key())
                f = Finding("certificate", "related-crypto-material", alg, path, line, size,
                            evidence=f"CSR {csr.subject.rfc4514_string()}"[:200]).assess()
                f.details = {"type": "csr", **extra}
                out.append(f)
            elif label == "ENCRYPTED PRIVATE KEY" or b"Proc-Type: 4,ENCRYPTED" in block:
                alg = label.replace(" PRIVATE KEY", "").replace("ENCRYPTED", "").strip() or "unknown"
                f = Finding("key", "related-crypto-material", alg if alg != "unknown" else "encrypted-key",
                            path, line, evidence=f"{label} (encrypted)")
                if alg != "unknown":
                    f.assess()
                f.primitive, f.status = f.primitive or "private-key", f.status or "unknown"
                f.severity = f.severity or "info"
                f.details = {"key_type": "private", "encrypted": True, "format": "PEM"}
                f.recommendation = f.recommendation or "Encrypted key: algorithm requires passphrase to determine."
                out.append(f)
            elif label == "OPENSSH PRIVATE KEY":
                try:
                    key = serialization.load_ssh_private_key(block, password=None)
                    out.append(_key_finding(key, path, line, True, False, "OpenSSH"))
                except (ValueError, TypeError) as e:
                    if "password" in str(e).lower() or "encrypted" in str(e).lower():
                        f = Finding("key", "related-crypto-material", "encrypted-key", path, line,
                                    evidence="OPENSSH PRIVATE KEY (passphrase-protected)",
                                    primitive="private-key", status="unknown", severity="info")
                        f.details = {"key_type": "private", "encrypted": True, "format": "OpenSSH"}
                        out.append(f)
                    else:
                        raise
            elif label.endswith("PRIVATE KEY"):
                key = serialization.load_pem_private_key(block, password=None)
                out.append(_key_finding(key, path, line, True, False, f"PEM {label}"))
            elif label.endswith("PUBLIC KEY"):
                key = serialization.load_pem_public_key(block)
                out.append(_key_finding(key, path, line, False, False, f"PEM {label}"))
            elif label in ("DH PARAMETERS",):
                params = serialization.load_pem_parameters(block)
                f = Finding("key", "related-crypto-material", "DH", path, line,
                            params.parameter_numbers().p.bit_length(), evidence="DH PARAMETERS").assess()
                out.append(f)
        except Exception as e:  # malformed / unsupported block
            out.append(Finding("certificate", "related-crypto-material", f"unparsed:{label}", path, line,
                               evidence=f"{label}: {type(e).__name__}: {e}"[:200], confidence="low",
                               primitive="unknown", status="unknown", severity="info",
                               recommendation="Could not parse; review manually."))
    return out


def scan_ssh_pubkeys(path: str, text: str) -> list[Finding]:
    out = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        m = SSH_PUB_RE.search(line)
        if not m:
            continue
        try:
            key = serialization.load_ssh_public_key(f"{m.group(1)} {m.group(2)}".encode())
            f = _key_finding(key, path, lineno, False, False, f"SSH {m.group(1)}")
        except Exception:
            alg = {"ssh-dss": "DSA"}.get(m.group(1), m.group(1))
            f = Finding("key", "related-crypto-material", alg, path, lineno,
                        evidence=f"SSH {m.group(1)}").assess()
        f.details["ssh_key_type"] = m.group(1)
        out.append(f)
    return out


def scan_der(path: str, data: bytes) -> list[Finding]:
    for loader, kind in ((x509.load_der_x509_certificate, "cert"),
                         (lambda d: serialization.load_der_private_key(d, None), "priv"),
                         (serialization.load_der_public_key, "pub")):
        try:
            obj = loader(data)
        except Exception:
            continue
        if kind == "cert":
            return [cert_finding(obj, path)]
        return [_key_finding(obj, path, None, kind == "priv", False, "DER")]
    return []


def scan_keystore(path: str, data: bytes, passwords: list[str]) -> list[Finding]:
    ext = Path(path).suffix.lower()
    if ext in (".p12", ".pfx"):
        for pw in [None, b""] + [p.encode() for p in passwords]:
            try:
                key, cert, extra = pkcs12.load_key_and_certificates(data, pw)
            except Exception:
                continue
            out = []
            if key is not None:
                f = _key_finding(key, path, None, True, pw not in (None, b""), "PKCS#12")
                out.append(f)
            for c in ([cert] if cert else []) + list(extra or []):
                out.append(cert_finding(c, path))
            if pw in (None, b""):
                for f in out:
                    f.severity = worse_severity(f.severity, "medium")
                    f.recommendation = "PKCS#12 has no/empty password. " + f.recommendation
            return out
    kind = "PKCS#12" if ext in (".p12", ".pfx") else "Java/other keystore"
    f = Finding("key", "related-crypto-material", "keystore", path, None,
                evidence=f"{kind} (password-protected or unsupported format)", confidence="medium",
                primitive="keystore", status="unknown", severity="info",
                recommendation="Inventory contents with keytool/openssl using the keystore password.")
    f.details = {"format": kind}
    return [f]


def scan(roots: list[str], excludes: list[str] | None = None, passwords: list[str] | None = None) -> list[Finding]:
    out: list[Finding] = []
    for p in iter_files(roots, excludes, max_bytes=10 * 1024 * 1024):
        ext = p.suffix.lower()
        is_ssh = bool(SSH_NAMES.match(p.name))
        if ext not in CERT_EXTS and ext not in KEYSTORE_EXTS and not is_ssh:
            # cheap sniff for PEM blocks in arbitrary text/config files
            try:
                if p.stat().st_size > 1024 * 1024:
                    continue
                with p.open("rb") as fh:
                    head = fh.read()
            except OSError:
                continue
            if b"-----BEGIN " in head:
                out.extend(scan_bytes(str(p), head))
            continue
        try:
            data = p.read_bytes()
        except OSError:
            continue
        if ext in KEYSTORE_EXTS:
            out.extend(scan_keystore(str(p), data, passwords or []))
        elif b"-----BEGIN " in data:
            out.extend(scan_bytes(str(p), data))
        elif is_ssh or ext == ".pub":
            out.extend(scan_ssh_pubkeys(str(p), data.decode("utf-8", "replace")))
        else:
            out.extend(scan_der(str(p), data))
    return out
