"""Scan server/system configuration files for cryptographic settings."""
from __future__ import annotations

import re
from pathlib import Path

from ..model import Finding
from ..policy import assess, assess_cipher_suite
from ..walk import iter_files, is_probably_text

# ---- SSH --------------------------------------------------------------------
SSH_ALGS: dict[str, tuple[str, int | None, str | None]] = {
    # ciphers
    "3des-cbc": ("3DES", 168, None), "blowfish-cbc": ("BLOWFISH", None, None),
    "cast128-cbc": ("CAST5", None, None), "arcfour": ("RC4", None, None),
    "arcfour128": ("RC4", None, None), "arcfour256": ("RC4", None, None),
    "aes128-cbc": ("AES", 128, "CBC"), "aes192-cbc": ("AES", 192, "CBC"), "aes256-cbc": ("AES", 256, "CBC"),
    "aes128-ctr": ("AES", 128, "CTR"), "aes192-ctr": ("AES", 192, "CTR"), "aes256-ctr": ("AES", 256, "CTR"),
    "aes128-gcm@openssh.com": ("AES", 128, "GCM"), "aes256-gcm@openssh.com": ("AES", 256, "GCM"),
    "chacha20-poly1305@openssh.com": ("CHACHA20-POLY1305", 256, None),
    # MACs
    "hmac-md5": ("HMAC-MD5", None, None), "hmac-md5-96": ("HMAC-MD5", None, None),
    "hmac-md5-etm@openssh.com": ("HMAC-MD5", None, None), "hmac-sha1": ("HMAC-SHA1", None, None),
    "hmac-sha1-96": ("HMAC-SHA1", None, None), "hmac-sha1-etm@openssh.com": ("HMAC-SHA1", None, None),
    "hmac-sha2-256": ("HMAC-SHA2", None, None), "hmac-sha2-512": ("HMAC-SHA2", None, None),
    "hmac-sha2-256-etm@openssh.com": ("HMAC-SHA2", None, None), "hmac-sha2-512-etm@openssh.com": ("HMAC-SHA2", None, None),
    "umac-64@openssh.com": ("UMAC-64", None, None), "umac-64-etm@openssh.com": ("UMAC-64", None, None),
    "umac-128@openssh.com": ("UMAC-128", None, None), "umac-128-etm@openssh.com": ("UMAC-128", None, None),
    "hmac-ripemd160": ("RIPEMD-160", None, None),
    # KEX
    "diffie-hellman-group1-sha1": ("DH", 1024, None), "diffie-hellman-group14-sha1": ("SHA-1", None, None),
    "diffie-hellman-group14-sha256": ("DH", 2048, None), "diffie-hellman-group16-sha512": ("DH", 4096, None),
    "diffie-hellman-group18-sha512": ("DH", 8192, None), "diffie-hellman-group-exchange-sha1": ("SHA-1", None, None),
    "diffie-hellman-group-exchange-sha256": ("DH", None, None),
    "ecdh-sha2-nistp256": ("ECDH", 256, None), "ecdh-sha2-nistp384": ("ECDH", 384, None),
    "ecdh-sha2-nistp521": ("ECDH", 521, None), "curve25519-sha256": ("X25519", 256, None),
    "curve25519-sha256@libssh.org": ("X25519", 256, None),
    "sntrup761x25519-sha512@openssh.com": ("SNTRUP761-X25519", None, None),
    "sntrup761x25519-sha512": ("SNTRUP761-X25519", None, None),
    "mlkem768x25519-sha256": ("HYBRID-PQ-KEM", None, None),
    # host keys / signatures
    "ssh-rsa": ("SHA-1", None, None), "ssh-dss": ("DSA", 1024, None),
    "rsa-sha2-256": ("RSA", None, None), "rsa-sha2-512": ("RSA", None, None),
    "ecdsa-sha2-nistp256": ("ECDSA", 256, None), "ecdsa-sha2-nistp384": ("ECDSA", 384, None),
    "ecdsa-sha2-nistp521": ("ECDSA", 521, None), "ssh-ed25519": ("ED25519", 256, None),
    "sk-ssh-ed25519@openssh.com": ("ED25519", 256, None),
    "sk-ecdsa-sha2-nistp256@openssh.com": ("ECDSA", 256, None),
}
SSH_KEYS = {"ciphers", "macs", "kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms",
            "pubkeyacceptedkeytypes", "casignaturealgorithms", "hostbasedacceptedalgorithms"}

# ---- TLS servers ------------------------------------------------------------
# directive regex -> kind ("protocols" | "ciphers" | "minproto")
TLS_DIRECTIVES = [
    (re.compile(r"^\s*ssl_protocols\s+([^;]+);?", re.I), "protocols"),          # nginx
    (re.compile(r"^\s*ssl_ciphers\s+['\"]?([^;'\"]+)", re.I), "ciphers"),
    (re.compile(r"^\s*SSLProtocol\s+(.+)$", re.I), "protocols"),                 # apache
    (re.compile(r"^\s*SSLCipherSuite\s+(?:\S+\s+)?['\"]?([^'\"]+)", re.I), "ciphers"),
    (re.compile(r"^\s*(?:ssl-default-(?:bind|server)-ciphers|ciphers)\s+(\S+)", re.I), "ciphers"),   # haproxy
    (re.compile(r"ssl-min-ver\s+(\S+)", re.I), "minproto"),
    (re.compile(r"^\s*MinProtocol\s*=\s*(\S+)", re.I), "minproto"),             # openssl.cnf
    (re.compile(r"^\s*CipherString\s*=\s*(\S+)", re.I), "ciphers"),
    (re.compile(r"^\s*(?:smtpd?|lmtp)_tls_(?:mandatory_)?protocols\s*=\s*(.+)$", re.I), "protocols"),  # postfix
    (re.compile(r"^\s*(?:smtpd?)_tls_(?:mandatory_)?ciphers\s*=\s*(\S+)", re.I), "postfix-grade"),
    (re.compile(r"^\s*ssl_min_protocol\s*=\s*(\S+)", re.I), "minproto"),        # dovecot
    (re.compile(r"^\s*ssl_cipher_list\s*=\s*(\S+)", re.I), "ciphers"),
    (re.compile(r"^\s*jdk\.tls\.disabledAlgorithms\s*=\s*(.+)$", re.I), "java-disabled"),
]
PROTO_NORM = {
    "SSLV2": "SSLv2", "SSLV3": "SSLv3", "TLSV1": "TLSv1.0", "TLSV1.0": "TLSv1.0", "TLSV1.1": "TLSv1.1",
    "TLSV1.2": "TLSv1.2", "TLSV1.3": "TLSv1.3", "TLS1.0": "TLSv1.0", "TLS1.1": "TLSv1.1",
    "TLS1.2": "TLSv1.2", "TLS1.3": "TLSv1.3", "TLSV1_2": "TLSv1.2", "TLSV1_3": "TLSv1.3",
}
ALL_PROTOS = ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
CIPHER_KEYWORDS = {"HIGH", "MEDIUM", "LOW", "DEFAULT", "COMPLEMENTOFDEFAULT", "PROFILE=SYSTEM",
                   "@STRENGTH", "FIPS", "SUITEB128", "SUITEB192"}


def _protocols(value: str) -> list[str]:
    """Interpret nginx/apache/postfix protocol lists, including +/-/! modifiers and 'all'."""
    enabled: list[str] = []
    for tok in re.split(r"[\s,:]+", value.strip()):
        if not tok:
            continue
        neg = tok[0] in "-!"
        name = tok.lstrip("+-!").upper()
        if name == "ALL":
            items = ALL_PROTOS[2:]  # modern apache: all = TLSv1+ (SSLv3 no longer compiled in)
        else:
            items = [PROTO_NORM.get(name, "")] if PROTO_NORM.get(name) else []
        for p in items:
            if neg and p in enabled:
                enabled.remove(p)
            elif not neg and p not in enabled:
                enabled.append(p)
    return enabled


def _cipher_findings(value: str, path: str, lineno: int, line: str) -> list[Finding]:
    out = []
    for tok in re.split(r"[:\s,]+", value.strip()):
        if not tok or tok[0] in "!-" or tok.upper() in CIPHER_KEYWORDS or tok.startswith("@"):
            continue
        tok = tok.lstrip("+")
        up = tok.upper()
        if up in ("ALL", "COMPLEMENTOFALL"):
            f = Finding("config", "algorithm", "ALL ciphers", path, lineno, evidence=line.strip()[:200],
                        primitive="cipher-suite", status="deprecated", severity="medium", quantum_safe=False,
                        recommendation="Cipher string enables ALL ciphers; use an explicit modern allow-list "
                                       "(e.g. Mozilla 'intermediate').")
            out.append(f)
            continue
        a, comps = assess_cipher_suite(tok)
        if not comps:
            continue
        f = Finding("config", "algorithm", tok, path, lineno, evidence=line.strip()[:200]).apply(a)
        f.details = {"components": comps}
        out.append(f)
    return out


def scan_text(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    name = Path(path).name.lower()
    is_ssh = "ssh" in name and ("config" in name or name.endswith(".conf")) or "/ssh/" in path.replace("\\", "/")
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0] if not raw.lstrip().startswith(";") else ""
        if not line.strip():
            continue
        if is_ssh:
            parts = line.split(None, 1)
            key = parts[0].lower() if parts else ""
            if key == "protocol" and len(parts) > 1 and "1" in parts[1].split(","):
                out.append(Finding("config", "protocol", "SSH-1", path, lineno, evidence=raw.strip()).assess())
            if key in SSH_KEYS and len(parts) > 1 and not parts[1].strip().startswith("-"):
                for alg in parts[1].strip().lstrip("+^").split(","):
                    alg = alg.strip()
                    if alg in SSH_ALGS:
                        a, size, mode = SSH_ALGS[alg]
                        f = Finding("config", "algorithm", a, path, lineno, size, mode, raw.strip()[:200]).assess()
                        f.details = {"ssh_directive": parts[0], "ssh_algorithm": alg}
                        out.append(f)
            continue
        for rx, kind in TLS_DIRECTIVES:
            m = rx.search(line)
            if not m:
                continue
            val = m.group(1).strip()
            if kind == "protocols":
                for p in _protocols(val):
                    f = Finding("config", "protocol", p, path, lineno, evidence=raw.strip()[:200]).assess()
                    out.append(f)
            elif kind == "minproto":
                p = PROTO_NORM.get(val.upper())
                if p:
                    for q in ALL_PROTOS[ALL_PROTOS.index(p):]:
                        out.append(Finding("config", "protocol", q, path, lineno, evidence=raw.strip()[:200]).assess())
            elif kind == "ciphers":
                out.extend(_cipher_findings(val, path, lineno, raw))
            elif kind == "postfix-grade":
                alg = {"export": "EXPORT-CIPHER", "null": "NULL-CIPHER", "low": "DES"}.get(val.lower())
                if alg:
                    out.append(Finding("config", "algorithm", alg, path, lineno, evidence=raw.strip()[:200]).assess())
            elif kind == "java-disabled":
                disabled = {t.strip().split()[0].upper() for t in val.split(",") if t.strip()}
                for proto, label in (("SSLV3", "SSLv3"), ("TLSV1", "TLSv1.0"), ("TLSV1.1", "TLSv1.1")):
                    if proto not in disabled:
                        out.append(Finding("config", "protocol", label, path, lineno,
                                           evidence=f"{label} not in jdk.tls.disabledAlgorithms",
                                           confidence="medium").assess())
            break
    return out


CONFIG_NAME_RE = re.compile(
    r"(sshd?_config|.*\.conf|.*\.cnf|.*\.cfg|nginx.*|httpd.*|apache2?.*|ssl.*|haproxy.*|java\.security|main\.cf)$", re.I)


def is_config_file(p: Path) -> bool:
    return bool(CONFIG_NAME_RE.match(p.name)) or "sshd_config.d" in str(p) or "ssh_config.d" in str(p)


def scan(roots: list[str], excludes: list[str] | None = None) -> list[Finding]:
    out: list[Finding] = []
    for p in iter_files(roots, excludes, max_bytes=2 * 1024 * 1024):
        if not is_config_file(p):
            continue
        try:
            data = p.read_bytes()
        except OSError:
            continue
        if is_probably_text(data):
            out.extend(scan_text(str(p), data.decode("utf-8", "replace")))
    return out
