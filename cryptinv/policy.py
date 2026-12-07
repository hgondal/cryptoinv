"""Algorithm policy: classifies cryptographic assets by classical strength and
post-quantum readiness.

Statuses (worst last): strong < acceptable < deprecated < broken
Severities (worst last): info < low < medium < high < critical

quantum_safe:
  True  -> not meaningfully weakened by a cryptographically relevant quantum computer
  False -> broken by Shor's algorithm (RSA, DH, ECC) or already broken classically
  None  -> not applicable / depends on negotiated parameters
"""
from __future__ import annotations

import re
from dataclasses import dataclass, asdict

STRONG, ACCEPTABLE, DEPRECATED, BROKEN, UNKNOWN = (
    "strong", "acceptable", "deprecated", "broken", "unknown")
STATUS_ORDER = [STRONG, ACCEPTABLE, UNKNOWN, DEPRECATED, BROKEN]
SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]

PQ_MIGRATE = ("Vulnerable to quantum attack (Shor). Inventory for migration to "
              "ML-KEM (FIPS 203) for key establishment / ML-DSA (FIPS 204) or "
              "SLH-DSA (FIPS 205) for signatures, or hybrid schemes.")


@dataclass(frozen=True)
class Assessment:
    primitive: str
    status: str
    severity: str
    quantum_safe: bool | None
    recommendation: str

    def to_dict(self):
        return asdict(self)


def _a(primitive, status, severity, qsafe, rec=""):
    return Assessment(primitive, status, severity, qsafe, rec)


# Canonical algorithm table (size/mode-dependent ones are refined in assess()).
RULES: dict[str, Assessment] = {
    # Hashes
    "MD2": _a("hash", BROKEN, "high", False, "Replace with SHA-256 or SHA-3."),
    "MD4": _a("hash", BROKEN, "high", False, "Replace with SHA-256 or SHA-3."),
    "MD5": _a("hash", BROKEN, "high", False,
              "Replace with SHA-256 or SHA-3 (MD5 collisions are trivial)."),
    "SHA-1": _a("hash", BROKEN, "high", False,
                "Replace with SHA-256 or stronger (practical SHA-1 collisions exist)."),
    "RIPEMD-160": _a("hash", DEPRECATED, "medium", True, "Prefer SHA-256 / SHA-3."),
    "SHA-224": _a("hash", ACCEPTABLE, "low", True, "Prefer SHA-256 or stronger."),
    "SHA-256": _a("hash", STRONG, "info", True),
    "SHA-384": _a("hash", STRONG, "info", True),
    "SHA-512": _a("hash", STRONG, "info", True),
    "SHA-3": _a("hash", STRONG, "info", True),
    "SHAKE": _a("xof", STRONG, "info", True),
    "BLAKE2": _a("hash", STRONG, "info", True),
    "BLAKE3": _a("hash", STRONG, "info", True),
    # Symmetric
    "DES": _a("block-cipher", BROKEN, "critical", False,
              "Replace with AES-256-GCM or ChaCha20-Poly1305."),
    "3DES": _a("block-cipher", BROKEN, "high", False,
               "3DES is disallowed by NIST (SP 800-131A r2, 64-bit block / Sweet32). "
               "Replace with AES-GCM."),
    "RC2": _a("block-cipher", BROKEN, "high", False, "Replace with AES-GCM."),
    "RC4": _a("stream-cipher", BROKEN, "high", False,
              "RC4 is broken (RFC 7465). Replace with AES-GCM or ChaCha20-Poly1305."),
    "BLOWFISH": _a("block-cipher", DEPRECATED, "medium", False,
                   "64-bit block size. Replace with AES-GCM."),
    "IDEA": _a("block-cipher", DEPRECATED, "medium", False, "Replace with AES-GCM."),
    "CAST5": _a("block-cipher", DEPRECATED, "medium", False, "Replace with AES-GCM."),
    "SEED": _a("block-cipher", DEPRECATED, "low", True, "Prefer AES-GCM."),
    "CAMELLIA": _a("block-cipher", ACCEPTABLE, "low", True, "Prefer AES-GCM for interoperability."),
    "ARIA": _a("block-cipher", ACCEPTABLE, "low", True),
    "SM4": _a("block-cipher", ACCEPTABLE, "low", True),
    "AES": _a("block-cipher", STRONG, "info", True),
    "CHACHA20": _a("stream-cipher", ACCEPTABLE, "low", True,
                   "Unauthenticated; use ChaCha20-Poly1305."),
    "CHACHA20-POLY1305": _a("ae", STRONG, "info", True),
    "ECB": _a("block-cipher-mode", BROKEN, "high", None,
              "ECB mode leaks plaintext patterns; use GCM or another AEAD mode."),
    # MACs / KDFs
    "HMAC-MD5": _a("mac", DEPRECATED, "medium", False, "Use HMAC-SHA-256."),
    "HMAC-SHA1": _a("mac", ACCEPTABLE, "low", True, "Legacy; prefer HMAC-SHA-256."),
    "HMAC-SHA2": _a("mac", STRONG, "info", True),
    "UMAC-64": _a("mac", DEPRECATED, "medium", True, "64-bit tag; use UMAC-128 or HMAC-SHA-256."),
    "UMAC-128": _a("mac", STRONG, "info", True),
    "POLY1305": _a("mac", STRONG, "info", True),
    "PBKDF2": _a("kdf", ACCEPTABLE, "low", True,
                 "Ensure a high iteration count (OWASP: >=600k for SHA-256) or prefer Argon2id."),
    "BCRYPT": _a("kdf", STRONG, "info", True),
    "SCRYPT": _a("kdf", STRONG, "info", True),
    "ARGON2": _a("kdf", STRONG, "info", True),
    "HKDF": _a("kdf", STRONG, "info", True),
    # Asymmetric (classical) -- refined by key size below
    "RSA": _a("pke", ACCEPTABLE, "low", False, PQ_MIGRATE),
    "RSA-KEX": _a("key-agree", DEPRECATED, "medium", False,
                  "Static RSA key exchange has no forward secrecy; use (EC)DHE. " + PQ_MIGRATE),
    "DSA": _a("signature", DEPRECATED, "medium", False,
              "DSA was removed from FIPS 186-5; use ECDSA/EdDSA now and ML-DSA long term."),
    "DH": _a("key-agree", ACCEPTABLE, "low", False, PQ_MIGRATE),
    "ECDSA": _a("signature", ACCEPTABLE, "low", False, PQ_MIGRATE),
    "ECDH": _a("key-agree", ACCEPTABLE, "low", False, PQ_MIGRATE),
    "ECC": _a("pke", ACCEPTABLE, "low", False, PQ_MIGRATE),
    "ED25519": _a("signature", ACCEPTABLE, "low", False, PQ_MIGRATE),
    "ED448": _a("signature", ACCEPTABLE, "low", False, PQ_MIGRATE),
    "X25519": _a("key-agree", ACCEPTABLE, "low", False, PQ_MIGRATE),
    "X448": _a("key-agree", ACCEPTABLE, "low", False, PQ_MIGRATE),
    "SM2": _a("pke", ACCEPTABLE, "low", False, PQ_MIGRATE),
    # Post-quantum
    "ML-KEM": _a("kem", STRONG, "info", True),
    "ML-DSA": _a("signature", STRONG, "info", True),
    "SLH-DSA": _a("signature", STRONG, "info", True),
    "FN-DSA": _a("signature", STRONG, "info", True),
    "LMS": _a("signature", STRONG, "info", True, "Stateful: ensure state is never reused."),
    "XMSS": _a("signature", STRONG, "info", True, "Stateful: ensure state is never reused."),
    "HYBRID-PQ-KEM": _a("kem", STRONG, "info", True),
    "SNTRUP761-X25519": _a("kem", STRONG, "info", True,
                           "Hybrid PQ; consider mlkem768x25519-sha256 for standards alignment."),
    # Protocols
    "SSLv2": _a("protocol", BROKEN, "critical", False, "Disable; require TLS 1.2+ (prefer 1.3)."),
    "SSLv3": _a("protocol", BROKEN, "critical", False, "Disable (POODLE); require TLS 1.2+."),
    "TLSv1.0": _a("protocol", DEPRECATED, "high", False, "Deprecated by RFC 8996; require TLS 1.2+."),
    "TLSv1.1": _a("protocol", DEPRECATED, "high", False, "Deprecated by RFC 8996; require TLS 1.2+."),
    "TLSv1.2": _a("protocol", ACCEPTABLE, "info", None,
                  "OK with AEAD/ECDHE suites; TLS 1.3 is required for hybrid PQ key exchange."),
    "TLSv1.3": _a("protocol", STRONG, "info", None),
    "SSH-1": _a("protocol", BROKEN, "critical", False, "Disable SSH protocol 1."),
    # Dangerous configurations
    "NULL-CIPHER": _a("other", BROKEN, "critical", False, "NULL cipher = no encryption. Disable."),
    "EXPORT-CIPHER": _a("other", BROKEN, "critical", False, "Export-grade ciphers (FREAK/Logjam). Disable."),
    "ANON-KEX": _a("other", BROKEN, "high", False, "Anonymous key exchange (no authentication). Disable."),
    "CERT-VERIFY-DISABLED": _a("other", BROKEN, "high", None,
                               "TLS certificate/hostname verification disabled. Enable it."),
}

ALIASES = {
    "SHA1": "SHA-1", "SHA": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256",
    "SHA384": "SHA-384", "SHA512": "SHA-512", "SHA3": "SHA-3", "RIPEMD160": "RIPEMD-160",
    "TRIPLEDES": "3DES", "DESEDE": "3DES", "DES3": "3DES", "TDEA": "3DES", "DESEDE3": "3DES",
    "ARC4": "RC4", "ARCFOUR": "RC4", "CAST": "CAST5", "CAST128": "CAST5",
    "CHACHA20POLY1305": "CHACHA20-POLY1305", "XCHACHA20POLY1305": "CHACHA20-POLY1305",
    "KYBER": "ML-KEM", "MLKEM": "ML-KEM", "DILITHIUM": "ML-DSA", "MLDSA": "ML-DSA",
    "SPHINCS": "SLH-DSA", "SPHINCS+": "SLH-DSA", "SLHDSA": "SLH-DSA", "FALCON": "FN-DSA",
    "FNDSA": "FN-DSA", "DIFFIEHELLMAN": "DH", "DHE": "DH", "EDH": "DH", "ECDHE": "ECDH",
    "EC": "ECC", "EDDSA": "ED25519", "ARGON2ID": "ARGON2", "ARGON2I": "ARGON2",
    "ARGON2D": "ARGON2", "SSL2": "SSLv2", "SSLV2": "SSLv2", "SSL3": "SSLv3", "SSLV3": "SSLv3",
    "TLS1": "TLSv1.0", "TLSV1": "TLSv1.0", "TLS10": "TLSv1.0", "TLSV10": "TLSv1.0",
    "TLS11": "TLSv1.1", "TLSV11": "TLSv1.1", "TLS12": "TLSv1.2", "TLSV12": "TLSv1.2",
    "TLS13": "TLSv1.3", "TLSV13": "TLSv1.3",
}


def canonical(name: str) -> str:
    if name in RULES:
        return name
    key = re.sub(r"[\s_\-./]", "", name.upper())
    if key in ALIASES:
        return ALIASES[key]
    for r in RULES:
        if re.sub(r"[\s_\-./]", "", r.upper()) == key:
            return r
    return name


def worse_status(a: str, b: str) -> str:
    return max(a, b, key=STATUS_ORDER.index)


def worse_severity(a: str, b: str) -> str:
    return max(a, b, key=SEVERITY_ORDER.index)


def assess(name: str, key_size: int | None = None, mode: str | None = None) -> Assessment:
    alg = canonical(name)
    base = RULES.get(alg)
    if base is None:
        return _a("unknown", UNKNOWN, "info", None, "Unrecognized algorithm; review manually.")
    status, sev, qsafe, rec = base.status, base.severity, base.quantum_safe, base.recommendation

    if alg in ("RSA", "DH", "DSA", "RSA-KEX") and key_size:
        if key_size < 1024:
            status, sev, rec = BROKEN, "critical", f"{key_size}-bit is factorable today. Replace immediately."
        elif key_size < 2048:
            status, sev, rec = BROKEN, "high", f"{key_size}-bit is below the 2048-bit minimum (NIST SP 800-131A)."
        elif key_size < 3072 and alg != "DSA":
            rec = "2048-bit is acceptable until 2030 (NIST); " + rec
    elif alg in ("ECC", "ECDSA", "ECDH") and key_size and key_size < 224:
        status, sev, rec = BROKEN, "high", f"{key_size}-bit curve is below the 224-bit minimum."
    elif alg == "AES":
        m = (mode or "").upper()
        if m == "ECB":
            status, sev, rec = BROKEN, "high", RULES["ECB"].recommendation
        elif m in ("CBC", "CTR", "CFB", "OFB"):
            status, sev = ACCEPTABLE, "low"
            rec = f"{m} is unauthenticated; prefer AES-GCM (or add a MAC, encrypt-then-MAC)."
        if key_size == 128 and status == STRONG:
            rec = "AES-128 is fine today; CNSA 2.0 requires AES-256 for national-security systems."
    return Assessment(base.primitive, status, sev, qsafe, rec)


# --------------------------------------------------------------------------
# TLS / OpenSSL cipher-suite analysis
# --------------------------------------------------------------------------
KEX_TOKENS = {"ECDHE", "EECDH", "DHE", "EDH", "ECDH", "DH", "PSK", "SRP", "ADH", "AECDH", "ANON",
              "KRB5", "RSAPSK", "DHEPSK", "ECDHEPSK", "KECDHE", "KEECDH", "KEDH", "KDHE", "KRSA"}


def cipher_suite_components(suite: str) -> list[tuple[str, int | None, str | None]]:
    """Return (algorithm, key_size, mode) components for an OpenSSL or IANA suite name."""
    s = suite.upper()
    parts = re.split(r"[-_+]", s)
    toks = set(parts)
    comps: list[tuple[str, int | None, str | None]] = []
    tls13 = s.startswith("TLS_") and "_WITH_" not in s

    if "NULL" in toks or "ENULL" in toks:
        comps.append(("NULL-CIPHER", None, None))
    if toks & {"EXP", "EXPORT", "EXP1024"}:
        comps.append(("EXPORT-CIPHER", None, None))
    if toks & {"ADH", "AECDH", "ANON", "ANULL"}:
        comps.append(("ANON-KEX", None, None))

    # bulk cipher
    enc: list[tuple[str, int | None, str | None]] = []
    if "RC4" in toks:
        enc.append(("RC4", 128, None))
    if "3DES" in toks or "DES-CBC3" in s or "DES_EDE3" in s or "EDE3" in toks:
        enc.append(("3DES", 168, None))
    elif "DES" in toks:
        enc.append(("DES", 56, None))
    for c in ("IDEA", "SEED", "CAMELLIA128", "CAMELLIA256", "CAMELLIA", "ARIA128", "ARIA256"):
        if c in toks:
            enc.append((re.sub(r"\d+$", "", c), None, None))
    aead = bool(toks & {"GCM", "CCM", "CCM8", "AESGCM", "AESCCM"}) or "AESGCM" in s
    m = re.search(r"AES[_-]?(128|256)?", s)
    if m:
        size = int(m.group(1)) if m.group(1) else None
        enc.append(("AES", size, ("CCM" if "CCM" in s else "GCM") if aead else "CBC"))
    if "CHACHA20" in toks:
        enc.append(("CHACHA20-POLY1305", 256, None))

    # key exchange / authentication (TLS 1.3 suite names carry neither)
    if not tls13:
        if toks & {"ECDHE", "EECDH", "KECDHE", "KEECDH"}:
            comps.append(("ECDH", None, None))
        elif toks & {"DHE", "EDH", "KEDH", "KDHE"}:
            comps.append(("DH", None, None))
        elif "ECDH" in toks:
            comps.append(("ECDH", None, None))
        elif not (toks & {"PSK", "SRP", "ADH", "AECDH", "ANON", "KRB5"}) and (
                "RSA" in toks or "KRSA" in toks or (enc and not (toks & KEX_TOKENS))):
            comps.append(("RSA-KEX", None, None))
        if "ECDSA" in toks:
            comps.append(("ECDSA", None, None))
        if "DSS" in toks:
            comps.append(("DSA", None, None))
    comps.extend(enc)

    last = parts[-1]
    if not aead and "CHACHA20" not in toks and not tls13 and enc:
        if last == "MD5":
            comps.append(("HMAC-MD5", None, None))
        elif last == "SHA":
            comps.append(("HMAC-SHA1", None, None))
    return comps


def assess_cipher_suite(suite: str) -> tuple[Assessment, list[str]]:
    comps = cipher_suite_components(suite)
    if not comps:
        return _a("cipher-suite", UNKNOWN, "info", None, "Could not parse cipher suite."), []
    status, sev, qsafe, names = STRONG, "info", True, []
    recs: list[tuple[int, str]] = []
    for alg, size, mode in comps:
        a = assess(alg, size, mode)
        names.append(alg + (f"-{size}" if size and alg == "AES" else "") + (f"-{mode}" if mode else ""))
        status, sev = worse_status(status, a.status), worse_severity(sev, a.severity)
        if a.quantum_safe is False:
            qsafe = False
        if a.recommendation and a.severity != "low" and a.recommendation not in [r for _, r in recs]:
            recs.append((SEVERITY_ORDER.index(a.severity), a.recommendation))
    if suite.upper().startswith("TLS_") and "_WITH_" not in suite.upper() and qsafe:
        qsafe = None  # TLS 1.3: quantum safety depends on the negotiated group
    elif qsafe and not any(a in ("ECDH", "DH", "RSA-KEX") for a, *_ in comps):
        qsafe = None
    if qsafe is False and not recs:
        recs.append((0, PQ_MIGRATE))
    text = " ".join(r for _, r in sorted(recs, key=lambda x: -x[0]))
    return Assessment("cipher-suite", status, sev, qsafe, text), names
