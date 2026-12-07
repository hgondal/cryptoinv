"""Static scan of source code and dependency manifests for cryptographic usage."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Callable, Iterator

from ..model import Finding
from ..policy import canonical
from ..walk import iter_files, is_probably_text

SOURCE_EXTS = {
    ".py", ".java", ".kt", ".kts", ".scala", ".groovy", ".js", ".mjs", ".cjs", ".ts", ".tsx",
    ".jsx", ".go", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".cxx", ".cs", ".vb", ".rb",
    ".php", ".swift", ".m", ".mm", ".sh", ".bash", ".ps1", ".pl", ".lua", ".dart", ".ex",
    ".exs", ".erl", ".clj", ".sql", ".tf", ".yaml", ".yml", ".json", ".toml", ".ini",
    ".cfg", ".conf", ".properties", ".xml", ".gradle", ".env",
}
MANIFESTS = {
    "requirements.txt", "pyproject.toml", "Pipfile", "Pipfile.lock", "poetry.lock",
    "package.json", "package-lock.json", "yarn.lock", "go.mod", "go.sum", "Cargo.toml",
    "Cargo.lock", "pom.xml", "build.gradle", "Gemfile", "Gemfile.lock", "composer.json",
}
MANIFEST_SKIP_ALGO = {"package-lock.json", "yarn.lock", "go.sum", "Cargo.lock",
                      "Pipfile.lock", "poetry.lock", "Gemfile.lock"}

B = r"(?<![A-Za-z0-9])"   # left boundary that treats _ . / - as separators
E = r"(?![A-Za-z0-9])"


# (regex, algorithm | callable(match)->(alg, key_size, mode), confidence)
Rule = tuple[re.Pattern, "str | Callable[[re.Match], tuple[str, int | None, str | None]]", str]


def _r(p: str, alg, conf="high", flags=re.I) -> Rule:
    return (re.compile(p, flags), alg, conf)


def _aes(m: re.Match):
    size = int(m.group(1)) if m.group(1) else None
    mode = m.group(2).upper() if m.group(2) else None
    return "AES", size, mode


def _rsa(m: re.Match):
    return "RSA", int(m.group(1)) if m.group(1) else None, None


def _sha2(m: re.Match):
    return f"SHA-{m.group(1)}", None, None


def _tls(m: re.Match):
    raw = m.group(0).upper().replace("PROTOCOL_", "").replace("_VERSION", "")
    if "SSL" in raw:
        return ("SSLv2" if "2" in raw else "SSLv3"), None, None
    digits = re.sub(r"\D", "", raw)
    minor = {"": "0", "1": "0", "10": "0", "11": "1", "12": "2", "13": "3"}.get(digits)
    if minor is None and len(digits) >= 2:
        minor = digits[-1]
    return f"TLSv1.{minor or '0'}", None, None


def _curve(m: re.Match):
    bits = int(re.sub(r"\D", "", m.group(0))[:3]) if re.search(r"\d", m.group(0)) else None
    if "256k1" in m.group(0).lower():
        bits = 256
    return "ECC", bits, None


def _mlkem(m: re.Match):
    return "ML-KEM", int(m.group(1)) if m.group(1) else None, None


ALGO_RULES: list[Rule] = [
    _r(B + r"md2" + E, "MD2"),
    _r(B + r"md4" + r"(?![0-9])", "MD4"),
    _r(B + r"md5" + r"(?![0-9])", "MD5"),
    _r(B + r"sha-?1" + r"(?![0-9])", "SHA-1"),
    _r(B + r"sha-?(224|256|384|512)(?![0-9])", _sha2),
    _r(B + r"sha3[-_]?(224|256|384|512)?", "SHA-3"),
    _r(B + r"ripemd-?160", "RIPEMD-160"),
    _r(B + r"blake2[bs]?", "BLAKE2"),
    _r(B + r"(?:3des|triple_?des|desede|des[-_]?ede3?|des3)" + E, "3DES"),
    _r(B + r"DES" + E, "DES", "medium", 0),
    _r(r"""["']des(?:[-_](?:cbc|ecb|cfb|ofb))?["']""", "DES"),
    _r(r"\bDES\.(?:new|MODE_)|\bDES_ecb_encrypt|crypto/des\b", "DES"),
    _r(B + r"(?:rc4|arc4|arcfour)" + E, "RC4"),
    _r(B + r"rc2" + E, "RC2"),
    _r(B + r"blowfish", "BLOWFISH"),
    _r(B + r"IDEA" + E, "IDEA", "low", 0),
    _r(B + r"cast5" + E, "CAST5"),
    # Java: Cipher.getInstance("AES") / ("DES") with no mode silently means ECB
    _r(r"""getInstance\(\s*["'](?:AES|DES|DESede)["']\s*\)""", "ECB", "high", 0),
    _r(B + r"aes(?:[-_]?(128|192|256))?(?:[-_/](ecb|cbc|ctr|gcm|ccm|ofb|cfb|siv|xts|ocb))?" + r"(?![A-Za-z])", _aes),
    _r(r"MODE_ECB|modes\.ECB\b|\bECB\(", "ECB"),
    _r(B + r"x?chacha20[-_]?poly1305", "CHACHA20-POLY1305"),
    _r(B + r"chacha20(?![-_]?poly)" + r"(?![A-Za-z0-9])", "CHACHA20", "medium"),
    _r(B + r"rsa(?:[-_]?(\d{3,5}))?(?![A-Za-z])", _rsa),
    _r(B + r"dsa" + r"(?![A-Za-z])", "DSA", "medium"),
    _r(B + r"ecdsa", "ECDSA"),
    _r(B + r"ecdhe?" + r"(?![A-Za-z])", "ECDH"),
    _r(r"diffie[-_ ]?hellman", "DH"),
    _r(B + r"DHE?" + E, "DH", "low", 0),
    _r(r"secp(?:192|224|256|384|521)[rk]1|prime(?:192|256)v1|\bP-(?:192|224|256|384|521)\b|nistp(?:256|384|521)", _curve),
    _r(B + r"ed25519", "ED25519"),
    _r(B + r"ed448", "ED448"),
    _r(B + r"x25519(?!mlkem)", "X25519"),
    _r(B + r"x448", "X448"),
    _r(r"x25519[-_]?mlkem768|secp256r1[-_]?mlkem768|mlkem768x25519", "HYBRID-PQ-KEM"),
    _r(B + r"(?:ml[-_]?kem|kyber)(?:[-_]?(512|768|1024))?", _mlkem),
    _r(B + r"(?:ml[-_]?dsa|dilithium)", "ML-DSA"),
    _r(B + r"(?:slh[-_]?dsa|sphincs)", "SLH-DSA"),
    _r(B + r"(?:fn[-_]?dsa|falcon[-_]?(?:512|1024))", "FN-DSA"),
    _r(B + r"pbkdf2", "PBKDF2"),
    _r(B + r"bcrypt" + E, "BCRYPT"),
    _r(B + r"scrypt" + E, "SCRYPT"),
    _r(B + r"argon2(?:id|i|d)?", "ARGON2"),
    _r(B + r"hkdf", "HKDF"),
    _r(r"PROTOCOL_(?:SSLv2|SSLv3|TLSv1(?:_[123])?)\b|\b(?:SSL3|TLS1(?:_[0123])?)_VERSION\b"
       r"|\bVersionTLS1[0123]\b|\bVersionSSL30\b|[\"']TLSv1(?:\.[0123])?[\"']|[\"']SSLv3[\"']", _tls, "high", 0),
    _r(r"verify\s*=\s*False|CERT_NONE|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false"
       r"|check_hostname\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|curl_easy_setopt\([^,]+,\s*CURLOPT_SSL_VERIFYPEER,\s*0"
       r"|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier", "CERT-VERIFY-DISABLED", "high", 0),
]

# Key-size assignments that refine the nearest preceding asymmetric finding.
KEYSIZE_RE = re.compile(
    r"key_?size\s*[=:]\s*(\d{3,5})|modulusLength\s*:\s*(\d{3,5})|\.initialize\(\s*(\d{3,5})"
    r"|RSA\.generate\(\s*(\d{3,5})|rsa\.GenerateKey\([^,]+,\s*(\d{3,5})|RSA_generate_key(?:_ex)?\([^,]*?(\d{3,5})"
    r"|-newkey\s+rsa:(\d{3,5})|genrsa\s+(?:-\S+\s+)*(\d{3,5})|bits\s*[=:]\s*(\d{3,5})", re.I)
ASYM = {"RSA", "DSA", "DH"}

LIB_RULES: list[tuple[re.Pattern, str]] = [(re.compile(p, re.I), name) for p, name in [
    (r"^\s*(?:import|from)\s+hashlib\b", "python:hashlib"),
    (r"^\s*(?:import|from)\s+(?:cryptography)\b", "python:cryptography"),
    (r"^\s*(?:import|from)\s+(?:Crypto|Cryptodome)\b", "python:pycryptodome"),
    (r"^\s*(?:import|from)\s+(?:OpenSSL)\b", "python:pyOpenSSL"),
    (r"^\s*(?:import|from)\s+(?:nacl)\b", "python:PyNaCl"),
    (r"^\s*(?:import|from)\s+(?:ssl)\b", "python:ssl"),
    (r"^\s*import\s+javax\.crypto", "java:javax.crypto (JCE)"),
    (r"^\s*import\s+java\.security", "java:java.security (JCA)"),
    (r"^\s*import\s+org\.bouncycastle", "java:BouncyCastle"),
    (r"require\(\s*['\"](?:node:)?crypto['\"]\s*\)|from\s+['\"](?:node:)?crypto['\"]", "node:crypto"),
    (r"require\(\s*['\"]node-forge['\"]|from\s+['\"]node-forge['\"]", "node:node-forge"),
    (r"['\"]crypto/(?:aes|cipher|des|dsa|ecdsa|ecdh|ed25519|hmac|md5|rand|rc4|rsa|sha1|sha256|sha512|tls|x509|mlkem)['\"]", "go:crypto stdlib"),
    (r"golang\.org/x/crypto", "go:x/crypto"),
    (r"#\s*include\s*[<\"]openssl/", "c:OpenSSL"),
    (r"#\s*include\s*[<\"](?:sodium|mbedtls/|wolfssl/|gnutls/)", "c:other crypto lib"),
    (r"using\s+System\.Security\.Cryptography", "dotnet:System.Security.Cryptography"),
    (r"\buse\s+(?:ring|rustls|openssl|aes_gcm|rsa|sha2|ed25519_dalek)(?:::|;)", "rust:crypto crate"),
]]
MANIFEST_LIB_RULES: list[tuple[re.Pattern, str]] = [(re.compile(p, re.I), name) for p, name in [
    (r"^\s*cryptography\b|[\"']cryptography[\"']", "python:cryptography"),
    (r"pycryptodomex?\b", "python:pycryptodome"),
    (r"^\s*pycrypto\b", "python:pycrypto (UNMAINTAINED)"),
    (r"pyopenssl", "python:pyOpenSSL"),
    (r"\"node-forge\"", "node:node-forge"),
    (r"\"crypto-js\"", "node:crypto-js"),
    (r"\"bcrypt\"|\"bcryptjs\"", "node:bcrypt"),
    (r"bcprov|bcpkix|org\.bouncycastle", "java:BouncyCastle"),
    (r"golang\.org/x/crypto", "go:x/crypto"),
    (r"cloudflare/circl", "go:circl (PQC)"),
    (r"open-quantum-safe|liboqs|oqs-provider|\boqs\b", "liboqs (PQC)"),
    (r"^\s*(?:ring|rustls|openssl|aes-gcm|rsa|ml-kem|pqcrypto)\s*=", "rust:crypto crate"),
]]


def _classify_line(line: str) -> Iterator[tuple[str, int | None, str | None, str, tuple[int, int]]]:
    for rx, alg, conf in ALGO_RULES:
        for m in rx.finditer(line):
            if callable(alg):
                a, size, mode = alg(m)
            else:
                a, size, mode = alg, None, None
            yield canonical(a), size, mode, conf, m.span()


def scan_text(path: str, text: str, manifest: bool = False, skip_algos: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple] = set()
    last_asym: dict[str, Finding] = {}
    lib_rules = MANIFEST_LIB_RULES if manifest else LIB_RULES
    for lineno, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000:   # minified / generated
            continue
        for rx, lib in lib_rules:
            if rx.search(line) and ("lib", lib) not in seen:
                seen.add(("lib", lib))
                findings.append(Finding("source", "library", lib, path, lineno,
                                        evidence=line.strip()[:200], primitive="library",
                                        status="info", severity="info",
                                        recommendation="Crypto library in use: include in CBOM and patch cadence."))
        if skip_algos:
            continue
        spans: list[tuple[int, int]] = []
        for alg, size, mode, conf, span in _classify_line(line):
            # "!MD5" / "-RC4" in cipher strings means the algorithm is *excluded*
            if span[0] > 0 and line[span[0] - 1] in "!":
                continue
            # a more specific earlier rule (e.g. 3DES) already covers this text
            if any(s[0] <= span[0] and span[1] <= s[1] for s in spans):
                continue
            spans.append(span)
            k = (alg, size, mode, lineno)
            if k in seen:
                continue
            seen.add(k)
            f = Finding("source", "protocol" if alg.startswith(("TLS", "SSL")) else "algorithm",
                        alg, path, lineno, size, mode, line.strip()[:200], conf).assess()
            findings.append(f)
            if alg in ASYM:
                last_asym[alg] = f
        m = KEYSIZE_RE.search(line)
        if m:
            size = int(next(g for g in m.groups() if g))
            cands = [f for f in last_asym.values() if f.line and lineno - f.line <= 15]
            if cands:
                f = max(cands, key=lambda x: x.line)
                if not f.key_size:
                    f.key_size = size
                    f.assess()
            elif re.search(r"rsa", line, re.I):
                findings.append(Finding("source", "algorithm", "RSA", path, lineno, size,
                                        evidence=line.strip()[:200]).assess())
    return findings


def scan(roots: list[str], excludes: list[str] | None = None,
         skip_file: Callable[[Path], bool] | None = None) -> list[Finding]:
    """skip_file: files owned by another scanner (e.g. server configs) to avoid double counting."""
    out: list[Finding] = []
    for p in iter_files(roots, excludes, max_bytes=2 * 1024 * 1024):
        if skip_file and skip_file(p):
            continue
        manifest = p.name in MANIFESTS
        if not manifest and p.suffix.lower() not in SOURCE_EXTS and p.name not in ("Dockerfile", "Makefile"):
            continue
        try:
            data = p.read_bytes()
        except OSError:
            continue
        if not is_probably_text(data):
            continue
        out.extend(scan_text(str(p), data.decode("utf-8", "replace"), manifest=manifest,
                             skip_algos=p.name in MANIFEST_SKIP_ALGO))
    return out
