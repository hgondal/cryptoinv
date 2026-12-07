"""Active TLS endpoint inventory: protocol versions, cipher suites, certificate,
and (optionally) hybrid post-quantum key-exchange support.

Only scan systems you own or are authorized to assess.
"""
from __future__ import annotations

import shutil
import socket
import ssl
import subprocess
import warnings
from concurrent.futures import ThreadPoolExecutor

from cryptography import x509

from ..model import Finding
from ..policy import assess_cipher_suite
from .certs import cert_finding

VERSIONS = [
    ("TLSv1.0", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
]
PQ_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]


def parse_target(t: str, default_port: int = 443) -> tuple[str, int]:
    t = t.strip()
    if t.startswith("https://"):
        t = t[8:].split("/", 1)[0]
    if t.startswith("["):  # [ipv6]:port
        host, _, rest = t[1:].partition("]")
        return host, int(rest.lstrip(":") or default_port)
    if t.count(":") == 1:
        host, port = t.split(":")
        return host, int(port)
    return t, default_port


def _ctx(min_v=None, max_v=None, ciphers: str | None = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # inventory, not validation
    try:
        ctx.set_ciphers(ciphers or "ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    except ssl.SSLError:
        ctx.set_ciphers("ALL")
    with warnings.catch_warnings():   # probing legacy TLS on purpose
        warnings.simplefilter("ignore", DeprecationWarning)
        if min_v:
            ctx.minimum_version = min_v
        if max_v:
            ctx.maximum_version = max_v
    return ctx


def _handshake(host, port, ctx, timeout):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host if not host.replace(".", "").isdigit() else None) as s:
            return s.version(), s.cipher(), s.getpeercert(binary_form=True)


def _validate(host, port, timeout) -> str | None:
    """Return None if the chain + hostname validate against the system trust store, else the error."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return None
    except ssl.SSLCertVerificationError as e:
        return e.verify_message or str(e)
    except Exception as e:
        return f"{type(e).__name__}: {e}"


def probe_pq(host: str, port: int, timeout: float, openssl: str = "openssl") -> dict[str, bool] | None:
    """Use the openssl CLI (>=3.5) to test hybrid ML-KEM groups. None if unavailable."""
    exe = shutil.which(openssl)
    if not exe:
        return None
    try:
        kems = subprocess.run([exe, "list", "-kem-algorithms"], capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return None
    if "ML-KEM" not in kems.upper() and "MLKEM" not in kems.upper():
        return None
    res = {}
    for g in PQ_GROUPS:
        try:
            p = subprocess.run([exe, "s_client", "-connect", f"{host}:{port}", "-servername", host,
                                "-tls1_3", "-groups", g, "-brief"],
                               input="", capture_output=True, text=True, timeout=timeout + 5)
            out = (p.stdout + p.stderr)
            res[g] = p.returncode == 0 and ("Negotiated TLS1.3 group" in out or "Protocol version: TLSv1.3" in out)
        except Exception:
            res[g] = False
    return res


def scan_endpoint(target: str, timeout: float = 5.0, enumerate_ciphers: bool = False,
                  pq_probe: bool = True, openssl: str = "openssl") -> list[Finding]:
    host, port = parse_target(target)
    loc = f"{host}:{port}"
    out: list[Finding] = []

    try:
        version, cipher, der = _handshake(host, port, _ctx(), timeout)
    except Exception as e:
        return [Finding("tls", "protocol", "unreachable", loc, evidence=f"{type(e).__name__}: {e}"[:200],
                        primitive="protocol", status="unknown", severity="info", confidence="low",
                        recommendation="Endpoint not reachable or not TLS.")]

    # 1. Supported protocol versions
    supported = []
    for name, v in VERSIONS:
        try:
            _handshake(host, port, _ctx(v, v), timeout)
            supported.append(name)
        except Exception:
            pass
    for name in supported:
        f = Finding("tls", "protocol", name, loc, evidence=f"server accepts {name}").assess()
        out.append(f)

    # 2. Negotiated (preferred) cipher suite
    suites = {cipher[0]: version} if cipher else {}

    # 3. Optional full enumeration of TLS1.2-and-below suites
    if enumerate_ciphers and any(v in supported for v in ("TLSv1.0", "TLSv1.1", "TLSv1.2")):
        base = _ctx(max_v=ssl.TLSVersion.TLSv1_2)
        names = sorted({c["name"] for c in base.get_ciphers() if c.get("protocol") != "TLSv1.3"})

        def try_one(n):
            try:
                v, c, _ = _handshake(host, port, _ctx(max_v=ssl.TLSVersion.TLSv1_2, ciphers=n + ":@SECLEVEL=0"), timeout)
                return c[0], v
            except Exception:
                return None
        with ThreadPoolExecutor(max_workers=8) as ex:
            for r in ex.map(try_one, names):
                if r:
                    suites.setdefault(r[0], r[1])
        if "TLSv1.3" in supported:
            for c in ("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"):
                suites.setdefault(c, "TLSv1.3")

    for suite, ver in suites.items():
        a, comps = assess_cipher_suite(suite)
        f = Finding("tls", "algorithm", suite, loc, evidence=f"{ver} cipher suite", mode=None).apply(a)
        f.details = {"protocol": ver, "components": comps,
                     "negotiated_by_default": cipher is not None and suite == cipher[0]}
        out.append(f)

    # 4. Certificate
    if der:
        cf = cert_finding(x509.load_der_x509_certificate(der), loc, scanner="tls")
        err = _validate(host, port, timeout)
        cf.details["chain_valid"] = err is None
        if err:
            cf.details["validation_error"] = err
            cf.severity = "high" if cf.severity in ("info", "low", "medium") else cf.severity
            cf.recommendation = f"Certificate does not validate: {err}. " + cf.recommendation
        out.append(cf)

    # 5. Hybrid post-quantum key exchange
    if pq_probe and "TLSv1.3" in supported:
        res = probe_pq(host, port, timeout, openssl)
        if res is None:
            f = Finding("tls", "algorithm", "PQ-KEX-UNTESTED", loc, evidence="openssl>=3.5 not available for PQ probe",
                        primitive="kem", status="unknown", severity="info", confidence="low",
                        recommendation="Install OpenSSL 3.5+ (or pass --openssl) to test hybrid ML-KEM support.")
            out.append(f)
        else:
            groups = [g for g, ok in res.items() if ok]
            if groups:
                f = Finding("tls", "algorithm", "HYBRID-PQ-KEM", loc, evidence=", ".join(groups)).assess()
            else:
                f = Finding("tls", "algorithm", "ECDH", loc,
                            evidence="no hybrid ML-KEM group accepted (classical key exchange only)").assess()
                f.severity = "medium"
                f.recommendation = ("Server does not offer hybrid PQ key exchange; traffic is exposed to "
                                    "harvest-now-decrypt-later. Enable X25519MLKEM768 (OpenSSL 3.5+, "
                                    "BoringSSL, rustls, Go 1.24+).")
            f.details = {"pq_groups": res}
            out.append(f)
    elif "TLSv1.3" not in supported:
        f = Finding("tls", "algorithm", "ECDH", loc, evidence="no TLS 1.3: hybrid PQ key exchange impossible").assess()
        f.severity = "medium"
        f.recommendation = "Enable TLS 1.3 to allow hybrid post-quantum key exchange (X25519MLKEM768)."
        out.append(f)
    return out


def scan(targets: list[str], timeout: float = 5.0, enumerate_ciphers: bool = False,
         pq_probe: bool = True, openssl: str = "openssl", workers: int = 8) -> list[Finding]:
    out: list[Finding] = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(lambda t: scan_endpoint(t, timeout, enumerate_ciphers, pq_probe, openssl), targets):
            out.extend(res)
    return out
