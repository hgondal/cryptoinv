import datetime as dt
import json
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from cryptinv import cli, report
from cryptinv.policy import assess, assess_cipher_suite
from cryptinv.scanners import certs, config, source, tls


# ---------------------------------------------------------------- helpers
def make_cert(key, cn="test.local", days=365, start_offset=-1, hash_alg=None):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    now = dt.datetime.now(dt.timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(issuer)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now + dt.timedelta(days=start_offset)).not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .sign(issuer_key, hash_alg or hashes.SHA256()))


def by_alg(findings, alg):
    return [f for f in findings if f.algorithm == alg]


# ---------------------------------------------------------------- policy
@pytest.mark.parametrize("alg,size,mode,status,qsafe", [
    ("md5", None, None, "broken", False),
    ("SHA1", None, None, "broken", False),
    ("sha256", None, None, "strong", True),
    ("RSA", 1024, None, "broken", False),
    ("RSA", 2048, None, "acceptable", False),
    ("AES", 256, "ECB", "broken", True),
    ("AES", 256, "GCM", "strong", True),
    ("kyber", None, None, "strong", True),
    ("TLSv1", None, None, "deprecated", False),
    ("DESede", None, None, "broken", False),
])
def test_policy(alg, size, mode, status, qsafe):
    a = assess(alg, size, mode)
    assert a.status == status
    assert a.quantum_safe == qsafe


def test_cipher_suites():
    a, comps = assess_cipher_suite("ECDHE-RSA-AES128-GCM-SHA256")
    assert a.status == "acceptable" and a.quantum_safe is False and "ECDH" in comps
    a, _ = assess_cipher_suite("DES-CBC3-SHA")
    assert a.status == "broken" and a.severity == "high"
    a, comps = assess_cipher_suite("AES256-SHA")
    assert "RSA-KEX" in comps and a.severity == "medium"
    a, _ = assess_cipher_suite("TLS_AES_256_GCM_SHA384")
    assert a.status == "strong" and a.quantum_safe is None
    a, _ = assess_cipher_suite("TLS_RSA_WITH_RC4_128_MD5")
    assert a.status == "broken"


# ---------------------------------------------------------------- source
def test_source_python():
    code = '''
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa
from Crypto.Cipher import AES, DES
h = hashlib.md5(data).hexdigest()
k = rsa.generate_private_key(public_exponent=65537,
                             key_size=1024)
c = AES.new(key, AES.MODE_ECB)
d = DES.new(key, DES.MODE_CBC)
requests.get(url, verify=False)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
description = "this DESCRIPTION must not match des"
'''
    fs = source.scan_text("app.py", code)
    algs = {f.algorithm for f in fs}
    assert {"MD5", "RSA", "ECB", "DES", "CERT-VERIFY-DISABLED", "TLSv1.0"} <= algs
    assert {"python:hashlib", "python:cryptography", "python:pycryptodome"} <= algs
    rsa_f = by_alg(fs, "RSA")
    assert any(f.key_size == 1024 and f.status == "broken" for f in rsa_f)
    assert not [f for f in by_alg(fs, "DES") if f.line == 13]


def test_source_java_js_go():
    java = 'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\nMessageDigest.getInstance("SHA-1");\n' \
           'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\ng.initialize(1024);\n' \
           'Cipher.getInstance("DESede/CBC/PKCS5Padding");'
    fs = source.scan_text("A.java", java)
    assert any(f.algorithm == "AES" and f.mode == "ECB" and f.status == "broken" for f in fs)
    assert by_alg(fs, "SHA-1") and by_alg(fs, "3DES")
    assert by_alg(fs, "RSA")[0].key_size == 1024

    js = "const crypto = require('crypto');\ncrypto.createHash('sha256');\ncrypto.createCipheriv('aes-256-gcm', k, iv);\n" \
         "crypto.generateKeyPairSync('rsa', { modulusLength: 4096 });\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';"
    fs = source.scan_text("a.js", js)
    assert any(f.algorithm == "AES" and f.key_size == 256 and f.mode == "GCM" for f in fs)
    assert by_alg(fs, "RSA")[0].key_size == 4096
    assert by_alg(fs, "CERT-VERIFY-DISABLED")

    go = 'import (\n "crypto/mlkem"\n "crypto/tls"\n)\ncfg := &tls.Config{MinVersion: tls.VersionTLS10, InsecureSkipVerify: true,\n' \
         ' CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}'
    fs = source.scan_text("main.go", go)
    algs = {f.algorithm for f in fs}
    assert {"TLSv1.0", "CERT-VERIFY-DISABLED", "HYBRID-PQ-KEM", "ML-KEM", "go:crypto stdlib"} <= algs
    assert "X25519" not in algs


# ---------------------------------------------------------------- certs & keys
def test_certs_and_keys(tmp_path):
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    (tmp_path / "weak.key").write_bytes(weak.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    eck = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "ec-enc.key").write_bytes(eck.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"pw")))
    expired = make_cert(rsa.generate_private_key(public_exponent=65537, key_size=2048), days=-5, start_offset=-30)
    (tmp_path / "expired.crt").write_bytes(expired.public_bytes(serialization.Encoding.PEM))
    good = make_cert(eck, cn="good.local")
    (tmp_path / "good.der").write_bytes(good.public_bytes(serialization.Encoding.DER))
    ed = ed25519.Ed25519PrivateKey.generate()
    pub = ed.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    (tmp_path / "authorized_keys").write_text(f"# comment\n{pub} user@host\n")
    # PEM embedded in a YAML config
    (tmp_path / "values.yaml").write_text("tls:\n  cert: |\n" + "".join(
        "    " + l + "\n" for l in good.public_bytes(serialization.Encoding.PEM).decode().splitlines()))

    fs = certs.scan([str(tmp_path)])
    weak_f = [f for f in fs if f.location.endswith("weak.key")][0]
    assert weak_f.algorithm == "RSA" and weak_f.key_size == 1024 and weak_f.status == "broken"
    assert "Unencrypted private key" in weak_f.recommendation
    enc = [f for f in fs if f.location.endswith("ec-enc.key")][0]
    assert enc.details["encrypted"] is True
    exp = [f for f in fs if f.location.endswith("expired.crt")][0]
    assert exp.details["days_until_expiry"] < 0 and exp.severity == "high"
    der = [f for f in fs if f.location.endswith("good.der")][0]
    assert der.algorithm == "ECC" and der.key_size == 256 and der.details["curve"] == "secp256r1"
    assert [f for f in fs if f.location.endswith("authorized_keys") and f.algorithm == "ED25519"]
    assert [f for f in fs if f.location.endswith("values.yaml") and f.asset_type == "certificate"]


def test_sha1_signed_cert():
    try:
        cert = make_cert(ec.generate_private_key(ec.SECP384R1()), hash_alg=hashes.SHA1())
    except Exception:
        pytest.skip("this cryptography build refuses SHA-1 signing")
    f = certs.cert_finding(cert, "x.crt")
    assert f.details["signature_hash"] == "SHA-1"
    assert f.status == "broken" and f.severity == "high"


# ---------------------------------------------------------------- configs
def test_configs():
    sshd = "Protocol 2\nCiphers aes128-cbc,chacha20-poly1305@openssh.com\nMACs hmac-md5,hmac-sha2-256\n" \
           "KexAlgorithms mlkem768x25519-sha256,diffie-hellman-group1-sha1\nHostKeyAlgorithms ssh-rsa,ssh-ed25519\n"
    fs = config.scan_text("/etc/ssh/sshd_config", sshd)
    algs = {f.algorithm for f in fs}
    assert {"AES", "CHACHA20-POLY1305", "HMAC-MD5", "HYBRID-PQ-KEM", "DH", "SHA-1", "ED25519"} <= algs
    assert [f for f in fs if f.algorithm == "DH" and f.key_size == 1024 and f.status == "broken"]

    nginx = "server {\n  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n  ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:!aNULL:HIGH';\n}"
    fs = config.scan_text("nginx.conf", nginx)
    assert {"TLSv1.0", "TLSv1.1", "TLSv1.2"} <= {f.algorithm for f in fs}
    assert [f for f in fs if f.algorithm == "DES-CBC3-SHA" and f.status == "broken"]
    assert not [f for f in fs if f.algorithm in ("aNULL", "HIGH")]

    apache = "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\nSSLCipherSuite RC4-SHA"
    fs = config.scan_text("ssl.conf", apache)
    assert {f.algorithm for f in fs if f.asset_type == "protocol"} == {"TLSv1.2", "TLSv1.3"}
    assert [f for f in fs if f.algorithm == "RC4-SHA" and f.status == "broken"]


# ---------------------------------------------------------------- TLS (local server)
@pytest.fixture
def tls_server(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = make_cert(key, cn="localhost")
    (tmp_path / "s.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "s.key").write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                       serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "s.crt", tmp_path / "s.key")
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    srv.settimeout(0.2)
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            try:
                with ctx.wrap_socket(c, server_side=True) as s:
                    s.recv(1)
            except Exception:
                pass
    t = threading.Thread(target=loop, daemon=True)
    t.start()
    yield f"127.0.0.1:{srv.getsockname()[1]}"
    stop.set()
    t.join(2)
    srv.close()


def test_tls_endpoint(tls_server):
    fs = tls.scan_endpoint(tls_server, timeout=3, enumerate_ciphers=True, pq_probe=False)
    protos = {f.algorithm for f in fs if f.asset_type == "protocol"}
    assert protos == {"TLSv1.2", "TLSv1.3"}
    cert = [f for f in fs if f.asset_type == "certificate"][0]
    assert cert.algorithm == "RSA" and cert.details["chain_valid"] is False and cert.severity == "high"
    suites = [f for f in fs if f.details.get("components")]
    assert len(suites) > 3 and any("ECDH" in f.details["components"] for f in suites)


# ---------------------------------------------------------------- CLI & reports
def test_cli_end_to_end(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\nhashlib.sha256(b'x')\n")
    (proj / "node_modules").mkdir()
    (proj / "node_modules" / "x.js").write_text("crypto.createHash('md5')")
    out = tmp_path / "out"
    rc = cli.main([str(proj), "-o", str(out), "-q", "--fail-on", "high"])
    assert rc == 1
    data = json.loads((out / "cryptinv.json").read_text())
    assert not [f for f in data["findings"] if "node_modules" in f["location"]]
    cdx = json.loads((out / "cbom.cdx.json").read_text())
    assert cdx["specVersion"] == "1.6"
    assert any(c.get("cryptoProperties", {}).get("algorithmProperties", {}).get("primitive") == "hash"
               for c in cdx["components"])
    assert "Cryptographic Inventory Report" in (out / "cryptinv-report.md").read_text()
    assert (out / "cryptinv.csv").read_text().startswith("id,severity")

    # baseline suppresses everything already known
    rc = cli.main([str(proj), "-o", str(tmp_path / "out2"), "-q", "--fail-on", "high",
                   "--baseline", str(out / "cryptinv.json")])
    assert rc == 0


def test_cipher_suite_openssl_shorthand():
    a, comps = assess_cipher_suite("EECDH+AESGCM")
    assert comps == ["ECDH", "AES-GCM"]
    assert a.status == "acceptable" and a.quantum_safe is False
    _, comps = assess_cipher_suite("ECDHE-ECDSA-AES256-SHA384")
    assert "AES-256-CBC" in comps and "RSA-KEX" not in comps


def test_java_default_ecb():
    fs = source.scan_text("A.java", 'Cipher c = Cipher.getInstance("AES");\nCipher d = Cipher.getInstance("AES/GCM/NoPadding");')
    assert [f for f in fs if f.algorithm == "ECB" and f.line == 1 and f.severity == "high"]
    assert not [f for f in fs if f.algorithm == "ECB" and f.line == 2]
