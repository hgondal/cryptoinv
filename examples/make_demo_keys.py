"""Regenerate the throwaway demo certificates and keys in examples/demo/certs.

Private keys are not committed; run this before scanning the demo:
    python examples/make_demo_keys.py && cryptinv examples/demo -o examples/demo-output
"""
import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

OUT = Path(__file__).parent / "demo" / "certs"
NOW = dt.datetime.now(dt.timezone.utc)
CA_KEY = ec.generate_private_key(ec.SECP384R1())


def cert(key, cn, start_days, end_days):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Demo Internal CA")])
    return (x509.CertificateBuilder().subject_name(name).issuer_name(issuer)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW + dt.timedelta(days=start_days))
            .not_valid_after(NOW + dt.timedelta(days=end_days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .sign(CA_KEY, hashes.SHA256()))


def pem(c):
    return c.public_bytes(serialization.Encoding.PEM)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    web = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (OUT / "web.crt").write_bytes(pem(cert(web, "www.demo.internal", -300, 20)))      # expiring soon
    (OUT / "web.key").write_bytes(web.private_bytes(                                  # unencrypted key
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    vpn = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    (OUT / "legacy-vpn.crt").write_bytes(pem(cert(vpn, "vpn.demo.internal", -900, -12)))  # expired, RSA-1024
    api = ec.generate_private_key(ec.SECP256R1())
    (OUT / "api.crt").write_bytes(pem(cert(api, "api.demo.internal", -10, 355)))
    (OUT / "api.key").write_bytes(api.private_bytes(                                  # encrypted key
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"demo")))
    print(f"wrote demo certificates and keys to {OUT}")


if __name__ == "__main__":
    main()
