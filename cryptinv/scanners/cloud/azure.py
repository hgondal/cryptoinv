"""Azure Key Vault / Managed HSM: keys and certificates.

Required: an identity usable by DefaultAzureCredential (az login, managed identity,
env vars) with the "Key Vault Reader" plus "Key Vault Crypto/Certificates User" roles,
or the list/get key and certificate access policies.
"""
from __future__ import annotations

from cryptography import x509

from ...model import Finding
from ..certs import cert_finding
from .common import error_finding, flag_rotation, key_finding, require

CURVE_BITS = {"P-256": 256, "P-256K": 256, "P-384": 384, "P-521": 521}


def vault_url(name_or_url: str) -> str:
    if name_or_url.startswith("https://"):
        return name_or_url.rstrip("/") + "/"
    return f"https://{name_or_url}.vault.azure.net/"


def map_key(kty: str, n: bytes | None = None, crv: str | None = None,
            size: int | None = None) -> tuple[str, int | None, str | None]:
    base = (kty or "").upper().replace("-HSM", "")
    if base == "RSA":
        return "RSA", (len(n) * 8 if n else size), None
    if base == "EC":
        return "ECC", CURVE_BITS.get(crv or "", size), None
    if base == "OCT":
        return "AES", size, None
    return kty or "unknown", size, None


def _value(x):
    return getattr(x, "value", x)


def scan_vault(url: str, key_client, cert_client) -> list[Finding]:
    out: list[Finding] = []
    try:
        props = list(key_client.list_properties_of_keys())
    except Exception as e:
        return [error_finding("azure", f"keyvault:{url}", e)]
    for p in props:
        if getattr(p, "managed", False):
            continue  # keys backing certificates are reported via the certificate
        try:
            k = key_client.get_key(p.name)
        except Exception as e:
            out.append(error_finding("azure", f"keyvault:{url}keys/{p.name}", e))
            continue
        kty = _value(k.key_type)
        jwk = k.key
        alg, size, mode = map_key(kty, getattr(jwk, "n", None), _value(getattr(jwk, "crv", None)),
                                  getattr(k.properties, "key_size", None) if hasattr(k, "properties") else None)
        hsm = str(kty).upper().endswith("-HSM")
        f = key_finding("azure", "keyvault", k.id, alg, size, mode,
                        key_type="secret" if alg == "AES" else "private",
                        evidence=f"Key Vault {kty} key '{p.name}'",
                        details={"vault": url, "key_name": p.name, "kty": kty,
                                 "enabled": getattr(p, "enabled", None),
                                 "expires_on": str(p.expires_on) if getattr(p, "expires_on", None) else None,
                                 "protection": "HSM" if hsm else "software",
                                 "exportable": getattr(p, "exportable", None)})
        if not hsm:
            f.recommendation = ("Software-protected key; use an -HSM key type (Premium vault / Managed HSM) "
                                "for high-value keys. " + f.recommendation).strip()
        try:
            pol = key_client.get_key_rotation_policy(p.name)
            actions = [str(_value(a.action)).lower() for a in (pol.lifetime_actions or [])]
            if "rotate" in actions:
                f.details["rotation_enabled"] = True
            else:
                flag_rotation(f)
        except Exception as e:
            f.details["rotation_enabled"] = f"unknown ({type(e).__name__})"
        out.append(f)

    if cert_client is None:
        return out
    try:
        cprops = list(cert_client.list_properties_of_certificates())
    except Exception as e:
        out.append(error_finding("azure", f"keyvault-certs:{url}", e))
        return out
    for cp in cprops:
        try:
            c = cert_client.get_certificate(cp.name)
            f = cert_finding(x509.load_der_x509_certificate(bytes(c.cer)), c.id, scanner="cloud")
        except Exception as e:
            out.append(error_finding("azure", f"keyvault:{url}certificates/{cp.name}", e))
            continue
        pol = getattr(c, "policy", None)
        f.details.update({"provider": "azure", "service": "keyvault", "vault": url, "cert_name": cp.name,
                          "issuer_name": getattr(pol, "issuer_name", None),
                          "exportable_key": getattr(pol, "exportable", None),
                          "key_type": str(_value(getattr(pol, "key_type", None)))})
        out.append(f)
    return out


def scan(vaults: list[str], credential=None, client_factory=None) -> list[Finding]:
    """client_factory(url) -> (KeyClient, CertificateClient); injectable for tests."""
    if client_factory is None:
        identity = require("azure.identity", "azure")
        keys = require("azure.keyvault.keys", "azure")
        certs = require("azure.keyvault.certificates", "azure")
        credential = credential or identity.DefaultAzureCredential()

        def client_factory(url):
            return keys.KeyClient(url, credential), certs.CertificateClient(url, credential)
    out: list[Finding] = []
    for v in vaults:
        url = vault_url(v)
        try:
            kc, cc = client_factory(url)
            out.extend(scan_vault(url, kc, cc))
        except Exception as e:
            out.append(error_finding("azure", f"keyvault:{url}", e))
    return out
