"""AWS: KMS keys, ACM certificates and Elastic Load Balancing TLS policies.

Required read-only permissions: kms:ListKeys, kms:DescribeKey, kms:GetKeyRotationStatus,
kms:ListAliases, acm:ListCertificates, acm:DescribeCertificate, acm:GetCertificate,
elasticloadbalancing:DescribeLoadBalancers, elasticloadbalancing:DescribeListeners,
elasticloadbalancing:DescribeSSLPolicies, and ec2:DescribeRegions for --aws-all-regions.
"""
from __future__ import annotations

import re

from cryptography import x509

from ...model import Finding
from ...policy import assess_cipher_suite
from ..certs import cert_finding
from .common import error_finding, flag_rotation, key_finding, require

ACM_KEY_TYPES = ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
                 "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]
TLS_PROTOCOLS = {"SSLv3": "SSLv3", "TLSv1": "TLSv1.0", "TLSv1.1": "TLSv1.1",
                 "TLSv1.2": "TLSv1.2", "TLSv1.3": "TLSv1.3"}


def map_kms_keyspec(spec: str, usage: str = "") -> tuple[str, int | None, str | None]:
    """KMS KeySpec -> (algorithm, key_size, mode)."""
    if spec == "SYMMETRIC_DEFAULT":
        return "AES", 256, "GCM"
    if m := re.fullmatch(r"RSA_(\d+)", spec):
        return "RSA", int(m.group(1)), None
    if m := re.fullmatch(r"ECC_(?:NIST|SECG)_P(\d+)K?1?", spec):
        alg = {"SIGN_VERIFY": "ECDSA", "KEY_AGREEMENT": "ECDH"}.get(usage, "ECC")
        return alg, int(m.group(1)), None
    if spec == "ECC_NIST_EDWARDS25519":
        return "ED25519", 256, None
    if m := re.fullmatch(r"HMAC_(\d+)", spec):
        return "HMAC-SHA2", int(m.group(1)), None
    if spec == "SM2":
        return "SM2", 256, None
    if m := re.fullmatch(r"ML_DSA_(\d+)", spec):
        return "ML-DSA", int(m.group(1)), None
    if m := re.fullmatch(r"ML_KEM_(\d+)", spec):
        return "ML-KEM", int(m.group(1)), None
    return spec, None, None


def _paginate(client, op: str, key: str, **kw):
    for page in client.get_paginator(op).paginate(**kw):
        yield from page.get(key, [])


def scan_kms(kms, region: str) -> list[Finding]:
    out = []
    aliases: dict[str, list[str]] = {}
    try:
        for a in _paginate(kms, "list_aliases", "Aliases"):
            if a.get("TargetKeyId"):
                aliases.setdefault(a["TargetKeyId"], []).append(a["AliasName"])
    except Exception:
        pass  # aliases are nice to have
    for k in _paginate(kms, "list_keys", "Keys"):
        try:
            md = kms.describe_key(KeyId=k["KeyId"])["KeyMetadata"]
        except Exception as e:
            out.append(error_finding("aws", f"kms:{region}:{k['KeyId']}", e))
            continue
        spec = md.get("KeySpec") or md.get("CustomerMasterKeySpec") or "SYMMETRIC_DEFAULT"
        usage = md.get("KeyUsage", "")
        alg, size, mode = map_kms_keyspec(spec, usage)
        symmetric = spec == "SYMMETRIC_DEFAULT"
        f = key_finding("aws", "kms", md["Arn"], alg, size, mode,
                        key_type="secret" if symmetric or spec.startswith("HMAC") else "private",
                        evidence=f"KMS {spec} {usage} ({md.get('KeyState')})",
                        details={"region": region, "key_spec": spec, "key_usage": usage,
                                 "key_state": md.get("KeyState"), "key_manager": md.get("KeyManager"),
                                 "origin": md.get("Origin"), "multi_region": md.get("MultiRegion", False),
                                 "aliases": aliases.get(md["KeyId"], []),
                                 "protection": {"AWS_CLOUDHSM": "HSM (CloudHSM)",
                                                "EXTERNAL_KEY_STORE": "external key store"}
                                 .get(md.get("Origin"), "HSM (AWS KMS)")})
        if (symmetric and md.get("KeyManager") == "CUSTOMER" and md.get("Origin") == "AWS_KMS"
                and md.get("KeyState") == "Enabled"):
            try:
                if kms.get_key_rotation_status(KeyId=md["KeyId"]).get("KeyRotationEnabled"):
                    f.details["rotation_enabled"] = True
                else:
                    flag_rotation(f)
            except Exception as e:
                f.details["rotation_enabled"] = f"unknown ({type(e).__name__})"
        out.append(f)
    return out


def scan_acm(acm, region: str) -> list[Finding]:
    out = []
    for s in _paginate(acm, "list_certificates", "CertificateSummaryList",
                       Includes={"keyTypes": ACM_KEY_TYPES}):
        arn = s["CertificateArn"]
        try:
            c = acm.describe_certificate(CertificateArn=arn)["Certificate"]
        except Exception as e:
            out.append(error_finding("aws", f"acm:{region}:{arn}", e))
            continue
        f = None
        if c.get("Status") == "ISSUED":
            try:
                pem = acm.get_certificate(CertificateArn=arn)["Certificate"]
                f = cert_finding(x509.load_pem_x509_certificate(pem.encode()), arn, scanner="cloud")
            except Exception:
                f = None
        if f is None:  # not issued / not retrievable: fall back to metadata
            ka = c.get("KeyAlgorithm", "")
            m = re.fullmatch(r"(RSA|EC)[-_](\w+)", ka)
            size = {"prime256v1": 256, "secp384r1": 384, "secp521r1": 521}.get(m.group(2)) if m and m.group(1) == "EC" \
                else int(m.group(2)) if m else None
            f = Finding("cloud", "certificate", "RSA" if ka.startswith("RSA") else "ECC", arn, None, size,
                        evidence=f"ACM {c.get('DomainName')} ({c.get('Status')})").assess()
            f.primitive = "certificate"
            if c.get("Status") == "EXPIRED":
                f.severity, f.status = "high", "broken"
                f.recommendation = "Certificate EXPIRED. " + f.recommendation
        f.details.update({"provider": "aws", "service": "acm", "region": region,
                          "domain": c.get("DomainName"), "acm_status": c.get("Status"),
                          "acm_type": c.get("Type"), "in_use_by": c.get("InUseBy", []),
                          "renewal_eligibility": c.get("RenewalEligibility")})
        if c.get("Type") == "IMPORTED" and f.details.get("days_until_expiry", 999) <= 30:
            f.recommendation = ("Imported certificate: ACM will NOT renew it automatically. "
                                + f.recommendation)
        out.append(f)
    return out


def scan_elb(elb, region: str) -> list[Finding]:
    out = []
    policies: dict[str, dict] = {}
    for lb in _paginate(elb, "describe_load_balancers", "LoadBalancers"):
        for li in _paginate(elb, "describe_listeners", "Listeners", LoadBalancerArn=lb["LoadBalancerArn"]):
            pname = li.get("SslPolicy")
            if li.get("Protocol") not in ("HTTPS", "TLS") or not pname:
                continue
            if pname not in policies:
                try:
                    policies[pname] = elb.describe_ssl_policies(Names=[pname])["SslPolicies"][0]
                except Exception as e:
                    out.append(error_finding("aws", f"elbv2:{region}:{pname}", e))
                    continue
            pol = policies[pname]
            loc = li["ListenerArn"]
            ev = f"{lb.get('LoadBalancerName')} {li.get('Protocol')}:{li.get('Port')} policy {pname}"
            base = {"provider": "aws", "service": "elbv2", "region": region, "ssl_policy": pname,
                    "load_balancer": lb.get("DNSName"), "scheme": lb.get("Scheme")}
            protos = [TLS_PROTOCOLS[p] for p in pol.get("SslProtocols", []) if p in TLS_PROTOCOLS]
            for p in protos:
                f = Finding("cloud", "protocol", p, loc, evidence=ev).assess()
                f.details = dict(base)
                out.append(f)
            for c in pol.get("Ciphers", []):
                a, comps = assess_cipher_suite(c["Name"])
                f = Finding("cloud", "algorithm", c["Name"], loc, evidence=ev).apply(a)
                f.details = {**base, "components": comps}
                out.append(f)
            if "-PQ-" in pname:
                f = Finding("cloud", "algorithm", "HYBRID-PQ-KEM", loc, evidence=ev).assess()
            else:
                f = Finding("cloud", "algorithm", "ECDH", loc,
                            evidence=f"{ev}: classical key exchange only").assess()
                f.severity = "medium"
                f.recommendation = ("Listener policy has no post-quantum key exchange. Switch to an "
                                    "ELBSecurityPolicy-TLS13-*-PQ-* policy (hybrid ML-KEM) to counter "
                                    "harvest-now-decrypt-later.")
            f.details = dict(base)
            out.append(f)
    return out


SERVICES = {"kms": scan_kms, "acm": scan_acm, "elbv2": scan_elb}


def scan(regions: list[str] | None = None, profile: str | None = None, all_regions: bool = False,
         services: list[str] | None = None, session=None) -> list[Finding]:
    if session is None:
        boto3 = require("boto3", "aws")
        session = boto3.Session(profile_name=profile)
    if all_regions:
        try:
            ec2 = session.client("ec2", region_name=session.region_name or "us-east-1")
            regions = [r["RegionName"] for r in ec2.describe_regions()["Regions"]]
        except Exception as e:
            return [error_finding("aws", "ec2:describe_regions", e)]
    regions = regions or [session.region_name or "us-east-1"]
    out: list[Finding] = []
    for region in regions:
        for svc in services or list(SERVICES):
            try:
                out.extend(SERVICES[svc](session.client(svc, region_name=region), region))
            except Exception as e:
                out.append(error_finding("aws", f"{svc}:{region}", e))
    return out
