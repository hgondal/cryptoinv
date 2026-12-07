import datetime as dt
from types import SimpleNamespace as NS

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from cryptinv import cli
from cryptinv.policy import RULES
from cryptinv.scanners.cloud import aws, azure, gcp

boto3 = pytest.importorskip("boto3")
moto = pytest.importorskip("moto")


def self_signed(key, cn, days=365):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .sign(key, hashes.SHA256()))


# ------------------------------------------------------------------ mapping tables
@pytest.mark.parametrize("spec,usage,expected", [
    ("SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT", ("AES", 256, "GCM")),
    ("RSA_3072", "SIGN_VERIFY", ("RSA", 3072, None)),
    ("ECC_NIST_P384", "SIGN_VERIFY", ("ECDSA", 384, None)),
    ("ECC_SECG_P256K1", "SIGN_VERIFY", ("ECDSA", 256, None)),
    ("ECC_NIST_P256", "KEY_AGREEMENT", ("ECDH", 256, None)),
    ("ECC_NIST_EDWARDS25519", "SIGN_VERIFY", ("ED25519", 256, None)),
    ("HMAC_256", "GENERATE_VERIFY_MAC", ("HMAC-SHA2", 256, None)),
    ("ML_DSA_65", "SIGN_VERIFY", ("ML-DSA", 65, None)),
    ("ML_KEM_768", "KEY_AGREEMENT", ("ML-KEM", 768, None)),
])
def test_aws_keyspec_mapping(spec, usage, expected):
    assert aws.map_kms_keyspec(spec, usage) == expected


@pytest.mark.parametrize("name,expected", [
    ("GOOGLE_SYMMETRIC_ENCRYPTION", ("AES", 256, "GCM")),
    ("AES_128_CBC", ("AES", 128, "CBC")),
    ("RSA_SIGN_PSS_2048_SHA256", ("RSA", 2048, None)),
    ("RSA_DECRYPT_OAEP_4096_SHA1", ("RSA", 4096, None)),
    ("EC_SIGN_SECP256K1_SHA256", ("ECDSA", 256, None)),
    ("HMAC_SHA1", ("HMAC-SHA1", None, None)),
    ("KEM_XWING", ("HYBRID-PQ-KEM", None, None)),
    ("PQ_SIGN_ML_DSA_87_EXTERNAL_MU", ("ML-DSA", 87, None)),
    ("PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256", ("SLH-DSA", None, None)),
])
def test_gcp_algorithm_mapping(name, expected):
    assert gcp.map_algorithm(name) == expected


def test_gcp_mapping_covers_sdk_enum():
    kms_v1 = pytest.importorskip("google.cloud.kms_v1")
    unmapped = [a.name for a in kms_v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm
                if a.value and gcp.map_algorithm(a.name)[0] not in RULES]
    assert unmapped == []


def test_aws_mapping_covers_sdk_enum():
    import botocore.session
    specs = botocore.session.get_session().get_service_model("kms").shape_for("KeySpec").enum
    assert [s for s in specs if aws.map_kms_keyspec(s)[0] not in RULES] == []


# ------------------------------------------------------------------ AWS (moto)
@pytest.fixture
def aws_env(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_DEFAULT_REGION": "us-east-1"}.items():
        monkeypatch.setenv(k, v)
    with moto.mock_aws():
        s = boto3.Session(region_name="us-east-1")
        kms = s.client("kms")
        rotated = kms.create_key(Description="rotated")["KeyMetadata"]["KeyId"]
        kms.enable_key_rotation(KeyId=rotated)
        kms.create_alias(AliasName="alias/app-data", TargetKeyId=rotated)
        kms.create_key(Description="not rotated")
        kms.create_key(KeySpec="RSA_2048", KeyUsage="SIGN_VERIFY")
        kms.create_key(KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY")

        acm = s.client("acm")
        k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        c = self_signed(k, "imported.example.com", days=10)
        cert_arn = acm.import_certificate(
            Certificate=c.public_bytes(serialization.Encoding.PEM),
            PrivateKey=k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))["CertificateArn"]

        ec2 = s.client("ec2")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        subnets = [ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.0.{i}.0/24", AvailabilityZone=f"us-east-1{z}")
                   ["Subnet"]["SubnetId"] for i, z in ((1, "a"), (2, "b"))]
        elb = s.client("elbv2")
        lb = elb.create_load_balancer(Name="web", Subnets=subnets)["LoadBalancers"][0]["LoadBalancerArn"]
        tg = elb.create_target_group(Name="tg", Protocol="HTTP", Port=80, VpcId=vpc)["TargetGroups"][0]["TargetGroupArn"]
        for port, pol in ((443, "ELBSecurityPolicy-2016-08"), (8443, "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09")):
            elb.create_listener(LoadBalancerArn=lb, Protocol="HTTPS", Port=port, SslPolicy=pol,
                                Certificates=[{"CertificateArn": cert_arn}],
                                DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}])
        yield s


def test_aws_scan(aws_env):
    fs = aws.scan(session=aws_env)
    assert not [f for f in fs if f.algorithm == "scan-error"], [f.evidence for f in fs if f.algorithm == "scan-error"]

    keys = [f for f in fs if f.details.get("service") == "kms"]
    assert len(keys) == 4
    aes = [f for f in keys if f.algorithm == "AES"]
    assert sorted(f.details["rotation_enabled"] for f in aes) == [False, True]
    assert [f for f in aes if f.details["aliases"] == ["alias/app-data"]][0].details["rotation_enabled"] is True
    assert [f for f in aes if f.details["rotation_enabled"] is False][0].severity == "low"
    rsa_k = [f for f in keys if f.algorithm == "RSA"][0]
    assert rsa_k.key_size == 2048 and rsa_k.quantum_safe is False and rsa_k.details["key_type"] == "private"

    cert = [f for f in fs if f.details.get("service") == "acm"][0]
    assert cert.asset_type == "certificate" and cert.severity == "medium"
    assert cert.details["acm_type"] == "IMPORTED" and "will NOT renew" in cert.recommendation

    elb = [f for f in fs if f.details.get("service") == "elbv2"]
    legacy = [f for f in elb if f.location.endswith(f.location) and f.details["ssl_policy"] == "ELBSecurityPolicy-2016-08"]
    assert {"TLSv1.0", "TLSv1.1"} <= {f.algorithm for f in legacy}
    assert [f for f in legacy if f.algorithm == "ECDH" and f.severity == "medium"]      # no PQ
    pq = [f for f in elb if f.details["ssl_policy"].endswith("PQ-2025-09")]
    assert [f for f in pq if f.algorithm == "HYBRID-PQ-KEM" and f.quantum_safe]
    assert "TLSv1.0" not in {f.algorithm for f in pq}


def test_aws_permission_errors_are_reported():
    class Denied:
        region_name = "eu-west-1"

        def client(self, svc, region_name=None):
            raise RuntimeError(f"AccessDenied for {svc}")
    fs = aws.scan(session=Denied())
    assert {f.algorithm for f in fs} == {"scan-error"} and len(fs) == 3
    assert all("AccessDenied" in f.evidence for f in fs)


# ------------------------------------------------------------------ Azure (fake SDK)
class FakeKeyClient:
    def __init__(self, keys, rotation):
        self.keys, self.rotation = keys, rotation

    def list_properties_of_keys(self):
        return [k.properties for k in self.keys]

    def get_key(self, name):
        return next(k for k in self.keys if k.properties.name == name)

    def get_key_rotation_policy(self, name):
        if name not in self.rotation:
            raise PermissionError("Forbidden")
        return NS(lifetime_actions=[NS(action=NS(value=a)) for a in self.rotation[name]])


class FakeCertClient:
    def __init__(self, certs):
        self.certs = certs

    def list_properties_of_certificates(self):
        return [NS(name=n) for n in self.certs]

    def get_certificate(self, name):
        return NS(id=f"https://v.vault.azure.net/certificates/{name}/1", cer=self.certs[name],
                  policy=NS(issuer_name="Self", exportable=True, key_type=NS(value="RSA")))


def az_key(name, kty, n=None, crv=None, managed=False):
    props = NS(name=name, managed=managed, enabled=True, expires_on=None, exportable=False)
    return NS(id=f"https://v.vault.azure.net/keys/{name}/1", key_type=NS(value=kty),
              key=NS(n=n, crv=NS(value=crv) if crv else None), properties=props)


def test_azure_scan():
    keys = [az_key("rsa-hsm", "RSA-HSM", n=b"\x01" * 256), az_key("ec-sw", "EC", crv="P-384"),
            az_key("cert-backing", "RSA", n=b"\x01" * 256, managed=True), az_key("noperm", "RSA", n=b"\x01" * 128)]
    k = ec.generate_private_key(ec.SECP256R1())
    certs = {"web": self_signed(k, "web.example.com").public_bytes(serialization.Encoding.DER)}
    fs = azure.scan(["v"], client_factory=lambda url: (FakeKeyClient(keys, {"rsa-hsm": ["Rotate"], "ec-sw": ["Notify"]}),
                                                       FakeCertClient(certs)))
    by = {f.details.get("key_name") or f.details.get("cert_name"): f for f in fs}
    assert "cert-backing" not in by
    assert by["rsa-hsm"].algorithm == "RSA" and by["rsa-hsm"].key_size == 2048
    assert by["rsa-hsm"].details["protection"] == "HSM" and by["rsa-hsm"].details["rotation_enabled"] is True
    assert by["ec-sw"].key_size == 384 and by["ec-sw"].details["rotation_enabled"] is False
    assert "Software-protected" in by["ec-sw"].recommendation
    assert by["noperm"].key_size == 1024 and by["noperm"].status == "broken"
    assert by["noperm"].details["rotation_enabled"].startswith("unknown")
    assert by["web"].asset_type == "certificate" and by["web"].key_size == 256
    assert azure.vault_url("v") == "https://v.vault.azure.net/"


# ------------------------------------------------------------------ GCP (fake SDK)
class FakeGcp:
    def __init__(self, keys):
        self.keys = keys

    def list_locations(self, request):
        return [NS(location_id="global"), NS(location_id="europe-west1")]

    def list_key_rings(self, request):
        return [NS(name=f"{request['parent']}/keyRings/r1")] if request["parent"].endswith("global") else []

    def list_crypto_keys(self, request):
        return [NS(name=f"{request['parent']}/cryptoKeys/{n}", purpose=NS(name=p),
                   version_template=NS(algorithm=NS(name=a), protection_level=NS(name=prot)),
                   primary=NS(name="v1", state=NS(name="ENABLED")),
                   rotation_period=dt.timedelta(days=rot) if rot else None)
                for n, p, a, prot, rot in self.keys]


def test_gcp_scan():
    client = FakeGcp([("data", "ENCRYPT_DECRYPT", "GOOGLE_SYMMETRIC_ENCRYPTION", "HSM", 90),
                      ("legacy", "ENCRYPT_DECRYPT", "GOOGLE_SYMMETRIC_ENCRYPTION", "SOFTWARE", None),
                      ("signer", "ASYMMETRIC_SIGN", "RSA_SIGN_PKCS1_2048_SHA256", "HSM", None),
                      ("pq", "ASYMMETRIC_SIGN", "PQ_SIGN_ML_DSA_65", "HSM", None)])
    fs = gcp.scan(["proj"], client=client)
    by = {f.location.rsplit("/", 1)[-1]: f for f in fs}
    assert by["data"].details["rotation_period_days"] == 90 and by["data"].severity == "info"
    assert by["legacy"].details["rotation_enabled"] is False and "Software protection" in by["legacy"].recommendation
    assert by["signer"].quantum_safe is False and "rotation_enabled" not in by["signer"].details
    assert by["pq"].algorithm == "ML-DSA" and by["pq"].quantum_safe is True


# ------------------------------------------------------------------ CLI + reports
def test_cli_aws_reports(aws_env, tmp_path, monkeypatch):
    real = aws.scan
    monkeypatch.setattr(aws, "scan", lambda *a, **k: real(session=aws_env))
    rc = cli.main(["--aws", "-o", str(tmp_path), "-q"])
    assert rc == 0
    md = (tmp_path / "cryptinv-report.md").read_text()
    assert "## Cloud keys" in md and "`alias/app-data`" in md and "**no**" in md
    import json
    cdx = json.loads((tmp_path / "cbom.cdx.json").read_text())
    types = {c["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"] for c in cdx["components"]
             if c.get("cryptoProperties", {}).get("assetType") == "related-crypto-material"}
    assert {"secret-key", "private-key"} <= types


def test_cli_requires_some_target():
    with pytest.raises(SystemExit):
        cli.main([])
