from __future__ import annotations

from ...model import Finding
from ...policy import worse_severity

ROTATION_REC = ("Automatic rotation is not enabled for this customer-managed key; enable it "
                "(e.g. yearly) to limit the data protected by a single key version.")


class MissingSDK(RuntimeError):
    pass


def require(module: str, extra: str):
    try:
        return __import__(module, fromlist=["_"])
    except ImportError as e:
        raise MissingSDK(f"{module} is not installed: pip install 'cryptinv[{extra}]'") from e


def key_finding(provider: str, service: str, resource: str, algorithm: str,
                key_size: int | None = None, mode: str | None = None, *,
                key_type: str = "private", evidence: str = "", details: dict | None = None) -> Finding:
    """A key held in a cloud KMS / vault. key_type: private | secret | public."""
    f = Finding("cloud", "related-crypto-material", algorithm, resource, None, key_size, mode,
                evidence=evidence or f"{provider} {service} key").assess()
    f.details = {"provider": provider, "service": service, "key_type": key_type,
                 "encrypted": True, **(details or {})}
    return f


def flag_rotation(f: Finding) -> Finding:
    f.severity = worse_severity(f.severity, "low")
    f.recommendation = (ROTATION_REC + " " + f.recommendation).strip()
    f.details["rotation_enabled"] = False
    return f


def error_finding(provider: str, scope: str, exc: Exception) -> Finding:
    """Records a coverage gap (permissions, disabled API...) so the inventory is honest about it."""
    msg = f"{type(exc).__name__}: {exc}"
    return Finding("cloud", "related-crypto-material", "scan-error", f"{provider}:{scope}",
                   evidence=msg[:300], confidence="low", primitive="unknown", status="unknown",
                   severity="info", details={"provider": provider, "error": msg[:1000]},
                   recommendation="Not inventoried: grant read-only access (see README) and rescan.")
