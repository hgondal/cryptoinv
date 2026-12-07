from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, asdict
from typing import Any

from .policy import assess, Assessment


@dataclass
class Finding:
    scanner: str                 # source | certificate | key | tls | config
    asset_type: str              # algorithm | certificate | related-crypto-material | protocol | library
    algorithm: str               # canonical algorithm / asset name
    location: str                # file path or host:port
    line: int | None = None
    key_size: int | None = None
    mode: str | None = None
    evidence: str = ""
    confidence: str = "high"     # high | medium | low
    primitive: str = ""
    status: str = ""
    severity: str = ""
    quantum_safe: bool | None = None
    recommendation: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def apply(self, a: Assessment) -> "Finding":
        self.primitive, self.status, self.severity = a.primitive, a.status, a.severity
        self.quantum_safe, self.recommendation = a.quantum_safe, a.recommendation
        return self

    def assess(self) -> "Finding":
        return self.apply(assess(self.algorithm, self.key_size, self.mode))

    @property
    def id(self) -> str:
        raw = f"{self.scanner}|{self.algorithm}|{self.key_size}|{self.mode}|{self.location}|{self.line}|{self.evidence}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    @property
    def asset_key(self) -> str:
        """Groups identical cryptographic assets across occurrences."""
        name = self.algorithm
        if self.key_size:
            name += f"-{self.key_size}"
        if self.mode:
            name += f"-{self.mode}"
        return name

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["id"] = self.id
        return d
