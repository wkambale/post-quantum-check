from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_SENSITIVE_KEY_NAMES = frozenset(
    {
        "privatekey",
        "private_key",
        "secret",
        "secretkey",
        "secret_key",
        "passphrase",
        "password",
        "token",
        "apikey",
        "api_key",
    }
)
_KEY_NORM_RE = re.compile(r"[_-]+")


class Profile(StrEnum):
    """Supported post-quantum migration policy profiles."""

    HYBRID = "hybrid"
    CNSA2 = "cnsa2"


class Severity(StrEnum):
    """Normalized finding severity with deterministic ordering."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER[self]

    def meets_threshold(self, threshold: Severity) -> bool:
        return self.rank >= threshold.rank


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class CheckStatus(StrEnum):
    """Execution outcome of a single post-quantum readiness check."""

    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"
    SKIP = "skip"


class Urgency(StrEnum):
    """Prioritization category separating HNDL confidentiality from signing timelines."""

    HNDL_IMMEDIATE = "hndl_immediate"
    TRANSITION_SOON = "transition_soon"
    HYGIENE = "hygiene"
    COMPLIANT = "compliant"


def redact_sensitive_text(text: str) -> str:
    """Strip any accidental PEM private key blocks from diagnostic text."""
    return _PRIVATE_KEY_BLOCK_RE.sub("<redacted-private-key>", text)


def redact_metadata(data: dict[str, Any], *, depth: int = 0) -> dict[str, Any]:
    """Return a copy of metadata with secret-bearing keys and PEM blocks redacted."""
    if depth > 5:
        return {}
    out: dict[str, Any] = {}
    for key, value in data.items():
        norm = _KEY_NORM_RE.sub("", str(key)).lower()
        if norm in _SENSITIVE_KEY_NAMES:
            out[str(key)] = "<redacted>"
        elif isinstance(value, str):
            out[str(key)] = redact_sensitive_text(value)
        elif isinstance(value, dict):
            out[str(key)] = redact_metadata(value, depth=depth + 1)
        elif isinstance(value, list):
            out[str(key)] = [
                redact_sensitive_text(item) if isinstance(item, str) else item
                for item in value[:50]
            ]
        else:
            out[str(key)] = value
    return out


@dataclass(frozen=True)
class Finding:
    """Single structured post-quantum audit finding."""

    id: str
    title: str
    category: str
    severity: Severity
    status: CheckStatus
    urgency: Urgency
    target: str
    message: str
    remediation: str
    location: str | None = None
    algorithm: str | None = None
    reference: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "message", redact_sensitive_text(self.message))
        object.__setattr__(self, "remediation", redact_sensitive_text(self.remediation))
        object.__setattr__(self, "metadata", redact_metadata(dict(self.metadata)))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity.value,
            "status": self.status.value,
            "urgency": self.urgency.value,
            "target": self.target,
            "location": self.location,
            "algorithm": self.algorithm,
            "message": self.message,
            "remediation": self.remediation,
            "reference": self.reference,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class CryptoAsset:
    """Single Cryptographic Bill of Materials (CBOM) asset discovered during an audit."""

    name: str
    asset_type: str
    primitive: str
    location: str
    quantum_safe: bool
    hybrid: bool = False
    recommended_replacement: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", redact_sensitive_text(self.name))
        object.__setattr__(self, "location", redact_sensitive_text(self.location))
        if self.recommended_replacement is not None:
            object.__setattr__(
                self,
                "recommended_replacement",
                redact_sensitive_text(self.recommended_replacement),
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "asset_type": self.asset_type,
            "primitive": self.primitive,
            "location": self.location,
            "quantum_safe": self.quantum_safe,
            "hybrid": self.hybrid,
            "recommended_replacement": self.recommended_replacement,
        }


@dataclass
class AuditReport:
    """Aggregated, deterministic result of one or more post-quantum-check auditors."""

    tool_version: str
    profile: Profile
    findings: list[Finding] = field(default_factory=list)
    assets: list[CryptoAsset] = field(default_factory=list)
    generated_at: str = field(
        default_factory=lambda: datetime.now(UTC)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )

    def readiness_score(self) -> int:
        """Compute a bounded 0-100 readiness score from findings."""
        if not self.findings:
            return 100
        penalty = 0
        seen_keys: set[tuple[str, ...]] = set()
        for item in self.findings:
            if item.status == CheckStatus.PASS or item.status == CheckStatus.SKIP:
                continue
            if item.category in ("codebase", "dependency"):
                key: tuple[str, ...] = (item.category, item.id, item.severity.value)
            else:
                key = (item.category, item.id, item.target, item.severity.value)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            if item.severity == Severity.CRITICAL:
                penalty += 25
            elif item.severity == Severity.HIGH:
                penalty += 15
            elif item.severity == Severity.MEDIUM:
                penalty += 8
            elif item.severity == Severity.LOW:
                penalty += 3
        return max(0, 100 - penalty)

    def summary(self) -> dict[str, Any]:
        by_severity = {sev.value: 0 for sev in Severity}
        by_status = {st.value: 0 for st in CheckStatus}
        for item in self.findings:
            by_severity[item.severity.value] += 1
            by_status[item.status.value] += 1
        return {
            "readiness_score": self.readiness_score(),
            "total_findings": len(self.findings),
            "total_assets": len(self.assets),
            "by_severity": by_severity,
            "by_status": by_status,
        }

    def has_failures(self, fail_on: Severity) -> bool:
        """Return True if any non-passing finding meets or exceeds ``fail_on``."""
        return any(
            item.status in (CheckStatus.FAIL, CheckStatus.WARN)
            and item.severity.meets_threshold(fail_on)
            for item in self.findings
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "post-quantum-check",
            "tool_version": self.tool_version,
            "profile": self.profile.value,
            "generated_at": self.generated_at,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
            "assets": [a.to_dict() for a in self.assets],
        }
