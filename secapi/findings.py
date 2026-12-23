"""Every check records a Finding: what was tested, against which target, what was observed, with the evidence.
The JSON files become the report; the assertion that follows is derived from the target's posture."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

OUT_DIR = Path("out/findings")

CATEGORIES = {
    "API1": "Broken Object Level Authorization",
    "API2": "Broken Authentication",
    "API3": "Broken Object Property Level Authorization",
    "API4": "Unrestricted Resource Consumption",
    "API5": "Broken Function Level Authorization",
    "API6": "Unrestricted Access to Sensitive Business Flows",
    "API7": "Server Side Request Forgery",
    "API8": "Security Misconfiguration",
    "API9": "Improper Inventory Management",
    "API10": "Unsafe Consumption of APIs",
    "INJ": "Injection",
    "FUZZ": "Schema conformance and robustness",
}


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Outcome(StrEnum):
    PASS = "pass"  # noqa: S105  (an outcome, not a password)
    FINDING = "finding"  # the weakness is present
    NOT_APPLICABLE = "not_applicable"


SECRET_PATTERNS = [
    re.compile(p) for p in (r"sk_test_[A-Za-z0-9_-]+", r"whsec_[A-Za-z0-9_-]+", r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
]


def redact(value: Any) -> Any:
    """Evidence goes into a published report; credentials in it are replaced before they are written."""
    if isinstance(value, str):
        for pattern in SECRET_PATTERNS:
            value = pattern.sub(lambda m: m.group(0)[:10] + "…redacted", value)
        return value
    if isinstance(value, dict):
        return {
            k: ("…redacted" if k.lower() in {"x-api-key", "x-admin-key", "authorization", "api_key", "secret"} else redact(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


@dataclass
class Exchange:
    """One request/response pair kept as evidence."""

    method: str
    url: str
    status: int
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: Any = None
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: Any = None
    note: str = ""


@dataclass
class Finding:
    category: str
    check: str
    title: str
    severity: Severity
    target: str = ""
    outcome: Outcome = Outcome.PASS
    summary: str = ""
    remediation: str = ""
    evidence: list[Exchange] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)

    def observed(self, control_holds: bool, summary: str, **data: Any) -> Finding:
        self.outcome = Outcome.PASS if control_holds else Outcome.FINDING
        self.summary = summary
        self.data.update(data)
        return self

    def write(self) -> Path:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        path = OUT_DIR / f"{self.target}__{self.check}.json"
        payload = asdict(self)
        payload["category_name"] = CATEGORIES.get(self.category, self.category)
        path.write_text(json.dumps(redact(payload), indent=2, default=str))
        return path


def load_all(directory: Path = OUT_DIR) -> list[dict[str, Any]]:
    if not directory.exists():
        return []
    return [json.loads(p.read_text()) for p in sorted(directory.glob("*.json"))]
