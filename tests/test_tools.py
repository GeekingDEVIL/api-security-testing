"""The reporting tools are part of the deliverable: they must build from recorded findings and redact secrets."""

from __future__ import annotations

import json
from pathlib import Path

from secapi.findings import OUT_DIR, Exchange, Finding, Severity, redact
from tools.report import render


def test_redaction_removes_keys_and_tokens() -> None:
    payload = {
        "x-api-key": "sk_test_abcdefghijklmnopqrstuvwxyz0123456789ABCDEF",
        "note": "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig and key sk_test_abcdefghijklmnopqrstuvwxyz012345 inside",
        "nested": [{"secret": "whsec_abc"}],
    }
    out = redact(payload)
    assert out["x-api-key"] == "…redacted"
    assert "sk_test_abcdefghijklmnopqrstuvwxyz012345" not in out["note"]
    assert "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig" not in out["note"]
    assert out["nested"][0]["secret"] == "…redacted"  # noqa: S105


def test_finding_round_trip_and_report(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr("secapi.findings.OUT_DIR", tmp_path)
    finding = Finding("API1", "demo", "Demo check", Severity.HIGH, target="sandbox", remediation="Do the thing.")
    finding.evidence.append(Exchange("GET", "http://t/v1/x", 404, request_headers={"X-API-Key": "sk_test_" + "a" * 40}))
    finding.observed(True, "held")
    path = finding.write()
    data = json.loads(path.read_text())
    assert data["outcome"] == "pass" and data["category_name"] == "Broken Object Level Authorization"
    assert data["evidence"][0]["request_headers"]["X-API-Key"] == "…redacted"
    twin = Finding("API1", "demo", "Demo check", Severity.HIGH, target="vulnapi").observed(False, "leaked")
    twin.write()
    page = render([data, json.loads(twin.write().read_text())])
    assert "<html" in page and "Demo check" in page and "control holds" in page and "finding" in page
    assert "sk_test_" + "a" * 40 not in page
    assert OUT_DIR  # the module constant still exists for the real run
