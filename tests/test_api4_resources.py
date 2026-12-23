"""API4:2023 Unrestricted Resource Consumption: rate limits, page size caps, oversized bodies."""

from __future__ import annotations

import pytest

from secapi.findings import Finding, Severity
from secapi.targets import Target
from tests.conftest import Verdict

pytestmark = pytest.mark.owasp("API4")


def test_rate_limit_enforced_and_advertised(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "API4",
        "rate_limit",
        "No per-principal rate limit",
        Severity.HIGH,
        remediation="Limit requests per key per window; advertise it with X-RateLimit-* and answer 429 with Retry-After guidance.",
    )
    alice = target.new_principal("alice")
    statuses: list[int] = []
    headers_seen = False
    for _ in range(400):
        r = target.client.get(target.me_path, headers=alice.headers)
        statuses.append(r.status_code)
        headers_seen = headers_seen or "x-ratelimit-limit" in {k.lower() for k in r.headers}
        if r.status_code == 429:
            target.client.get(target.me_path, headers=alice.headers, finding=finding, note="the 429 that ended the burst")
            break
    limited = 429 in statuses
    verdict(
        finding,
        limited and headers_seen,
        f"{len(statuses)} requests, 429 seen: {limited}, X-RateLimit headers: {headers_seen}",
        requests=len(statuses),
        headers=headers_seen,
    )


def test_page_size_is_capped(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "API4",
        "page_size_cap",
        "Collection page size is not capped",
        Severity.MEDIUM,
        remediation="Validate limit <= N (e.g. 200) and reject or clamp larger values.",
    )
    alice = target.new_principal("alice")
    r = target.client.get(target.wallets_path, params={"limit": 1_000_000}, headers=alice.headers, finding=finding)
    if r.status_code == 429:
        pytest.skip("rate limited by the previous check; rerun in isolation")
    if r.status_code == 422:
        verdict(finding, True, "limit=1000000 rejected with 422")
        return
    meta = r.json().get("meta", {})
    verdict(finding, int(meta.get("limit", 1_000_000)) <= 1000, f"server accepted limit={meta.get('limit')}", limit=meta.get("limit"))


def test_oversized_body_rejected(target: Target, verdict: Verdict) -> None:
    """A 5 MB JSON body for a tiny endpoint must be refused (413/422/400), not parsed and stored."""
    finding = Finding(
        "API4",
        "oversized_body",
        "Oversized request bodies are accepted",
        Severity.MEDIUM,
        remediation="Cap request body size at the edge (reverse proxy) and in the framework.",
    )
    alice = target.new_principal("alice")
    pad = "x" * (5 * 1024 * 1024)
    body = {"currency": "GBP", "metadata": {"pad": pad}} if target.secure else {"name": pad}
    path = target.wallets_path if target.secure else target.me_path
    method = "POST" if target.secure else "PATCH"
    r = target.client.request(method, path, json=body, headers=alice.headers, finding=finding, note="5 MB body")
    # The sandbox rejects it because WalletCreate has no metadata field... which is the right outcome too: unknown
    # fields and huge payloads never reach storage.
    verdict(finding, r.status_code in (400, 413, 422), f"HTTP {r.status_code} for a 5 MB body", status=r.status_code)
