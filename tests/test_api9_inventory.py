"""API9:2023 Improper Inventory Management: retired API versions, undocumented routes, and a spec that matches reality."""

from __future__ import annotations

import pytest

from secapi.findings import Finding, Severity
from secapi.targets import Target
from tests.conftest import Verdict

pytestmark = pytest.mark.owasp("API9")

RETIRED_PREFIXES = ["/v0", "/v1-beta", "/beta", "/api/v0", "/legacy", "/old"]


def test_retired_versions_are_gone(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "API9",
        "retired_versions",
        "Retired API versions still answer",
        Severity.HIGH,
        remediation="Remove old routers from the deployment; 404 or 410 every retired path.",
    )
    alive = []
    for prefix in RETIRED_PREFIXES:
        r = target.client.get(f"{prefix}/wallets", finding=finding, note=prefix)
        if r.status_code not in (404, 410):
            alive.append((prefix, r.status_code))
    verdict(finding, not alive, f"retired prefixes answering: {alive or 'none'}", alive=alive)


def test_every_served_route_is_in_the_openapi_document(target: Target, verdict: Verdict) -> None:
    """Routes exist in two places: the router table and the spec. Probing paths the spec doesn't list and getting
    anything but 404/405 means the inventory is out of date."""
    finding = Finding(
        "API9",
        "undocumented_routes",
        "Routes answer that the OpenAPI document does not list",
        Severity.MEDIUM,
        remediation="Generate the spec from the code and fail CI when a served route is missing or hidden from it.",
    )
    spec = target.client.get(target.openapi_path, finding=finding)
    assert spec.status_code == 200
    documented = set(spec.json()["paths"])
    probes = ["/v0/wallets", "/internal/metadata", "/debug/config", "/v1/crash", "/v1/admin/export", "/v1/internal/ledger", "/v2/wallets"]
    undocumented = []
    for path in probes:
        if path in documented:
            continue
        r = target.client.get(path, finding=finding, note=path)
        if r.status_code not in (404, 405):
            undocumented.append((path, r.status_code))
    verdict(
        finding,
        not undocumented,
        f"undocumented but answering: {undocumented or 'none'}",
        undocumented=undocumented,
        documented=len(documented),
    )


def test_spec_declares_security_for_protected_operations(target: Target, verdict: Verdict) -> None:
    """A spec with no security scheme cannot be used to test authentication automatically, and usually means nobody is."""
    finding = Finding(
        "API9",
        "spec_security_declared",
        "OpenAPI document declares no security requirements",
        Severity.LOW,
        remediation="Declare apiKey/http security schemes and apply them per operation so scanners can test auth.",
    )
    spec = target.client.get(target.openapi_path, finding=finding).json()
    schemes = spec.get("components", {}).get("securitySchemes", {})
    secured_ops = sum(1 for p in spec["paths"].values() for op in p.values() if isinstance(op, dict) and op.get("security"))
    verdict(
        finding,
        bool(schemes) and secured_ops > 0,
        f"{len(schemes)} security schemes, {secured_ops} secured operations",
        schemes=list(schemes),
        secured_ops=secured_ops,
    )
