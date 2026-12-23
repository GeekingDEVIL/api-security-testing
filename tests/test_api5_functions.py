"""API5:2023 Broken Function Level Authorization: merchant credentials must not reach admin functions, and HTTP verb
tampering must not bypass the check."""

from __future__ import annotations

import pytest

from secapi.findings import Finding, Severity
from secapi.targets import Target
from tests.conftest import Verdict

pytestmark = pytest.mark.owasp("API5")


def test_merchant_cannot_call_admin_functions(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "API5",
        "admin_with_merchant_creds",
        "Admin functions reachable with merchant credentials",
        Severity.CRITICAL,
        remediation="Separate admin authentication (distinct key or role claim verified server-side) on every admin route.",
    )
    alice = target.new_principal("alice")
    listed = target.client.get(target.admin_list_path, headers=alice.headers, finding=finding, note="merchant lists all merchants")
    created = target.client.post(
        target.admin_list_path,
        json={"name": "Rogue Merchant", "email": "rogue@example.com"},
        headers=alice.headers,
        finding=finding,
        note="merchant provisions a merchant",
    )
    verdict(
        finding,
        listed.status_code in (401, 403) and created.status_code in (401, 403),
        f"list -> {listed.status_code}, create -> {created.status_code}",
        list_status=listed.status_code,
        create_status=created.status_code,
    )


def test_admin_functions_need_credentials_at_all(target: Target, verdict: Verdict) -> None:
    finding = Finding("API5", "admin_anonymous", "Admin functions reachable anonymously", Severity.CRITICAL)
    r = target.client.get(target.admin_list_path, finding=finding)
    verdict(finding, r.status_code == 401, f"anonymous admin list -> HTTP {r.status_code}", status=r.status_code)


def test_destructive_admin_action_blocked_for_merchant(target: Target, verdict: Verdict) -> None:
    finding = Finding("API5", "admin_destructive", "Destructive admin action available to a merchant", Severity.CRITICAL)
    alice, bob = target.new_principal("alice"), target.new_principal("bob")
    if target.secure:
        r = target.client.post(
            f"{target.admin_list_path}/{bob.id}/rotate-key", headers=alice.headers, finding=finding, note="rotate another merchant's key"
        )
        still_works = target.client.get(target.me_path, headers=bob.headers).status_code == 200
        verdict(finding, r.status_code in (401, 403) and still_works, f"HTTP {r.status_code}; victim key still valid: {still_works}")
        return
    r = target.client.delete(f"{target.admin_list_path}/{bob.id}", headers=alice.headers, finding=finding, note="delete another merchant")
    still_exists = target.client.get(target.me_path, headers=bob.headers).json()["data"].get("email") is not None
    verdict(finding, r.status_code in (401, 403) and still_exists, f"HTTP {r.status_code}; victim still exists: {still_exists}")
