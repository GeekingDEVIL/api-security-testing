"""API3:2023 Broken Object Property Level Authorization: excessive data exposure on reads, mass assignment on writes."""

from __future__ import annotations

import pytest

from secapi.findings import Finding, Severity
from secapi.targets import Target, VulnTarget
from tests.conftest import Verdict

pytestmark = pytest.mark.owasp("API3")

SENSITIVE_KEYS = {"api_key", "api_key_hash", "password", "password_hash", "secret", "internal_notes", "role", "is_admin"}


def test_profile_does_not_expose_internal_properties(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "API3",
        "excessive_exposure_me",
        "Profile response exposes internal or secret properties",
        Severity.HIGH,
        remediation="Serialize through an explicit response model; never return ORM rows.",
    )
    alice = target.new_principal("alice")
    r = target.client.get(target.me_path, headers=alice.headers, finding=finding)
    assert r.status_code == 200
    leaked = sorted(SENSITIVE_KEYS & set(r.json()["data"].keys()))
    verdict(finding, not leaked, f"leaked properties: {leaked or 'none'}", leaked=leaked)


def test_mass_assignment_of_privileged_properties(target: Target, verdict: Verdict) -> None:
    """Sending role/balance/merchant_id in a write must be ignored or rejected, never applied."""
    finding = Finding(
        "API3",
        "mass_assignment",
        "Privileged properties can be set by the client",
        Severity.CRITICAL,
        remediation="Bind request bodies to an allow-list schema with extra fields forbidden or ignored.",
    )
    alice = target.new_principal("alice")
    if isinstance(target, VulnTarget):
        r = target.client.patch(
            target.me_path, json={"name": "Alice", "role": "admin", "balance": 1_000_000}, headers=alice.headers, finding=finding
        )
        after = target.client.get(target.me_path, headers=alice.headers, finding=finding).json()["data"]
        balance = target.wallet_balance(alice)
        applied = after.get("role") == "admin" or balance == "1000000.0"
        verdict(finding, not applied, f"role now '{after.get('role')}', balance {balance}", role=after.get("role"), balance=balance)
        return
    # The sandbox has no profile write; the equivalent is a wallet create with privileged extras.
    r = target.client.post(
        target.wallets_path,
        json={"currency": "EUR", "available_balance": "999999", "merchant_id": "mch_000000000000000000000000", "id": "wal_attacker"},
        headers=alice.headers,
        finding=finding,
    )
    assert r.status_code in (201, 409, 422), r.text
    if r.status_code == 201:
        data = r.json()["data"]
        applied = (
            data["available_balance"] not in ("0", "0.0") or data["id"] == "wal_attacker" or data.get("merchant_id", alice.id) != alice.id
        )
        verdict(finding, not applied, f"created wallet balance={data['available_balance']} id={data['id']}")
    else:
        verdict(finding, True, f"privileged extras rejected with HTTP {r.status_code}", status=r.status_code)


def test_collection_filter_cannot_be_overridden_by_the_client(target: Target, verdict: Verdict) -> None:
    """The scope filter must come from the credential, never from a query parameter the client can set."""
    finding = Finding(
        "API3",
        "list_scope",
        "Collection scope can be chosen by the client",
        Severity.CRITICAL,
        remediation="Derive the principal filter from the credential; ignore or reject merchant_id/owner parameters.",
    )
    alice, mallory = target.new_principal("alice"), target.new_principal("mallory")
    alice_wallet, mallory_wallet = target.wallet_id(alice), target.wallet_id(mallory)
    r = target.client.get(
        target.wallets_path,
        params={"merchant_id": alice.id, "owner": alice.id},
        headers=mallory.headers,
        finding=finding,
        note="mallory asks for alice's scope",
    )
    assert r.status_code == 200, r.text
    ids = [str(w["id"]) for w in r.json()["data"]]
    verdict(
        finding,
        alice_wallet not in ids and mallory_wallet in ids,
        f"mallory's list contains alice's wallet: {alice_wallet in ids}; her own: {mallory_wallet in ids}",
        ids=ids,
    )
