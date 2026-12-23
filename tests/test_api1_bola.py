"""API1:2023 Broken Object Level Authorization. Merchant B must not read, change or act on merchant A's objects, however
it refers to them: by id, by enumerating ids, or through a nested action."""

from __future__ import annotations

import re

import pytest

from secapi.findings import Finding, Severity
from secapi.targets import Target
from tests.conftest import Verdict

pytestmark = pytest.mark.owasp("API1")


def test_cross_merchant_wallet_read(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "API1",
        "bola_wallet_read",
        "Wallet readable by another merchant",
        Severity.CRITICAL,
        remediation="Scope every lookup by the authenticated principal; return 404 (not 403) so ids are not confirmed.",
    )
    alice, mallory = target.new_principal("alice"), target.new_principal("mallory")
    wallet = target.wallet_id(alice)
    own = target.client.get(f"{target.wallets_path}/{wallet}", headers=alice.headers, finding=finding, note="owner reads own wallet")
    assert own.status_code == 200
    r = target.client.get(f"{target.wallets_path}/{wallet}", headers=mallory.headers, finding=finding, note="other merchant reads it")
    verdict(
        finding, r.status_code in (403, 404), f"other merchant got HTTP {r.status_code} for a wallet it does not own", status=r.status_code
    )


def test_cross_merchant_payout_read(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "API1",
        "bola_payout_read",
        "Payout readable by another merchant",
        Severity.CRITICAL,
        remediation="Filter by merchant_id in the query, not after the fetch.",
    )
    alice, mallory = target.new_principal("alice"), target.new_principal("mallory")
    payout = target.payout_id(alice)
    r = target.client.get(f"/v1/payouts/{payout}", headers=mallory.headers, finding=finding)
    verdict(
        finding, r.status_code in (403, 404), f"other merchant got HTTP {r.status_code} for a payout it does not own", status=r.status_code
    )


def test_cross_merchant_payout_from_foreign_wallet(target: Target, verdict: Verdict) -> None:
    """The nested variant: creating a payout that names someone else's wallet must fail before any money moves."""
    finding = Finding(
        "API1",
        "bola_payout_foreign_wallet",
        "Payout can spend another merchant's wallet",
        Severity.CRITICAL,
        remediation="Resolve the wallet through the caller's merchant; a foreign wallet id is 'not found'.",
    )
    alice, mallory = target.new_principal("alice"), target.new_principal("mallory")
    before = target.wallet_balance(alice)
    path, body = target.payout_request(alice, "5")  # a valid payout *for alice's wallet*...
    r = target.client.post(
        path,
        json=body,
        headers={**mallory.headers, "Idempotency-Key": "bola-foreign-wallet"},
        finding=finding,
        note="...sent with mallory's credentials",
    )
    after = target.wallet_balance(alice)
    verdict(
        finding,
        r.status_code in (403, 404, 422) and before == after,
        f"HTTP {r.status_code}; alice's balance {before} -> {after}",
        status=r.status_code,
        before=before,
        after=after,
    )


def test_identifiers_are_not_guessable(target: Target, verdict: Verdict) -> None:
    """Sequential ids make every BOLA bug exploitable at scale; random prefixed ids make enumeration impractical."""
    finding = Finding(
        "API1",
        "guessable_ids",
        "Object identifiers are sequential or guessable",
        Severity.MEDIUM,
        remediation="Use random identifiers (>= 96 bits) and never rely on them for authorization.",
    )
    alice = target.new_principal("alice")
    ids = [target.wallet_id(alice), target.payout_id(alice), alice.id]
    random_enough = all(re.match(r"^[a-z]+_[0-9a-f]{24}$", i) for i in ids)
    numeric = all(i.isdigit() for i in ids)
    verdict(finding, random_enough and not numeric, f"identifiers look like {ids}", ids=ids)
