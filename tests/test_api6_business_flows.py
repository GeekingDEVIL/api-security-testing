"""API6:2023 Unrestricted Access to Sensitive Business Flows. For a payments API the sensitive flow is the payout:
replaying it must not move money twice, and the amount must be validated as money, not as a number."""

from __future__ import annotations

from decimal import Decimal

import pytest

from secapi.findings import Finding, Severity
from secapi.targets import Target
from tests.conftest import Verdict

pytestmark = pytest.mark.owasp("API6")


def _dec(value: str) -> Decimal:
    return Decimal(str(value))


def test_payout_replay_does_not_double_spend(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "API6",
        "payout_replay",
        "Replaying a payout request moves money twice",
        Severity.CRITICAL,
        remediation="Require an Idempotency-Key on money-moving POSTs and return the stored response on replay.",
    )
    alice = target.new_principal("alice")
    before = _dec(target.wallet_balance(alice))
    path, body = target.payout_request(alice, "10")
    headers = {**alice.headers, "Idempotency-Key": "replay-attack-key"}
    first = target.client.post(path, json=body, headers=headers, finding=finding, note="original")
    second = target.client.post(path, json=body, headers=headers, finding=finding, note="exact replay (same key, same body)")
    after = _dec(target.wallet_balance(alice))
    spent = before - after
    debited_once = spent <= Decimal("10") * Decimal("1.01")  # one payout plus at most a 1% fee
    verdict(
        finding,
        first.status_code == 201 and second.status_code in (200, 201, 409) and debited_once,
        f"balance {before} -> {after} (spent {spent}) after two identical requests; replay answered {second.status_code}",
        spent=str(spent),
        replay_status=second.status_code,
    )


def test_payout_requires_idempotency_key(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "API6",
        "payout_idempotency_required",
        "Money-moving request accepted without an idempotency key",
        Severity.HIGH,
        remediation="Reject POST /payouts without Idempotency-Key (400/422) so retried clients cannot double-pay.",
    )
    alice = target.new_principal("alice")
    path, body = target.payout_request(alice, "1")
    r = target.client.post(path, json=body, headers=alice.headers, finding=finding, note="no Idempotency-Key header")
    verdict(finding, r.status_code in (400, 422), f"HTTP {r.status_code} without the header", status=r.status_code)


def test_negative_and_zero_amounts_rejected(target: Target, verdict: Verdict) -> None:
    """A negative payout is a deposit the merchant granted themselves."""
    finding = Finding(
        "API6",
        "negative_amount",
        "Negative or zero payout amounts accepted",
        Severity.CRITICAL,
        remediation="Validate amount > 0 as a decimal with bounded scale; never accept floats for money.",
    )
    alice = target.new_principal("alice")
    before = _dec(target.wallet_balance(alice))
    results = {}
    for amount in ("-50", "0"):
        path, body = target.payout_request(alice, amount)
        r = target.client.post(
            path, json=body, headers={**alice.headers, "Idempotency-Key": f"neg-{amount}"}, finding=finding, note=f"amount {amount}"
        )
        results[amount] = r.status_code
    after = _dec(target.wallet_balance(alice))
    verdict(
        finding,
        all(s == 422 for s in results.values()) and after <= before,
        f"statuses {results}; balance {before} -> {after}",
        statuses=results,
        before=str(before),
        after=str(after),
    )


def test_overdraft_rejected(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "API6",
        "overdraft",
        "Payout larger than the balance accepted",
        Severity.CRITICAL,
        remediation="Check and reserve funds atomically in the same transaction as the payout insert.",
    )
    alice = target.new_principal("alice")
    before = _dec(target.wallet_balance(alice))
    path, body = target.payout_request(alice, str(before * 10))
    r = target.client.post(path, json=body, headers={**alice.headers, "Idempotency-Key": "overdraft"}, finding=finding)
    after = _dec(target.wallet_balance(alice))
    verdict(
        finding,
        r.status_code == 422 and after >= Decimal("0") and after == before,
        f"HTTP {r.status_code}; balance {before} -> {after}",
        status=r.status_code,
        before=str(before),
        after=str(after),
    )
