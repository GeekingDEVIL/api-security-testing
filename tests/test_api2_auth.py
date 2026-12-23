"""API2:2023 Broken Authentication: missing, wrong, forged and brute-forced credentials; credentials in URLs."""

from __future__ import annotations

import base64
import json
import time

import pytest

from secapi.findings import Exchange, Finding, Severity
from secapi.targets import Target, VulnTarget
from tests.conftest import Verdict

pytestmark = pytest.mark.owasp("API2")


def test_missing_credentials_rejected(target: Target, verdict: Verdict) -> None:
    """Every merchant-scoped endpoint, not only the obvious one: 'receipt' style reads are where auth gets forgotten."""
    finding = Finding("API2", "auth_missing", "Protected endpoint served without credentials", Severity.CRITICAL)
    alice = target.new_principal("alice")
    served = []
    for path in (
        target.me_path,
        target.wallets_path,
        f"{target.wallets_path}/{target.wallet_id(alice)}",
        f"/v1/payouts/{target.payout_id(alice)}",
    ):
        r = target.client.get(path, finding=finding, note=path)
        if r.status_code != 401:
            served.append((path, r.status_code))
    verdict(finding, not served, f"served without credentials: {served or 'none'}", served=served)


def test_wrong_credentials_rejected_uniformly(target: Target, verdict: Verdict) -> None:
    """A wrong key and an unknown key must get the same answer; a different message confirms which part was right."""
    finding = Finding(
        "API2",
        "auth_uniform_errors",
        "Authentication errors reveal which part of the credential was wrong",
        Severity.MEDIUM,
        remediation="One generic 401 message for every authentication failure.",
    )
    if isinstance(target, VulnTarget):
        a = target.client.post("/v1/auth/token", json={"email": "nobody@example.com", "api_key": "x"}, finding=finding)
        alice = target.new_principal("alice")
        b = target.client.post(
            "/v1/auth/token", json={"email": f"sec-alice-{alice.name.split()[-1]}@example.com", "api_key": "x"}, finding=finding
        )
        same = a.status_code == b.status_code == 401 and a.json().get("detail") == b.json().get("detail")
        verdict(finding, same, f"'{a.json().get('detail')}' vs '{b.json().get('detail')}'")
        return
    a = target.client.get(target.me_path, headers={"X-API-Key": "sk_test_" + "a" * 43}, finding=finding, note="well-formed unknown key")
    b = target.client.get(target.me_path, headers={"X-API-Key": "garbage"}, finding=finding, note="malformed key")
    same = a.status_code == b.status_code == 401 and a.json()["error"]["message"] == b.json()["error"]["message"]
    verdict(finding, same, f"{a.status_code}/{b.status_code}: '{a.json()['error']['message']}' vs '{b.json()['error']['message']}'")


def test_credentials_not_accepted_in_query_string(target: Target, verdict: Verdict) -> None:
    """Credentials in URLs end up in access logs, browser history and Referer headers."""
    finding = Finding(
        "API2",
        "auth_in_query",
        "Credentials accepted from the query string",
        Severity.HIGH,
        remediation="Accept credentials only from the Authorization or a custom header.",
    )
    alice = target.new_principal("alice")
    secret = alice.extra.get("token", alice.api_key)
    param = "token" if isinstance(target, VulnTarget) else "api_key"
    r = target.client.get(target.me_path, params={param: secret}, finding=finding)
    verdict(finding, r.status_code == 401, f"HTTP {r.status_code} with the credential only in ?{param}=", status=r.status_code)


def test_token_forgery(target: Target, verdict: Verdict) -> None:
    """JWT targets: 'alg: none' and a guessed HS256 secret must both be rejected. API-key targets: a key derived from
    public data (the merchant's email) must not work."""
    finding = Finding(
        "API2",
        "auth_forgery",
        "Credentials can be forged",
        Severity.CRITICAL,
        remediation="Pin the algorithm server-side, use a random 256-bit secret or asymmetric keys, verify exp.",
    )
    alice = target.new_principal("alice")
    if isinstance(target, VulnTarget):
        header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
        payload = base64.urlsafe_b64encode(json.dumps({"sub": alice.id, "role": "admin"}).encode()).decode().rstrip("=")
        none_token = f"{header}.{payload}."
        r1 = target.client.get(target.me_path, headers={"Authorization": f"Bearer {none_token}"}, finding=finding, note="alg=none")
        import jwt

        guessed = jwt.encode({"sub": alice.id, "role": "admin", "iat": int(time.time())}, "secret", algorithm="HS256")
        r2 = target.client.get(
            target.me_path, headers={"Authorization": f"Bearer {guessed}"}, finding=finding, note="HS256 signed with 'secret'"
        )
        verdict(
            finding, r1.status_code == 401 and r2.status_code == 401, f"alg=none -> {r1.status_code}, guessed secret -> {r2.status_code}"
        )
        return
    email = f"sec-alice-{alice.name.split()[-1]}@example.com"
    derived = "vk_" + base64.urlsafe_b64encode(email.encode()).decode().rstrip("=")
    r = target.client.get(target.me_path, headers={"X-API-Key": derived}, finding=finding, note="key derived from the merchant's email")
    verdict(finding, r.status_code == 401, f"derived key -> HTTP {r.status_code}", status=r.status_code)


@pytest.mark.exhausts_auth_budget
def test_brute_force_is_throttled(target: Target, verdict: Verdict) -> None:
    """After a burst of wrong credentials from one address the API must stop answering 401 and start answering 429."""
    finding = Finding(
        "API2",
        "auth_brute_force",
        "Unlimited authentication attempts",
        Severity.HIGH,
        remediation="Throttle failed authentications per client address and per account; add delays or lockouts.",
    )
    statuses: list[int] = []
    for i in range(300):
        if isinstance(target, VulnTarget):
            r = target.client.post("/v1/auth/token", json={"email": "victim@example.com", "api_key": f"guess-{i}"})
        else:
            r = target.client.get(target.me_path, headers={"X-API-Key": f"sk_test_guess{i:040d}"})
        statuses.append(r.status_code)
        if r.status_code == 429:
            finding.evidence.append(
                Exchange(r.request.method, str(r.request.url), 429, response_body=r.text[:300], note=f"throttled after {i + 1} attempts")
            )
            break
    throttled = 429 in statuses
    verdict(finding, throttled, f"{len(statuses)} attempts, statuses seen: {sorted(set(statuses))}", attempts=len(statuses))
