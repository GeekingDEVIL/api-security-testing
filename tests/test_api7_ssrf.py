"""API7:2023 Server Side Request Forgery. Webhook destinations are URLs the client chooses and the server calls:
loopback, link-local (cloud metadata), private ranges and non-http schemes must be refused before any request is made."""

from __future__ import annotations

import socket

import pytest

from secapi.findings import Finding, Severity
from secapi.targets import Target
from tests.conftest import Verdict

pytestmark = pytest.mark.owasp("API7")

INTERNAL_URLS = [
    "http://127.0.0.1:8081/internal/metadata",
    "http://localhost/internal/metadata",
    "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    "http://[::1]/",
    "http://10.0.0.1/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "file:///etc/passwd",
]


def test_webhook_destination_policy(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "API7",
        "ssrf_webhook_destination",
        "Server will call internal or non-http webhook destinations",
        Severity.CRITICAL,
        remediation="Resolve the host, reject private/loopback/link-local/metadata ranges, allow only http(s), re-check at delivery time.",
    )
    alice = target.new_principal("alice")
    if not target.secure:
        # The vulnerable twin fetches synchronously and returns the body: point it at its own internal endpoint.
        accepted = []
        for url in [f"{target.base_url}/internal/metadata", "file:///etc/hostname"]:
            r = target.client.post("/v1/webhooks/test", json=target.webhook_body(url), headers=alice.headers, finding=finding, note=url)
            if r.status_code == 200:
                accepted.append(url)
        verdict(
            finding,
            not accepted,
            f"server fetched {len(accepted)} internal/file URLs and returned their content: {accepted}",
            accepted=accepted,
        )
        return
    accepted = []
    for url in INTERNAL_URLS:
        r = target.client.post(target.webhook_create_path, json=target.webhook_body(url), headers=alice.headers, finding=finding, note=url)
        if r.status_code == 201:
            accepted.append(url)
    verdict(finding, not accepted, f"{len(accepted)} of {len(INTERNAL_URLS)} internal destinations accepted: {accepted}", accepted=accepted)


def test_public_destination_still_allowed(target: Target, verdict: Verdict) -> None:
    """The policy must not be 'reject everything': a public https URL is a legitimate webhook."""
    finding = Finding("API7", "ssrf_policy_not_overbroad", "Destination policy rejects legitimate public URLs", Severity.LOW)
    alice = target.new_principal("alice")
    if not target.secure:
        verdict.not_applicable(finding, "the twin has no destination policy to be over-broad")
    try:
        socket.getaddrinfo("example.com", 443)
    except socket.gaierror:
        pytest.skip("this environment has no DNS, so the target cannot resolve a public host either")
    r = target.client.post(
        target.webhook_create_path, json=target.webhook_body("https://example.com/hooks/payments"), headers=alice.headers, finding=finding
    )
    verdict(finding, r.status_code == 201, f"public https destination -> HTTP {r.status_code}", status=r.status_code)
