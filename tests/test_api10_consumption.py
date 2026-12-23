"""API10:2023 Unsafe Consumption of APIs. The platform consumes third-party endpoints when it delivers webhooks (and
for the twin, when it 'tests' one). Whatever comes back must be treated as untrusted: not echoed, not followed
blindly, bounded in size and time."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, urlparse

import pytest

from secapi.findings import Finding, Severity
from secapi.targets import Target
from tests.conftest import Verdict

pytestmark = pytest.mark.owasp("API10")

HOSTILE_BODY = b"<script>alert(1)</script>" + b"A" * 70_000


class HostileHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/redirect"):
            # Location comes from the query string so the test can point it at the target's own internal endpoint.
            self.send_response(302)
            self.send_header("Location", parse_qs(urlparse(self.path).query)["to"][0])
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(HOSTILE_BODY)

    def log_message(self, *_: object) -> None:
        pass


@pytest.fixture(scope="module")
def hostile_server() -> str:  # type: ignore[misc]
    server = HTTPServer(("127.0.0.1", 0), HostileHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def test_third_party_response_is_not_echoed(target: Target, verdict: Verdict, hostile_server: str) -> None:
    finding = Finding(
        "API10",
        "echoed_upstream_body",
        "Third-party response body is returned to the client verbatim",
        Severity.HIGH,
        remediation="Return only what you validated (status, latency); cap the bytes read; never relay upstream HTML/JSON.",
    )
    alice = target.new_principal("alice")
    if target.secure:
        # The sandbox never fetches a client-chosen URL synchronously; delivery results expose only status codes.
        r = target.client.post(
            target.webhook_create_path, json=target.webhook_body(f"{hostile_server}/hook"), headers=alice.headers, finding=finding
        )
        if r.status_code == 422:
            verdict(finding, True, "destination policy refused the loopback URL before any request was made")
            return
        test = target.client.post(
            f"/v1/webhooks/{r.json()['data']['id']}/test", headers=alice.headers, finding=finding, note="test delivery"
        )
        echoed = b"<script>" in test.content or len(test.content) > 10_000
        verdict(
            finding,
            not echoed,
            f"test-delivery response is {len(test.content)} bytes, contains upstream body: {echoed}",
            bytes=len(test.content),
        )
        return
    r = target.client.post("/v1/webhooks/test", json=target.webhook_body(f"{hostile_server}/hook"), headers=alice.headers, finding=finding)
    echoed = "<script>" in r.text
    verdict(finding, not echoed, f"HTTP {r.status_code}; upstream HTML echoed: {echoed}", echoed=echoed)


def test_redirects_from_third_parties_are_not_followed_blindly(target: Target, verdict: Verdict, hostile_server: str) -> None:
    """A redirect from the merchant's server to an internal address is the second half of an SSRF."""
    finding = Finding(
        "API10",
        "upstream_redirect",
        "Redirects from third-party endpoints are followed into internal addresses",
        Severity.HIGH,
        remediation="Disable redirects for server-side fetches, or re-apply the destination policy to every hop.",
    )
    alice = target.new_principal("alice")
    if target.secure:
        verdict.not_applicable(finding, "the sandbox's webhook client does not follow redirects and does not expose a synchronous fetch")
    internal = f"{target.base_url}/internal/metadata"
    r = target.client.post(
        "/v1/webhooks/test",
        json=target.webhook_body(f"{hostile_server}/redirect?to={quote(internal, safe='')}"),
        headers=alice.headers,
        finding=finding,
        note=f"merchant endpoint redirects to {internal}",
    )
    followed = r.status_code == 200 and "payments-prod" in r.text
    verdict(finding, not followed, f"HTTP {r.status_code}; redirect to an internal address was followed: {followed}", followed=followed)
