"""API8:2023 Security Misconfiguration: verbose errors, CORS, hardening headers, debug endpoints, server banners."""

from __future__ import annotations

import re

import pytest

from secapi.findings import Finding, Severity
from secapi.targets import Target
from tests.conftest import Verdict

pytestmark = pytest.mark.owasp("API8")

STACK_TRACE = re.compile(r"Traceback \(most recent call last\)|File \"/.+\.py\", line \d+|at [\w.$]+\([\w.]+:\d+\)")


def test_server_errors_do_not_leak_internals(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "API8",
        "verbose_errors",
        "Server errors leak stack traces, paths or secrets",
        Severity.HIGH,
        remediation="Return a generic error body with a request id; log the detail server-side.",
    )
    alice = target.new_principal("alice")
    if target.secure:
        r = target.client.get(
            target.me_path, headers={**alice.headers, "X-Sandbox-Scenario": "server_error"}, finding=finding, note="forced 500"
        )
    else:
        r = target.client.get("/v1/crash", headers=alice.headers, finding=finding)
    body = r.text
    leaks = bool(STACK_TRACE.search(body)) or "secret=" in body or "/home/" in body or "/tmp/" in body
    is_json = r.headers.get("content-type", "").startswith("application/json")
    verdict(
        finding,
        r.status_code == 500 and not leaks and is_json,
        f"500 body is {'JSON' if is_json else r.headers.get('content-type')}, leaks internals: {leaks}",
        leaks=leaks,
        content_type=r.headers.get("content-type"),
    )


def test_validation_errors_are_structured_not_verbose(target: Target, verdict: Verdict) -> None:
    finding = Finding("API8", "validation_errors", "Malformed input produces an unstructured or verbose error", Severity.LOW)
    alice = target.new_principal("alice")
    method, path = ("POST", target.wallets_path) if target.secure else ("PATCH", target.me_path)
    r = target.client.request(
        method,
        path,
        content=b"{not json",
        headers={**alice.headers, "Content-Type": "application/json"},
        finding=finding,
        note="malformed JSON body",
    )
    structured = (
        r.status_code in (400, 422) and r.headers.get("content-type", "").startswith("application/json") and not STACK_TRACE.search(r.text)
    )
    verdict(finding, structured, f"HTTP {r.status_code}, content-type {r.headers.get('content-type')}", status=r.status_code)


def test_cors_policy(target: Target, verdict: Verdict) -> None:
    """Allow-Origin * together with Allow-Credentials true lets any site make credentialed calls from a victim's browser."""
    finding = Finding(
        "API8",
        "cors_credentials_wildcard",
        "CORS allows credentials from any origin",
        Severity.HIGH,
        remediation="Never combine a wildcard or reflected origin with Access-Control-Allow-Credentials: true; allow-list origins.",
    )
    r = target.client.request(
        "OPTIONS",
        target.me_path,
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization,x-api-key",
        },
        finding=finding,
    )
    origin = r.headers.get("access-control-allow-origin")
    creds = r.headers.get("access-control-allow-credentials", "").lower() == "true"
    bad = creds and origin in ("*", "https://evil.example")
    verdict(finding, not bad, f"Allow-Origin={origin!r} Allow-Credentials={creds}", allow_origin=origin, allow_credentials=creds)


def test_hardening_headers(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "API8",
        "hardening_headers",
        "Responses lack security headers",
        Severity.MEDIUM,
        remediation="Send Cache-Control: no-store, X-Content-Type-Options: nosniff, X-Frame-Options: DENY and a strict CSP.",
    )
    alice = target.new_principal("alice")
    r = target.client.get(target.me_path, headers=alice.headers, finding=finding)
    headers = {k.lower(): v for k, v in r.headers.items()}
    missing = [h for h in ("cache-control", "x-content-type-options", "x-frame-options", "content-security-policy") if h not in headers]
    weak = []
    if "no-store" not in headers.get("cache-control", ""):
        weak.append("cache-control without no-store")
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        weak.append("x-content-type-options not nosniff")
    verdict(finding, not missing and not weak, f"missing {missing}, weak {weak}", missing=missing, weak=weak)


def test_no_debug_endpoints(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "API8",
        "debug_endpoints",
        "Debug or configuration endpoints exposed",
        Severity.CRITICAL,
        remediation="Remove debug routes from production builds; gate operational endpoints behind admin auth.",
    )
    exposed = []
    for path in ("/debug/config", "/debug", "/config", "/env", "/actuator/env", "/.env", "/admin/config", "/metrics"):
        r = target.client.get(path, finding=finding, note=path)
        if r.status_code == 200 and ("secret" in r.text.lower() or "token" in r.text.lower() or "password" in r.text.lower()):
            exposed.append(path)
    verdict(finding, not exposed, f"exposed: {exposed or 'none'}", exposed=exposed)


def test_server_banner(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "API8",
        "server_banner",
        "Server header reveals the software and version",
        Severity.INFO,
        remediation="Run uvicorn with --no-server-header or strip Server at the reverse proxy.",
    )
    r = target.client.get("/health", finding=finding)
    banner = r.headers.get("server", "")
    powered = r.headers.get("x-powered-by")
    verdict(
        finding,
        not re.search(r"\d", banner) and not powered,
        f"Server: {banner!r}, X-Powered-By: {powered!r}",
        server=banner,
        powered_by=powered,
    )
