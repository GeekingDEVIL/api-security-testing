"""Injection through query parameters and bodies: SQL, NoSQL-ish operators, path traversal and header injection.
A well-built API answers each with the same shape it gives any other bad input, and never with a database error."""

from __future__ import annotations

import httpx
import pytest

from secapi.findings import Finding, Severity
from secapi.targets import Target
from tests.conftest import Verdict

pytestmark = pytest.mark.owasp("INJ")

SQLI = [
    "' OR '1'='1",
    "'; DROP TABLE transactions; --",
    '" OR 1=1 --',
    "1 UNION SELECT api_key FROM merchants --",
    "%' OR merchant_id > 0 --",
]
DB_ERRORS = ("syntax error", "sqlite3", "psycopg", "OperationalError", 'near "', "unrecognized token", "SELECT ", "pg_")


def test_sql_injection_in_search_filters(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "INJ",
        "sqli_search",
        "Search filter is vulnerable to SQL injection",
        Severity.CRITICAL,
        remediation="Parameterize every query; never interpolate user input into SQL.",
    )
    alice, bob = target.new_principal("alice"), target.new_principal("bob")
    target.wallet_id(bob)  # bob has a ledger entry alice must never see
    param = "search" if not target.secure else "type"
    leaked_or_errored = []
    for payload in SQLI:
        r = target.client.get(target.transactions_path, params={param: payload}, headers=alice.headers, finding=finding, note=payload)
        text = r.text
        if r.status_code >= 500 or any(marker in text for marker in DB_ERRORS):
            leaked_or_errored.append((payload, r.status_code, "db error"))
        elif r.status_code == 200:
            rows = r.json().get("data", [])
            if any(str(row.get("merchant_id")) != alice.id for row in rows):
                leaked_or_errored.append((payload, 200, f"{len(rows)} rows incl. other merchants"))
    verdict(
        finding,
        not leaked_or_errored,
        f"{len(leaked_or_errored)} payloads caused a DB error or data leak: {leaked_or_errored}",
        hits=leaked_or_errored,
    )


def test_path_traversal_and_special_ids(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "INJ",
        "path_ids",
        "Hostile identifiers are not handled as 'not found'",
        Severity.MEDIUM,
        remediation="Treat path parameters as opaque ids; validate format, answer 404/422, never 500.",
    )
    alice = target.new_principal("alice")
    bad: list[tuple[str, int | str]] = []
    for ident in ["..%2F..%2Fetc%2Fpasswd", "%00", "' OR 1=1 --", "wal_" + "f" * 24, "-1", "9" * 30, "${jndi:ldap://x}", "{{7*7}}"]:
        try:
            r = target.client.get(f"{target.wallets_path}/{ident}", headers=alice.headers, finding=finding, note=ident)
        except httpx.HTTPError as exc:
            bad.append((ident, f"connection error: {type(exc).__name__}"))
            continue
        evaluated = ident == "{{7*7}}" and "{{7*7}}" not in r.text and "49" in r.text
        if r.status_code not in (404, 422) or evaluated:
            bad.append((ident, r.status_code))
    verdict(finding, not bad, f"ids not answered with 404/422: {bad or 'none'}", bad=bad)


def test_reflected_request_id_is_validated(target: Target, verdict: Verdict) -> None:
    """The request id is echoed in a response header and written to logs. An unbounded or unvalidated echo is a log
    injection and header-abuse vector (CR/LF cannot be sent by modern clients, so the test uses length and characters)."""
    finding = Finding(
        "INJ",
        "reflected_request_id",
        "Client-supplied request id reflected unvalidated",
        Severity.LOW,
        remediation="Accept X-Request-Id only when it matches a strict pattern and length; otherwise generate one.",
    )
    long_id = "r" * 4000
    r1 = target.client.get("/health", headers={"X-Request-Id": long_id}, finding=finding, note="4000-char request id")
    r2 = target.client.get("/health", headers={"X-Request-Id": "<script>alert(1)</script>"}, finding=finding, note="markup in request id")
    echoed = [r1.headers.get("x-request-id", ""), r2.headers.get("x-request-id", "")]
    reflected = echoed[0] == long_id or "<script>" in echoed[1]
    verdict(
        finding,
        r1.status_code in (200, 400, 431) and not reflected,
        f"echoed ids: {[e[:40] for e in echoed]}; reflected verbatim: {reflected}",
        reflected=reflected,
    )
