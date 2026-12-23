"""Schema-driven fuzzing with Schemathesis: every operation in the OpenAPI document is exercised with generated valid
and invalid data, and every response must be one the document declares, in the declared shape, and never a 5xx.
This runs after the functional checks: negative cases spend some of the sandbox's authentication-failure budget."""

from __future__ import annotations

import itertools
from typing import Any

import httpx
import hypothesis
import pytest
import schemathesis
from hypothesis import errors as hypothesis_errors
from hypothesis import strategies as st
from schemathesis import Case
from schemathesis.config import SchemathesisConfig
from schemathesis.specs.openapi.checks import ignored_auth

from secapi.findings import Exchange, Finding, Severity
from secapi.targets import Principal, SandboxTarget, Target
from tests.conftest import Verdict

pytestmark = [pytest.mark.owasp("FUZZ"), pytest.mark.fuzz, pytest.mark.exhausts_auth_budget]

ROTATE_EVERY = 100  # requests per API key, under the sandbox's per-key rate limit


class RotatingAuth:
    """Hands out merchant credentials and swaps to a fresh merchant every ROTATE_EVERY calls so the fuzzer never
    trips the per-key rate limit; admin operations get the admin key."""

    def __init__(self, target: Target) -> None:
        self.target = target
        self.counter = itertools.count()
        self.current: Principal = target.new_principal("fuzz")

    def headers_for(self, case: Case[Any]) -> dict[str, str]:
        if case.operation.schema.is_security_param_negated(case):
            return {}  # the generated case deliberately lacks credentials; adding them back would hide a 401
        if case.operation.path.startswith("/v1/admin"):
            return dict(self.target.admin_headers)
        if next(self.counter) % ROTATE_EVERY == ROTATE_EVERY - 1:
            self.current = self.target.new_principal("fuzz")
        return dict(self.current.headers)


@pytest.fixture(scope="module")
def sandbox_auth(sandbox: SandboxTarget) -> RotatingAuth:
    return RotatingAuth(sandbox)


@pytest.fixture(scope="module")
def sandbox_schema(sandbox: SandboxTarget) -> Any:
    """The target's own OpenAPI document, with one edit: the X-Sandbox-Scenario fault-injection header is removed.
    It is a test control, not an input; fuzzing it only proves that forced failures fail."""
    spec = httpx.get(f"{sandbox.base_url}{sandbox.openapi_path}", trust_env=False).json()
    for path_item in spec["paths"].values():
        for operation in path_item.values():
            if isinstance(operation, dict) and "parameters" in operation:
                operation["parameters"] = [p for p in operation["parameters"] if p.get("name") != "X-Sandbox-Scenario"]
    # Two operations apply rules no JSON schema can express, so a schema-valid request may be refused with 422:
    # webhook destinations are resolved and checked against private/loopback ranges, and payout addresses are
    # validated per network (TRC20/ERC20/IBAN). Everything else keeps Schemathesis' defaults.
    beyond_schema = {"positive_data_acceptance": {"expected-statuses": ["2xx", 401, 403, 404, 409, 422, 429]}}
    config = SchemathesisConfig.from_dict(
        {
            "base-url": sandbox.base_url,
            "operations": [
                {"include-name": "POST /v1/webhooks", "checks": beyond_schema},
                {"include-name": "POST /v1/payouts", "checks": beyond_schema},
            ],
        }
    )
    return schemathesis.openapi.from_dict(spec, config=config)


schema = schemathesis.pytest.from_fixture("sandbox_schema")


@schema.parametrize()
@hypothesis.settings(max_examples=25, deadline=None, suppress_health_check=list(hypothesis.HealthCheck))
def test_every_operation_conforms_to_its_contract(case: Case[Any], sandbox_auth: RotatingAuth) -> None:
    """Generated requests, valid and invalid, against the hardened target: declared status codes, declared content
    types, response bodies matching their schemas, no server errors. Authentication is tested explicitly in API2, so
    the ignored_auth probe is excluded here (it would also count against the auth-failure budget)."""
    case.call_and_validate(headers=sandbox_auth.headers_for(case), excluded_checks=[ignored_auth])


def _search_strategy() -> st.SearchStrategy[str]:
    return st.text(alphabet="'\";%-_ )(OR1=abc", min_size=1, max_size=12)


def test_fuzzer_cannot_crash_the_search_filter(target: Target, verdict: Verdict) -> None:
    """Property search: is there any short string of SQL-ish characters that makes the transactions filter answer
    5xx? On the twin the fuzzer must find one (proving the method works); on the sandbox it must not."""
    finding = Finding(
        "FUZZ",
        "fuzz_search_filter",
        "Fuzzed filter value causes a server error",
        Severity.HIGH,
        remediation="Parameterize queries and validate filter values; a 5xx on any input is a bug and often an injection point.",
    )
    alice = target.new_principal("alice")
    seen: list[tuple[str, int]] = []

    def crashes(value: str) -> bool:
        r = target.client.get(target.transactions_path, params={"search": value}, headers=alice.headers)
        seen.append((value, r.status_code))
        return r.status_code >= 500

    try:
        found = hypothesis.find(_search_strategy(), crashes, settings=hypothesis.settings(max_examples=150, database=None, deadline=None))
    except hypothesis_errors.NoSuchExample:
        found = None
    if found is not None:
        r = target.client.get(
            target.transactions_path, params={"search": found}, headers=alice.headers, finding=finding, note="minimal crashing input"
        )
        finding.evidence.append(Exchange("GET", target.transactions_path, r.status_code, note=f"{len(seen)} inputs tried before shrinking"))
    verdict(
        finding, found is None, f"{len(seen)} generated inputs; minimal crashing input: {found!r}", tried=len(seen), crashing_input=found
    )
