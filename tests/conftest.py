"""Both targets are started once per session. Every check runs against both; `verdict` turns the observation into
the right assertion for the target: controls must hold on the hardened sandbox, and the vulnerable twin must
show the weakness, otherwise the check itself is broken."""

from __future__ import annotations

import os
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest

from secapi.findings import OUT_DIR, Finding, Outcome
from secapi.targets import Launched, NotApplicableError, SandboxTarget, Target, VulnTarget, launch_sandbox, launch_vulnapi

LOG_DIR = Path("out/logs")


def pytest_configure(config: pytest.Config) -> None:
    if not hasattr(config, "workerinput") and OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)


@pytest.fixture(scope="session")
def sandbox_process() -> Iterator[Launched]:
    launched = launch_sandbox(LOG_DIR)
    yield launched
    launched.stop()


@pytest.fixture(scope="session")
def vulnapi_process() -> Iterator[Launched]:
    launched = launch_vulnapi(LOG_DIR)
    yield launched
    launched.stop()


@pytest.fixture(scope="session")
def sandbox(sandbox_process: Launched) -> SandboxTarget:
    return SandboxTarget(name="sandbox", base_url=sandbox_process.base_url, secure=True)


@pytest.fixture(scope="session")
def vulnapi(vulnapi_process: Launched) -> VulnTarget:
    return VulnTarget(name="vulnapi", base_url=vulnapi_process.base_url, secure=False)


@pytest.fixture(params=["sandbox", "vulnapi"])
def target(request: pytest.FixtureRequest) -> Target:
    only = os.environ.get("TARGETS")
    if only and request.param not in only.split(","):
        pytest.skip(f"TARGETS={only}")
    return request.getfixturevalue(request.param)  # type: ignore[no-any-return]


class Verdict:
    """Call once per check with what was observed; it records the finding and asserts the expectation."""

    def __init__(self, target: Target) -> None:
        self.target = target

    def __call__(self, finding: Finding, control_holds: bool, summary: str, **data: object) -> None:
        finding.target = self.target.name
        finding.observed(control_holds, summary, **data)
        finding.write()
        if self.target.secure:
            assert control_holds, f"[{finding.category}] {finding.title}: {summary}"
        else:
            assert not control_holds, (
                f"[{finding.category}] {finding.title}: the vulnerable twin did not show the weakness ({summary}); "
                "the check cannot fail, so it proves nothing"
            )

    def not_applicable(self, finding: Finding, why: str) -> None:
        finding.target = self.target.name
        finding.outcome = Outcome.NOT_APPLICABLE
        finding.summary = why
        finding.write()
        pytest.skip(f"not applicable to {self.target.name}: {why}")


@pytest.fixture
def verdict(target: Target) -> Verdict:
    return Verdict(target)


@pytest.fixture(autouse=True)
def _not_applicable_to_skip(request: pytest.FixtureRequest) -> Iterator[None]:
    try:
        yield
    except NotApplicableError as exc:  # pragma: no cover - defensive
        pytest.skip(str(exc))


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Checks that spend the sandbox's per-address auth-failure budget run after everything else, so the 401s other
    checks expect are not turned into 429s; the brute-force check, which spends all of it, runs very last."""

    def order(item: pytest.Item) -> int:
        if "brute_force" in item.name:
            return 2
        return 1 if item.get_closest_marker("exhausts_auth_budget") else 0

    items.sort(key=order)
