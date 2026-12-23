# API Security Testing

> **OWASP API Security Top 10 checks that prove themselves: every control is run against a hardened target and against a deliberately vulnerable twin that must fail it.**

[![CI](https://github.com/GeekingDEVIL/api-security-testing/actions/workflows/ci.yml/badge.svg)](https://github.com/GeekingDEVIL/api-security-testing/actions/workflows/ci.yml)
[![Report](https://img.shields.io/badge/report-GitHub%20Pages-0A66C2?logo=githubpages&logoColor=white)](https://geekingdevil.github.io/api-security-testing/)
![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-3776AB?logo=python&logoColor=white)
![OWASP](https://img.shields.io/badge/OWASP%20API%20Top%2010-2023-black)
![Schemathesis](https://img.shields.io/badge/fuzzing-Schemathesis%204-6f42c1)
![Docker](https://img.shields.io/badge/docker-ready-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-blue)

<p align="center">
  <img src="docs/images/security-report.png" alt="API security report: sandbox 36 controls hold with 0 findings, vulnapi 0 controls hold with 37 findings, scorecard pills per OWASP category" width="920">
</p>
<p align="center"><em>The report: sandbox green across the scorecard, the vulnerable twin red on every category</em></p>

Automated security tests for a payments API, organised by the **OWASP API Security Top 10 (2023)** and run
against **two targets at once**:

- the **hardened target**, [fintech-payments-sandbox](https://github.com/GeekingDEVIL/fintech-payments-sandbox)
  started with its security controls on, where every control must hold;
- a **deliberately vulnerable twin** (`vulnapi/`, one planted weakness per category) where the *same* check
  must produce a finding.

A check that passes on the vulnerable twin fails the build: it proves the check cannot detect what it claims to
detect. That is the difference between a security test suite and a list of requests that happen to return 200.

| | Checks | Hardened sandbox | Vulnerable twin |
| --- | ---: | --- | --- |
| Functional security checks (API1 to API10, injection) | 38 | 37 controls hold, 1 not applicable | 37 findings, 1 not applicable |
| Property search for crashing filter values | 1 | no input found in 150 tries | minimal crashing input: `'` |
| Schemathesis conformance fuzzing, 31 operations | 31 | every response declared, in shape, never 5xx | not run (the spec is the first casualty) |

Every observation, including the HTTP exchanges that support it, is written to `out/findings/*.json` and rendered
into a static report that CI publishes to GitHub Pages.

## At a glance

| | |
| --- | --- |
| **What** | Security test suite for the fintech-payments-sandbox and its vulnerable twin, organised by the OWASP API Top 10 (2023), plus schema fuzzing |
| **Key numbers** | 38 checks + 1 property test + 31 fuzzed operations, 36 controls hold on the sandbox with 0 findings, 37 findings on the twin, 12 sandbox fixes made along the way |
| **Stack** | Python 3.12/3.13 · pytest · httpx · Schemathesis 4 · Docker · GitHub Actions |
| **What it proves** | BOLA, broken auth, property-level exposure, rate limits, function-level auth, business-flow abuse, SSRF, misconfiguration, inventory and unsafe consumption, each with evidence |
| **Run it** | `make up` for both targets, then `make test` and `make report` |

## Contents

- [Architecture](#architecture)
- [The checks](#the-checks)
- [What the suite caught while being written](#what-the-suite-caught-while-being-written)
- [Running it](#running-it)
- [CI](#ci)
- [Design decisions](#design-decisions)
- [Layout](#layout)
- [Author](#author)
- [Part of the QA engineering portfolio](#part-of-the-qa-engineering-portfolio)

## Architecture

```mermaid
flowchart LR
    subgraph Suite["pytest suite"]
        C[checks<br/>tests/test_api1 ... test_injection]
        F[fuzz<br/>tests/test_fuzz_conformance]
        V{verdict fixture}
        E[(out/findings/*.json<br/>evidence)]
    end

    subgraph Targets["started by the suite"]
        S[fintech-payments-sandbox<br/>hardened settings]
        T[vulnapi twin<br/>10 planted weaknesses]
    end

    subgraph Out["reporting"]
        R[tools/report.py]
        P[GitHub Pages]
        G[job summary + JUnit]
    end

    C -- "same check, both targets" --> S & T
    F -- "OpenAPI document" --> S
    C --> V
    V -- "secure: control must hold<br/>twin: finding expected" --> E
    F --> E
    E --> R --> P
    E --> G
```

### What a check looks like

```python
def test_cross_merchant_wallet_read(target: Target, verdict: Verdict) -> None:
    finding = Finding(
        "API1",
        "bola_wallet_read",
        "Wallet readable by another merchant",
        Severity.CRITICAL,
        remediation="Scope every lookup by the authenticated principal; return 404, not 403.",
    )
    alice, mallory = target.new_principal("alice"), target.new_principal("mallory")
    wallet = target.wallet_id(alice)
    r = target.client.get(f"/v1/wallets/{wallet}", headers=mallory.headers, finding=finding)
    verdict(finding, r.status_code in (403, 404), f"other merchant got HTTP {r.status_code}")
```

`target` is parametrised over both systems; `verdict` records the finding and asserts the *right* thing for the
target: `control_holds` must be true on the sandbox and false on the twin. The `Target` adapters hide the two APIs'
differences (API key vs JWT, prefixed ids vs integers) so each check is written once.

## The checks

| Category | Checks | What is proven |
| --- | --- | --- |
| **API1** Broken Object Level Authorization | 4 | wallets and payouts of merchant A are 404 to merchant B; a payout cannot name a foreign wallet (balance checked before and after); ids are random, not sequential |
| **API2** Broken Authentication | 5 | no credentials → 401 on every merchant endpoint incl. "receipt" reads; uniform error for wrong vs malformed key; credentials in the query string refused; forged credentials (`alg: none`, guessed HS256 secret, key derived from the email) refused; brute force throttled with 429 |
| **API3** Object Property Level Authorization | 3 | profile hides key hashes and internal fields; privileged properties in writes are ignored or rejected; the collection filter cannot be overridden by `?merchant_id=` |
| **API4** Unrestricted Resource Consumption | 3 | per-key rate limit with `X-RateLimit-*` headers; page size capped; 5 MB body refused before parsing |
| **API5** Broken Function Level Authorization | 3 | merchant key cannot list, create or rotate/delete merchants; anonymous admin calls are 401 |
| **API6** Sensitive Business Flows | 4 | exact replay of a payout does not debit twice; payouts require `Idempotency-Key`; negative/zero amounts rejected; overdraft rejected with the balance unchanged |
| **API7** Server Side Request Forgery | 2 | loopback, link-local metadata, private ranges, `[::1]`, `.internal` and `file:` destinations refused; a public `https` destination still accepted |
| **API8** Security Misconfiguration | 6 | 500s are JSON without stack traces or paths; malformed JSON gives a structured 4xx; no `*`-with-credentials CORS; `no-store`/`nosniff`/`DENY`/CSP headers; no debug endpoints; no versioned `Server` banner |
| **API9** Improper Inventory Management | 3 | `/v0`, `/beta`, `/legacy` are gone; nothing undocumented answers; the OpenAPI document declares security schemes per operation |
| **API10** Unsafe Consumption of APIs | 2 | third-party (webhook) responses are never echoed; redirects from a merchant endpoint to an internal address are not followed |
| **Injection** | 3 | SQL payloads in filters give neither DB errors nor foreign rows; hostile path ids (`../`, `%00`, `{{7*7}}`, 30-digit numbers) are 404/422, never 500; the reflected `X-Request-Id` is validated |
| **Fuzz** | 1 + 31 | Hypothesis searches for a filter value that produces a 5xx; Schemathesis fuzzes every operation (positive and negative data) and checks status codes, content types and response schemas against the document |

The full catalogue with remediation text is in [docs/checks.md](docs/checks.md).

## What the suite caught while being written

The sandbox was the system under test for three other projects before this one and had green CI throughout.
Running these checks against it produced **12 fixes**, all in
[fintech-payments-sandbox](https://github.com/GeekingDEVIL/fintech-payments-sandbox) and each with a regression test:

| Found by | Problem | Fix |
| --- | --- | --- |
| API2 brute force | unlimited key guesses | per-address throttle on failed authentications (`429 too_many_auth_failures`) |
| API2 forgery | admin key compared with `!=` | `hmac.compare_digest` |
| API7 | any `http(s)://` URL accepted as a webhook destination | resolve-and-deny policy for private, loopback, link-local, metadata and unresolvable hosts |
| API8 headers | no hardening headers | `Cache-Control: no-store`, `nosniff`, `X-Frame-Options`, `Referrer-Policy`, CSP |
| API4 oversized body | 5 MB body parsed and stored | 1 MiB cap, `413 payload_too_large` |
| Injection | `X-Request-Id` echoed at any length with any characters | strict pattern, otherwise a fresh id |
| API9 spec security | OpenAPI declared no security schemes | `APIKeyHeader` schemes on every protected operation |
| Schemathesis | `offset=9223372036854775808` → 500 on every list endpoint (SQLite overflow) | offset bounded, 422 |
| Schemathesis | 490-character webhook host → 500 inside the IDNA codec; port 99999 → 500 | both are 422 now |
| Schemathesis | framework errors (unknown route, bad JSON) bypassed the error envelope | one envelope for every non-2xx |
| Schemathesis | spec said less than the API enforced: no 401/404/409/413/429 documented, FastAPI's default 422 shape, `Idempotency-Key` undocumented then optional then unbounded, currency not an enum, numbers accepted as date-times | the document now describes exactly what the API accepts and sends |
| Schemathesis | validators stricter than the spec (email special-use domains, amount decimals) | validators and schema agree |

The last two rows are the quiet lesson: a fuzzer that reads the spec is only as good as the spec, and most of the
"failures" it reports on a healthy API are the document lying about the API. Fixing those is what makes the
conformance run a real gate.

## Running it

```bash
make install          # venv, suite, and the sandbox from ../fintech-payments-sandbox or GitHub
make test             # everything: both targets are started on free ports, ~20 s
make fast             # without Schemathesis
make report           # out/site/index.html
make lint typecheck   # ruff, mypy --strict, bandit
```

Point the suite at running instances instead of letting it start them with `SANDBOX_URL=http://host:8000`
(must be started with the hardened settings in `secapi/targets.py::SANDBOX_ENV`) and `VULNAPI_URL=...`.
`TARGETS=sandbox` or `TARGETS=vulnapi` runs one side only.

```bash
make docker-test      # same run inside the image; out/ is mounted
```

Never deploy `vulnapi`. It exists to be broken, and `python -m vulnapi` binds to 127.0.0.1 only.

## CI

- **lint**: ruff, ruff format, mypy strict, bandit (medium+), pip-audit, hadolint.
- **security-checks**: clones the sandbox at `main` (or a `sut_ref` input), runs every check against both
  targets, builds the report, writes the scorecard to the job summary, publishes JUnit results and uploads the
  report; target logs are uploaded on failure.
- **docker**: builds the image and runs the functional checks in it.
- **pages**: publishes `out/site` to GitHub Pages on `main`.

## Design decisions

- **Two targets, one assertion helper.** Negative controls are the only evidence a security check works.
  Without the twin, a check that always passes (wrong header name, wrong status code, dead endpoint) looks exactly
  like a secure API. With it, such a check fails CI the day it is written.
- **Findings, not just assertions.** Each check produces a `Finding` with category, severity, remediation,
  summary and the HTTP exchanges that justify it, redacted of API keys and JWTs before being written. The report
  is generated from these files, so what is published is what was observed.
- **Business flows over generic probes.** API6 is tested with the sandbox's actual money semantics: balance
  before and after a replay, an overdraft, a negative amount. A generic scanner cannot know that a 201 can be a
  double spend.
- **Fuzzing from the document, with its limits stated.** Schemathesis runs positive and negative generation
  over every operation. Two operations enforce rules no JSON schema can express (DNS-based destination policy,
  per-network address formats), so for those a 422 on schema-valid input is an accepted outcome, declared in one
  place with the reason. The fault-injection header is removed from the fuzzed document: it is a test control,
  not an input.
- **Credential budgets are modelled, not fought.** The hardened target throttles failed authentications per
  address, which any realistic target does. Checks that spend that budget are ordered last, the fuzzer rotates
  merchants so it never trips the per-key rate limit, and the brute-force check runs very last.
- **The suite never trusts the environment.** `httpx` runs with `trust_env=False`; corporate proxies, `NO_PROXY`
  and CA bundles cannot change what is sent to the targets.
- **Explicitly out of scope**: TLS configuration, infrastructure scanning, authenticated DAST crawling and
  anything that needs a browser. Those belong to other tools; this suite is what a QA/SDET team owns.

## Layout

```text
secapi/          findings model, evidence-keeping HTTP client, target adapters and launchers
vulnapi/         the vulnerable twin (FastAPI + SQLite), one weakness per OWASP category, documented at the top
tests/           one module per category, conftest with the verdict fixture and ordering
tools/           report.py (static site), ci_summary.py (job summary)
docs/            checks.md (catalogue), runbook.md
```

## Author

**Akash Jadon** · SDET / QA Automation Engineer · Greater Noida (Delhi NCR), India

[![LinkedIn](https://img.shields.io/badge/LinkedIn-akash--jadon-0A66C2?logo=linkedin&logoColor=white)](https://www.linkedin.com/in/akash-jadon-708aa3144)
[![GitHub](https://img.shields.io/badge/GitHub-GeekingDEVIL-181717?logo=github&logoColor=white)](https://github.com/GeekingDEVIL)

Four-plus years owning end-to-end quality for fintech and crypto payment platforms (a self-hosted stablecoin payments
product, a crypto and NFT marketplace), five-plus in tech: UI, API, mobile and webhook automation with Playwright,
Selenium, Appium and Rest Assured, the CI pipelines and reports around them, and lately LLM safety evaluation. This
portfolio is how I work: every suite targets a real system, finds real defects, and ships with its pipeline and its report.

## Part of the QA engineering portfolio

Fifteen repositories, one system under test, one way of working. Each suite is built to find real defects and ships with its pipeline and its report.

| Area | Repository | What it shows |
| --- | --- | --- |
| UI & BDD | [hrm-hybrid-test-framework](https://github.com/GeekingDEVIL/hrm-hybrid-test-framework) | Selenium 4 + Rest Assured + Cucumber/TestNG hybrid suite on OrangeHRM, Allure with history in CI |
| UI & BDD | [hrm-playwright-bdd-framework](https://github.com/GeekingDEVIL/hrm-playwright-bdd-framework) | Playwright + TypeScript + Cucumber BDD suite: UI, API and hybrid flows, traces on failure |
| UI & BDD | [mobile-appium-framework](https://github.com/GeekingDEVIL/mobile-appium-framework) | One screen model, two drivers: Android emulator, iOS simulator and device farms from one suite |
| UI & BDD | [selenium-grid-k8s-pipeline](https://github.com/GeekingDEVIL/selenium-grid-k8s-pipeline) | Selenium Grid on Kubernetes, nodes from zero with KEDA, timing-balanced shards, merged Allure |
| UI & BDD | [accessibility-visual-regression](https://github.com/GeekingDEVIL/accessibility-visual-regression) | axe + keyboard + ARIA + visual baselines, every check paired with a broken twin that must fail |
| System under test | [fintech-payments-sandbox](https://github.com/GeekingDEVIL/fintech-payments-sandbox) | Payments backend built to be tested: ledger, idempotency keys, signed webhooks, fault injection |
| API & integration | [payments-api-automation](https://github.com/GeekingDEVIL/payments-api-automation) | 143 pytest tests, in-process webhook receiver, contract checks against the live OpenAPI document |
| API & integration | [contract-testing-pact](https://github.com/GeekingDEVIL/contract-testing-pact) | Consumer-driven contracts with Pact, a broker and can-i-deploy in CI, WireMock for the vendor |
| API & integration | [webhook-testing-toolkit](https://github.com/GeekingDEVIL/webhook-testing-toolkit) | TypeScript library + CLI that tests both sides of a webhook: Stripe, GitHub and Standard Webhooks signatures |
| API & integration | **api-security-testing** (this repo) | OWASP API Top 10 checks against a hardened target and a vulnerable twin, Schemathesis fuzzing |
| Performance & data | [k6-performance-testing](https://github.com/GeekingDEVIL/k6-performance-testing) | Seven workload models, SLOs as thresholds, baseline regression gate, Grafana dashboard |
| Performance & data | [database-testing-testcontainers](https://github.com/GeekingDEVIL/database-testing-testcontainers) | PostgreSQL ledger tests on three majors: migrations, constraints, races, query plans, reconciliation |
| AI quality | [llm-eval-harness](https://github.com/GeekingDEVIL/llm-eval-harness) | 61-case safety and accuracy eval with a regression gate, run offline in CI with fake personas |
| Process & tooling | [qa-engineering-playbook](https://github.com/GeekingDEVIL/qa-engineering-playbook) | Strategy, risk-based plan, traceability, bug reports and metrics, generated from one CSV source |
| Process & tooling | [test-automation-toolkit](https://github.com/GeekingDEVIL/test-automation-toolkit) | The same test helpers in TypeScript and Python, held equal by a golden parity file |

All repositories: <https://github.com/GeekingDEVIL?tab=repositories>
