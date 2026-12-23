# Check catalogue

Generated from the findings of a local run; ids are the `check` field in `out/findings/*.json`.
Severity is the severity of the weakness when the control is absent, following the OWASP API Security Top 10 (2023) and CVSS-style judgement.

## API1: Broken Object Level Authorization

| Id | Check | Severity | Remediation |
| --- | --- | --- | --- |
| `bola_payout_foreign_wallet` | Payout can spend another merchant's wallet | critical | Resolve the wallet through the caller's merchant; a foreign wallet id is 'not found'. |
| `bola_payout_read` | Payout readable by another merchant | critical | Filter by merchant_id in the query, not after the fetch. |
| `bola_wallet_read` | Wallet readable by another merchant | critical | Scope every lookup by the authenticated principal; return 404 (not 403) so ids are not confirmed. |
| `guessable_ids` | Object identifiers are sequential or guessable | medium | Use random identifiers (>= 96 bits) and never rely on them for authorization. |

## API2: Broken Authentication

| Id | Check | Severity | Remediation |
| --- | --- | --- | --- |
| `auth_brute_force` | Unlimited authentication attempts | high | Throttle failed authentications per client address and per account; add delays or lockouts. |
| `auth_forgery` | Credentials can be forged | critical | Pin the algorithm server-side, use a random 256-bit secret or asymmetric keys, verify exp. |
| `auth_in_query` | Credentials accepted from the query string | high | Accept credentials only from the Authorization or a custom header. |
| `auth_missing` | Protected endpoint served without credentials | critical |  |
| `auth_uniform_errors` | Authentication errors reveal which part of the credential was wrong | medium | One generic 401 message for every authentication failure. |

## API3: Broken Object Property Level Authorization

| Id | Check | Severity | Remediation |
| --- | --- | --- | --- |
| `excessive_exposure_me` | Profile response exposes internal or secret properties | high | Serialize through an explicit response model; never return ORM rows. |
| `list_scope` | Collection scope can be chosen by the client | critical | Derive the principal filter from the credential; ignore or reject merchant_id/owner parameters. |
| `mass_assignment` | Privileged properties can be set by the client | critical | Bind request bodies to an allow-list schema with extra fields forbidden or ignored. |

## API4: Unrestricted Resource Consumption

| Id | Check | Severity | Remediation |
| --- | --- | --- | --- |
| `oversized_body` | Oversized request bodies are accepted | medium | Cap request body size at the edge (reverse proxy) and in the framework. |
| `page_size_cap` | Collection page size is not capped | medium | Validate limit <= N (e.g. 200) and reject or clamp larger values. |
| `rate_limit` | No per-principal rate limit | high | Limit requests per key per window; advertise it with X-RateLimit-* and answer 429 with Retry-After guidance. |

## API5: Broken Function Level Authorization

| Id | Check | Severity | Remediation |
| --- | --- | --- | --- |
| `admin_anonymous` | Admin functions reachable anonymously | critical |  |
| `admin_destructive` | Destructive admin action available to a merchant | critical |  |
| `admin_with_merchant_creds` | Admin functions reachable with merchant credentials | critical | Separate admin authentication (distinct key or role claim verified server-side) on every admin route. |

## API6: Unrestricted Access to Sensitive Business Flows

| Id | Check | Severity | Remediation |
| --- | --- | --- | --- |
| `negative_amount` | Negative or zero payout amounts accepted | critical | Validate amount > 0 as a decimal with bounded scale; never accept floats for money. |
| `overdraft` | Payout larger than the balance accepted | critical | Check and reserve funds atomically in the same transaction as the payout insert. |
| `payout_idempotency_required` | Money-moving request accepted without an idempotency key | high | Reject POST /payouts without Idempotency-Key (400/422) so retried clients cannot double-pay. |
| `payout_replay` | Replaying a payout request moves money twice | critical | Require an Idempotency-Key on money-moving POSTs and return the stored response on replay. |

## API7: Server Side Request Forgery

| Id | Check | Severity | Remediation |
| --- | --- | --- | --- |
| `ssrf_policy_not_overbroad` | Destination policy rejects legitimate public URLs | low |  |
| `ssrf_webhook_destination` | Server will call internal or non-http webhook destinations | critical | Resolve the host, reject private/loopback/link-local/metadata ranges, allow only http(s), re-check at delivery time. |

## API8: Security Misconfiguration

| Id | Check | Severity | Remediation |
| --- | --- | --- | --- |
| `cors_credentials_wildcard` | CORS allows credentials from any origin | high | Never combine a wildcard or reflected origin with Access-Control-Allow-Credentials: true; allow-list origins. |
| `debug_endpoints` | Debug or configuration endpoints exposed | critical | Remove debug routes from production builds; gate operational endpoints behind admin auth. |
| `hardening_headers` | Responses lack security headers | medium | Send Cache-Control: no-store, X-Content-Type-Options: nosniff, X-Frame-Options: DENY and a strict CSP. |
| `server_banner` | Server header reveals the software and version | info | Run uvicorn with --no-server-header or strip Server at the reverse proxy. |
| `validation_errors` | Malformed input produces an unstructured or verbose error | low |  |
| `verbose_errors` | Server errors leak stack traces, paths or secrets | high | Return a generic error body with a request id; log the detail server-side. |

## API9: Improper Inventory Management

| Id | Check | Severity | Remediation |
| --- | --- | --- | --- |
| `retired_versions` | Retired API versions still answer | high | Remove old routers from the deployment; 404 or 410 every retired path. |
| `spec_security_declared` | OpenAPI document declares no security requirements | low | Declare apiKey/http security schemes and apply them per operation so scanners can test auth. |
| `undocumented_routes` | Routes answer that the OpenAPI document does not list | medium | Generate the spec from the code and fail CI when a served route is missing or hidden from it. |

## API10: Unsafe Consumption of APIs

| Id | Check | Severity | Remediation |
| --- | --- | --- | --- |
| `echoed_upstream_body` | Third-party response body is returned to the client verbatim | high | Return only what you validated (status, latency); cap the bytes read; never relay upstream HTML/JSON. |
| `upstream_redirect` | Redirects from third-party endpoints are followed into internal addresses | high | Disable redirects for server-side fetches, or re-apply the destination policy to every hop. |

## INJ: Injection

| Id | Check | Severity | Remediation |
| --- | --- | --- | --- |
| `path_ids` | Hostile identifiers are not handled as 'not found' | medium | Treat path parameters as opaque ids; validate format, answer 404/422, never 500. |
| `reflected_request_id` | Client-supplied request id reflected unvalidated | low | Accept X-Request-Id only when it matches a strict pattern and length; otherwise generate one. |
| `sqli_search` | Search filter is vulnerable to SQL injection | critical | Parameterize every query; never interpolate user input into SQL. |

## FUZZ: Schema conformance and robustness

| Id | Check | Severity | Remediation |
| --- | --- | --- | --- |
| `fuzz_search_filter` | Fuzzed filter value causes a server error | high | Parameterize queries and validate filter values; a 5xx on any input is a bug and often an injection point. |

The Schemathesis conformance run (`test_every_operation_conforms_to_its_contract`) is not a single check: it is one subtest per operation of the hardened target's OpenAPI document, 31 at the time of writing.
