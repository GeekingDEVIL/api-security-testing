# Runbook

## A check fails on the sandbox

The finding file `out/findings/sandbox__<check>.json` has the exchanges. Reproduce with the curl equivalent of the
first evidence entry (headers are redacted in the file; use a key from `POST /v1/admin/merchants`). If the behaviour
is a regression in the sandbox, fix it there with a test; if the check's expectation is wrong, change the check and
confirm the twin still fails it (`TARGETS=vulnapi pytest -k <check>`).

## A check passes on the twin

The twin no longer shows the weakness, or the check cannot see it. Read the weakness list at the top of
`vulnapi/app.py`; every planted defect is labelled with its category. Restore the defect or sharpen the check. Do not
delete the check: a check with no negative control is removed from the suite, not kept as decoration.

## Schemathesis reports a failure

The subtest id names the operation. In the pytest output, the `curl` line reproduces the request and the `ST`
code says what was violated:

| Code | Meaning | Usual cause |
| --- | --- | --- |
| ST101 | 5xx | a crash: look in `out/logs/sandbox.log` for the traceback |
| ST103 | undocumented status code | the API sends a status the document does not list for that operation |
| ST105 | undocumented content type | a non-JSON response (CSV, plain text 500) without `content` declared |
| ST109 | JSON deserialization error | body is not JSON although the document says it is |
| ST201 | schema-violating request accepted | invalid input accepted: a missing validator, or a negated security header that credentials were re-added to |
| ST202 | schema-valid request rejected | the validator is stricter than the schema, or a rule the schema cannot express (see the per-operation overrides in `tests/test_fuzz_conformance.py`) |
| ST203 | missing required header accepted | an operation worked without a header the document marks required |

Run one operation with `pytest tests/test_fuzz_conformance.py -k "POST /v1/payouts"`.

## The sandbox needs a different configuration

`secapi/targets.py::SANDBOX_ENV` is the hardened configuration the suite starts the sandbox with. Rate limit and
auth-failure budget are sized so the suite's own traffic stays under them while the API4 and API2 checks can still
exceed them. If you change either, change the loop bounds in `tests/test_api4_resources.py` and
`tests/test_api2_auth.py` to match.

## DNS

`test_public_destination_still_allowed` needs the target to resolve `example.com`. In an environment without DNS it
skips with a message; everything else runs offline.

## Adding a check

1. Pick the category module, create a `Finding` with category, id, title, severity, remediation.
2. Make every request through `target.client` with `finding=finding` so the exchange becomes evidence.
3. Call `verdict(finding, control_holds, summary, **data)` exactly once, or `verdict.not_applicable(...)`.
4. If the twin does not show the weakness, plant it in `vulnapi/app.py` and label it.
5. Add the row to `docs/checks.md` and, if the sandbox fails it, fix the sandbox first.
