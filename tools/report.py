"""Builds the static report site from out/findings/*.json: a scorecard per target and OWASP category, then every
check with its evidence. Published to GitHub Pages by CI. Usage: python -m tools.report [out/site]"""

from __future__ import annotations

import html
import json
import sys
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from secapi import __version__
from secapi.findings import CATEGORIES, load_all

CATEGORY_ORDER = ["API1", "API2", "API3", "API4", "API5", "API6", "API7", "API8", "API9", "API10", "INJ", "FUZZ"]

CSS = """
:root{--bg:#0f1115;--card:#171a21;--fg:#e6e6e6;--muted:#a3adbb;--pass:#1f7a35;--fail:#c93c37;--na:#5a616b;--line:#2a2f3a;--link:#79b8ff}
*{box-sizing:border-box}body{margin:0;font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:1100px;margin:0 auto;padding:2rem 1.25rem}h1,h2,h3{line-height:1.2}h1{font-size:1.75rem;margin:0 0 .25rem}
.sub{color:var(--muted);margin:0 0 1.5rem}table{border-collapse:collapse;width:100%;margin:1rem 0 2rem}
th,td{border-bottom:1px solid var(--line);padding:.5rem .6rem;text-align:left;vertical-align:top}th{color:var(--muted);font-weight:600}
.pill{display:inline-block;padding:.1rem .55rem;border-radius:999px;font-size:.85rem;font-weight:600;color:#fff}
.pass{background:var(--pass)}.finding{background:var(--fail)}.not_applicable{background:var(--na)}
.sev{font-variant:small-caps;color:var(--muted)}
details{background:var(--card);border:1px solid var(--line);border-radius:8px;margin:.5rem 0;padding:.5rem .9rem}
summary{cursor:pointer;font-weight:600;min-height:44px;display:flex;align-items:center;gap:.5rem;flex-wrap:wrap}
summary:focus-visible{outline:3px solid var(--link);outline-offset:2px}
pre{overflow:auto;background:#0b0d11;border:1px solid var(--line);border-radius:6px;padding:.75rem;font-size:.85rem}
pre{max-height:22rem;white-space:pre-wrap;word-break:break-word}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:1rem;margin:1rem 0 2rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:1rem}.card .n{font-size:2rem;font-weight:700}
.muted{color:var(--muted)}a{color:var(--link)}caption{text-align:left;padding:.25rem 0}
"""


def pill(outcome: str) -> str:
    label = {"pass": "control holds", "finding": "finding", "not_applicable": "n/a"}[outcome]
    return f'<span class="pill {outcome}">{label}</span>'


def render_exchange(ex: dict[str, Any]) -> str:
    parts = [f"{ex['method']} {ex['url']}  ->  HTTP {ex['status']}"]
    if ex.get("note"):
        parts[0] += f"   # {ex['note']}"
    if ex.get("request_body") is not None:
        parts.append("request:  " + json.dumps(ex["request_body"], default=str)[:600])
    body = ex.get("response_body")
    if body is not None:
        parts.append("response: " + (json.dumps(body, default=str) if not isinstance(body, str) else body)[:600])
    return html.escape("\n".join(parts))


def render(findings: list[dict[str, Any]]) -> str:
    targets = sorted({f["target"] for f in findings}, key=lambda t: (t != "sandbox", t))
    by_cat: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for f in findings:
        by_cat[f["category"]][f["target"]].append(f)

    def count(target: str, outcome: str) -> int:
        return sum(1 for f in findings if f["target"] == target and f["outcome"] == outcome)

    cards = ""
    for t in targets:
        cards += (
            f'<div class="card"><div class="muted">{html.escape(t)}</div>'
            f'<div class="n">{count(t, "pass")} <span class="muted" style="font-size:1rem">controls hold</span></div>'
            f"<div>{count(t, 'finding')} findings · {count(t, 'not_applicable')} not applicable</div></div>"
        )

    head = "".join(f"<th scope='col'>{html.escape(t)}</th>" for t in targets)
    rows = ""
    for cat in CATEGORY_ORDER:
        if cat not in by_cat:
            continue
        cells = ""
        for t in targets:
            items = by_cat[cat].get(t, [])
            cells += "<td>" + " ".join(pill(f["outcome"]) for f in items) + "</td>"
        name = html.escape(CATEGORIES.get(cat, cat))
        rows += f"<tr><th scope='row'><a href='#{cat}'>{cat}</a> <span class='muted'>{name}</span></th>{cells}</tr>"

    sections = ""
    for cat in CATEGORY_ORDER:
        if cat not in by_cat:
            continue
        sections += f"<h2 id='{cat}'>{cat}: {html.escape(CATEGORIES.get(cat, cat))}</h2>"
        checks = sorted({f["check"] for t in by_cat[cat].values() for f in t})
        for check in checks:
            per_target = [f for t in targets for f in by_cat[cat].get(t, []) if f["check"] == check]
            title, sev = per_target[0]["title"], per_target[0]["severity"]
            sections += f"<h3>{html.escape(title)} <span class='sev'>{sev}</span></h3>"
            if per_target[0].get("remediation"):
                sections += f"<p class='muted'>Remediation: {html.escape(per_target[0]['remediation'])}</p>"
            for f in per_target:
                evidence = "".join(f"<pre>{render_exchange(e)}</pre>" for e in f["evidence"][:6])
                sections += (
                    f"<details><summary>{html.escape(f['target'])}: {pill(f['outcome'])} "
                    f"<span class='muted'>{html.escape(f['summary'])}</span></summary>"
                    f"{evidence or '<p class=muted>No HTTP evidence recorded.</p>'}</details>"
                )

    generated = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>API security report</title><style>{CSS}</style></head><body><main>
<h1>API security report</h1>
<p class="sub">OWASP API Security Top 10 (2023) checks, suite {__version__}, generated {generated}.
Every check runs against the hardened target (controls must hold) and the deliberately vulnerable twin
(the same check must produce a finding).</p>
<div class="grid">{cards}</div>
<h2>Scorecard</h2>
<table><caption class="muted">One pill per check; columns are targets.</caption>
<thead><tr><th scope="col">Category</th>{head}</tr></thead><tbody>{rows}</tbody></table>
{sections}
</main></body></html>"""


def main(out_dir: str = "out/site") -> int:
    findings = load_all()
    if not findings:
        print("no findings in out/findings; run pytest first", file=sys.stderr)
        return 1
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "index.html").write_text(render(findings))
    (out / "findings.json").write_text(json.dumps(findings, indent=2))
    print(f"report: {out / 'index.html'} ({len(findings)} findings)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:]))
