"""Markdown summary for $GITHUB_STEP_SUMMARY: per-target counts and every finding. Usage: python -m tools.ci_summary"""

from __future__ import annotations

from collections import Counter

from secapi.findings import CATEGORIES, load_all


def main() -> int:
    findings = load_all()
    if not findings:
        print("No findings recorded.")
        return 0
    targets = sorted({f["target"] for f in findings}, key=lambda t: (t != "sandbox", t))
    print("## API security checks\n")
    print("| Target | Controls hold | Findings | Not applicable |")
    print("| --- | ---: | ---: | ---: |")
    for t in targets:
        c = Counter(f["outcome"] for f in findings if f["target"] == t)
        print(f"| {t} | {c['pass']} | {c['finding']} | {c['not_applicable']} |")
    print("\n### Findings\n")
    print("| Target | Category | Check | Severity | Observation |")
    print("| --- | --- | --- | --- | --- |")
    for f in findings:
        if f["outcome"] == "finding":
            cat = f"{f['category']} {CATEGORIES.get(f['category'], '')}"
            print(f"| {f['target']} | {cat} | {f['title']} | {f['severity']} | {f['summary'][:120]} |")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
