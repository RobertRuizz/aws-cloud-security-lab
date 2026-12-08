"""Turn findings into a console summary, a JSON file and a Markdown report."""
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone

from .models import SEVERITY_ORDER


def enrich(findings, controls):
    rows = [f.to_dict(controls) for f in findings]
    # Failures first, worst severity first, then by control and resource
    rows.sort(key=lambda r: (r["status"] != "FAIL", -SEVERITY_ORDER[r["severity"]],
                             r["control_id"], r["resource"]))
    return rows


def summarize(rows):
    failed = [r for r in rows if r["status"] == "FAIL"]
    by_sev = Counter(r["severity"] for r in failed)
    controls = defaultdict(lambda: {"PASS": 0, "FAIL": 0})
    for r in rows:
        controls[r["control_id"]][r["status"]] += 1
    controls_passing = sum(1 for c in controls.values() if c["FAIL"] == 0)
    return {
        "checks_run": len(rows),
        "passed": len(rows) - len(failed),
        "failed": len(failed),
        "failed_by_severity": {s: by_sev.get(s, 0) for s in SEVERITY_ORDER if s != "INFO"},
        "controls_total": len(controls),
        "controls_passing": controls_passing,
        "per_control": dict(controls),
    }


def framework_coverage(rows, key):
    """For NIST or SOC 2: which control IDs have at least one failing check."""
    status = {}
    for r in rows:
        for ctrl in r[key]:
            if r["status"] == "FAIL":
                status[ctrl] = "FAIL"
            else:
                status.setdefault(ctrl, "PASS")
    return dict(sorted(status.items()))


def print_console(rows, summary, account, region):
    print(f"\nCloud Security Posture Scan  |  account {account}  |  region {region}")
    print("=" * 78)
    print(f"Checks run: {summary['checks_run']}   Passed: {summary['passed']}   Failed: {summary['failed']}")
    sev = "  ".join(f"{k}: {v}" for k, v in summary["failed_by_severity"].items())
    print(f"Failed by severity -> {sev}")
    print(f"Controls fully passing: {summary['controls_passing']}/{summary['controls_total']}\n")
    for r in rows:
        if r["status"] != "FAIL":
            continue
        print(f"[{r['severity']:<8}] {r['control_id']:<10} {r['resource']}")
        print(f"             {r['title']}")
        print(f"             Evidence: {r['detail']}")
    print()


def write_json(path, rows, summary, meta):
    with open(path, "w") as f:
        json.dump({"meta": meta, "summary": summary, "findings": rows}, f, indent=2)


def write_markdown(path, rows, summary, meta):
    nist = framework_coverage(rows, "nist")
    soc2 = framework_coverage(rows, "soc2")
    failed = [r for r in rows if r["status"] == "FAIL"]
    lines = [
        "# Cloud Security Posture Report",
        "",
        f"- **Account:** {meta['account']}",
        f"- **Region:** {meta['region']}",
        f"- **Scanned at:** {meta['scanned_at']}",
        f"- **Scanned as:** `{meta['identity']}`",
        "",
        "## Summary",
        "",
        f"**{summary['failed']} failed** of {summary['checks_run']} checks. "
        f"{summary['controls_passing']} of {summary['controls_total']} controls fully passing.",
        "",
        "| Severity | Failed |",
        "|---|---|",
    ]
    lines += [f"| {k} | {v} |" for k, v in summary["failed_by_severity"].items()]
    lines += ["", "## Controls", "", "| Control | Title | Severity | Pass | Fail |", "|---|---|---|---|---|"]
    seen = {}
    for r in rows:
        seen.setdefault(r["control_id"], r)
    def natural(cid):  # so CIS-1.4 sorts before CIS-1.10
        return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", cid)]

    for cid in sorted(seen, key=natural):
        c = summary["per_control"][cid]
        mark = "✅" if c["FAIL"] == 0 else "❌"
        lines.append(f"| {mark} {seen[cid]['cis']} | {seen[cid]['title']} | {seen[cid]['severity']} | {c['PASS']} | {c['FAIL']} |")
    lines += ["", "## Framework mapping", "",
              "**NIST SP 800-53 Rev. 5:** " + ", ".join(f"{'❌' if s == 'FAIL' else '✅'} {c}" for c, s in nist.items()),
              "",
              "**SOC 2 (Trust Services Criteria):** " + ", ".join(f"{'❌' if s == 'FAIL' else '✅'} {c}" for c, s in soc2.items()),
              "", "## Failed findings", ""]
    if not failed:
        lines.append("None. 🎉")
    else:
        lines += ["| Severity | Control | Resource | Evidence | Remediation |", "|---|---|---|---|---|"]
        for r in failed:
            lines.append(f"| {r['severity']} | {r['cis']} | `{r['resource']}` | {r['detail']} | {r['remediation']} |")
    lines.append("")
    with open(path, "w") as f:
        f.write("\n".join(lines))


def now_utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
