"""Validate pip-audit JSON output against explicit, expiring exceptions.

Policy:
- Never ignore packages globally.
- Permit only exact (package, version, advisory_id) matches that are unexpired.
- Fail non-zero on any unapproved vulnerability, malformed exception record,
  expired exception, or stale exception that no longer matches a finding.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

REQUIRED_EXCEPTION_KEYS = {
    "id",
    "package",
    "version",
    "vulnerability_summary",
    "reachability",
    "mitigation",
    "residual_risk",
    "owner",
    "approved_on",
    "review_by",
    "removal_condition",
}


def _load_exceptions(path: Path, today: dt.date) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("exceptions"), list):
        raise ValueError(f"Malformed exception file: {path}")

    index: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for entry in data["exceptions"]:
        if not isinstance(entry, dict):
            raise ValueError("Exception entry must be a JSON object")
        missing = sorted(REQUIRED_EXCEPTION_KEYS - set(entry.keys()))
        if missing:
            raise ValueError(f"Exception entry missing required field(s): {', '.join(missing)}")

        review_by = dt.date.fromisoformat(str(entry["review_by"]))
        if review_by < today:
            raise ValueError(
                f"Exception {entry['id']} for {entry['package']}=={entry['version']} "
                f"expired on {review_by.isoformat()}"
            )

        pkg = str(entry["package"]).strip().lower()
        ver = str(entry["version"]).strip()
        vuln_id = str(entry["id"]).strip()
        if not pkg or not ver or not vuln_id:
            raise ValueError(f"Exception entry has empty package/version/id: {entry}")

        key = (pkg, ver, vuln_id)
        if key in index:
            raise ValueError(f"Duplicate exception entry: {key}")
        index[key] = entry
    return index


def _extract_findings(report: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    deps = report.get("dependencies")
    if not isinstance(deps, list):
        raise ValueError("Malformed pip-audit JSON report: missing 'dependencies' list")

    findings: List[Tuple[str, str, str]] = []
    for dep in deps:
        if not isinstance(dep, dict):
            continue
        pkg = str(dep.get("name", "")).strip().lower()
        ver = str(dep.get("version", "")).strip()
        for vuln in dep.get("vulns") or []:
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("id", "")).strip()
            if vuln_id:
                findings.append((pkg, ver, vuln_id))
    return findings


def validate_audit_report(
    report_path: Path,
    exceptions_path: Path,
    *,
    today: dt.date | None = None,
) -> Tuple[int, Dict[str, Any]]:
    current_date = today or dt.date.today()
    exceptions = _load_exceptions(exceptions_path, current_date)
    report = json.loads(report_path.read_text(encoding="utf-8"))
    findings = _extract_findings(report)

    accepted: List[Dict[str, Any]] = []
    unapproved: List[Dict[str, Any]] = []
    matched_keys: Set[Tuple[str, str, str]] = set()

    for key in findings:
        if key in exceptions:
            matched_keys.add(key)
            accepted.append(
                {
                    "package": key[0],
                    "version": key[1],
                    "id": key[2],
                    "review_by": exceptions[key]["review_by"],
                }
            )
        else:
            unapproved.append({"package": key[0], "version": key[1], "id": key[2]})

    stale = [
        {"package": k[0], "version": k[1], "id": k[2]}
        for k in sorted(set(exceptions.keys()) - matched_keys)
    ]

    if unapproved or stale:
        status = "FAIL"
        exit_code = 1
    elif accepted:
        status = "PASS_WITH_DOCUMENTED_EXCEPTION"
        exit_code = 0
    else:
        status = "CLEAN"
        exit_code = 0

    return exit_code, {
        "status": status,
        "total_findings": len(findings),
        "accepted_exceptions": accepted,
        "unapproved_findings": unapproved,
        "stale_exceptions": stale,
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Enforce pip-audit exception policy.")
    parser.add_argument("--report", required=True, help="Path to pip-audit JSON report")
    parser.add_argument("--exceptions", required=True, help="Path to exceptions JSON file")
    args = parser.parse_args(argv)

    try:
        code, summary = validate_audit_report(Path(args.report), Path(args.exceptions))
    except Exception as exc:
        print(json.dumps({"status": "ERROR", "message": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(summary, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
