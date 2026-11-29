"""Run the mandatory evaluation tests and regenerate docs/test_results.md (Role D).

Run from the project root:   python tools/record_results.py

Pass/fail comes from pytest's JUnit report; inputs, expectations, observed values
and evidence come from the `record` fixture in tests/conftest.py. Apart from the
"Generated" header line, the output is the same on every run of the same code.
Exit code is non-zero if any test failed unexpectedly.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_FILE = ROOT / "docs" / "test_results.md"
PATTERNS = ("test_d_cases_t1_t6.py", "test_d_tfinal.py", "test_d_t6_redaction_*.py")
CASE_ORDER = ["Baseline", "T1", "T2", "T3", "T4", "T5", "T6", "T-final"]


def test_files() -> list[str]:
    found = [p for pattern in PATTERNS for p in sorted((ROOT / "tests").glob(pattern))]
    return [p.relative_to(ROOT).as_posix() for p in found]


def run_pytest(tmp: Path) -> tuple[ET.Element, list[dict]]:
    records_dir = tmp / "records"
    records_dir.mkdir()
    report = tmp / "junit.xml"
    env = dict(os.environ, HONEYAPI_RESULTS_DIR=str(records_dir))
    subprocess.run(
        [sys.executable, "-m", "pytest", *test_files(), "-q", f"--junitxml={report}"],
        cwd=ROOT, env=env, check=False,
    )
    records = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(records_dir.glob("*.json"))]
    return ET.parse(report).getroot(), records


def outcomes(root: ET.Element) -> dict[str, tuple[str, str]]:
    """test id -> (PASS | FAIL | KNOWN | SKIP, message)."""
    result = {}
    for case in root.iter("testcase"):
        key = f"{case.get('classname').split('.')[-1]}.py::{case.get('name')}"
        status, message = "PASS", ""
        for child in case:
            if child.tag in ("failure", "error"):
                status, message = "FAIL", child.get("message", "")
            elif child.tag == "skipped":
                status = "KNOWN" if child.get("type") == "pytest.xfail" else "SKIP"
                message = child.get("message", "")
        result[key] = (status, message)
    return result


def verdict(status: str, message: str) -> str:
    if status == "KNOWN":
        found = re.findall(r"G-\d\d", message)
        return f"FAIL (known defect {', '.join(found) or '?'})"
    return {"PASS": "PASS", "FAIL": "**FAIL**", "SKIP": "SKIPPED"}[status]


def cell(value) -> str:
    if isinstance(value, list):
        value = "; ".join(str(v) for v in value)
    return str(value).replace("|", "\\|").replace("\n", " ")


def build_rows(results: dict, records: list[dict]) -> list[dict]:
    rows, recorded = [], set()
    for entry in records:
        status, message = results[entry["test"]]
        recorded.add(entry["test"])
        rows.append({**entry, "verdict": verdict(status, message)})

    # Tests without a record (known defects, parametrized variants): one row per group.
    groups: dict[tuple[str, str, str], list[tuple[str, str]]] = {}
    for key, (status, message) in results.items():
        if key in recorded:
            continue
        file, name = key.split("::", 1)
        case = "T-final" if "tfinal" in file else "T6" if "t6" in file or "_t6_" in name else "Baseline"
        function = name.split("[", 1)[0]
        groups.setdefault((case, f"{file}::{function}", verdict(status, message)), []).append((status, message))
    for (case, test, shown), members in groups.items():
        status, message = members[0]
        expected = test.split("::")[1].removeprefix("test_").replace("_", " ")
        actual = message if status != "PASS" else "as expected"
        rows.append({"case": case, "test": test, "input": f"{len(members)} test(s)", "expected": expected,
                     "actual": actual.removeprefix("reason: "), "evidence": [test], "verdict": shown})
    return sorted(rows, key=lambda r: (CASE_ORDER.index(r["case"]), r["test"], r["verdict"]))


def render(rows: list[dict], commit: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# HoneyAPI Test Results: mandatory evaluation cases",
        "",
        f"Generated {stamp} from commit `{commit}` by `python tools/record_results.py`. Do not edit by hand.",
        "",
        "Request ids are random per run, so evidence cites test ids, fixture line numbers and "
        "fingerprint ids, which are stable.",
        "",
        "## Summary",
        "",
        "| Case | Passing rows | Unexpected failures | Known-defect rows |",
        "|---|---|---|---|",
    ]
    for case in CASE_ORDER:
        mine = [r for r in rows if r["case"] == case]
        if not mine:
            lines.append(f"| {case} | not run | | |")
            continue
        known = sum(r["verdict"].startswith("FAIL (known") for r in mine)
        failed = sum(r["verdict"] == "**FAIL**" for r in mine)
        passed = sum(r["verdict"] == "PASS" for r in mine)
        lines.append(f"| {case} | {passed} | {failed} | {known} |")
    for case in CASE_ORDER:
        mine = [r for r in rows if r["case"] == case]
        if not mine:
            continue
        lines += ["", f"## {case}", "", "| Case | Input | Expected | Actual | Evidence | Pass/Fail |",
                  "|---|---|---|---|---|---|"]
        for r in mine:
            evidence = [f"`{r['test']}`"] + [e for e in r["evidence"] if e != r["test"]]
            lines.append("| " + " | ".join(cell(v) for v in (
                r["case"], r["input"], r["expected"], r["actual"], evidence, r["verdict"])) + " |")
    return "\n".join(lines) + "\n"


def main() -> int:
    commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                            capture_output=True, text=True, check=False).stdout.strip() or "unknown"
    with tempfile.TemporaryDirectory() as tmp:
        root, records = run_pytest(Path(tmp))
    results = outcomes(root)
    rows = build_rows(results, records)
    OUT_FILE.parent.mkdir(exist_ok=True)
    OUT_FILE.write_text(render(rows, commit), encoding="utf-8", newline="\n")
    failed = [k for k, (status, _) in results.items() if status == "FAIL"]
    print(f"{len(results)} tests, {len(failed)} unexpected failure(s) -> {OUT_FILE.relative_to(ROOT)}")
    return 1 if failed or not results else 0


if __name__ == "__main__":
    sys.exit(main())
