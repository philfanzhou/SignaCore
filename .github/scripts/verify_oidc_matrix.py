#!/usr/bin/env python3
"""Require a complete, passing database report and the exact OIDC case inventory."""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET


NS = {"t": "http://microsoft.com/schemas/VisualStudio/TeamTest/2010"}
REPORT = "signacore-database-contracts.trx"
PROVENANCE = "provenance.json"
CLASSES = (
    "SignaCore.Tests.Integration.OidcAttackRateLimitDatabaseContractTests",
    "SignaCore.Tests.Integration.OidcSensitiveCanaryMatrixDatabaseContractTests",
    "SignaCore.Tests.Integration.OidcNamedRevocationDatabaseContractTests",
)
MANIFEST = Path(__file__).with_name("oidc-matrix-cases.json")


class InvalidReport(Exception):
    """A report cannot establish successful execution."""


def read_report(path: Path) -> dict[str, list[tuple[str, str]]]:
    root = ET.parse(path).getroot()
    if root.tag != f"{{{NS['t']}}}TestRun":
        raise InvalidReport

    definitions = {}
    for definition in root.findall("t:TestDefinitions/t:UnitTest", NS):
        test_id = definition.get("id")
        method = definition.find("t:TestMethod", NS)
        if not test_id or test_id in definitions or method is None:
            raise InvalidReport
        definitions[test_id] = (method.get("className"), definition.get("name"))

    results = root.findall("t:Results/t:UnitTestResult", NS)
    seen = set()
    classes: dict[str, list[tuple[str, str]]] = {}
    for result in results:
        test_id = result.get("testId")
        if test_id not in definitions or test_id in seen:
            raise InvalidReport
        seen.add(test_id)
        class_name, name = definitions[test_id]
        if not class_name or not name or name != result.get("testName"):
            raise InvalidReport
        classes.setdefault(class_name, []).append((name, result.get("outcome", "")))
    if not results or seen != definitions.keys():
        raise InvalidReport

    summary = root.find("t:ResultSummary", NS)
    counters = root.find("t:ResultSummary/t:Counters", NS)
    if summary is None or summary.get("outcome") not in ("Completed", "Passed") or counters is None:
        raise InvalidReport
    # A run-level error or incomplete execution must fail even when target rows passed.
    for key in ("total", "executed", "passed"):
        if int(counters.get(key, "-1")) != len(results):
            raise InvalidReport
    if any(int(value) != 0 for key, value in counters.attrib.items()
           if key not in ("total", "executed", "passed")):
        raise InvalidReport
    if any(result.get("outcome") != "Passed" for result in results):
        raise InvalidReport
    return classes


def verify_provenance(
    directory: Path,
    *,
    shard: int,
    shards: int,
    expected_commit: str | None,
    expected_run_id: str | None,
) -> None:
    try:
        data = json.loads((directory / PROVENANCE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise InvalidReport
    if not isinstance(data, dict) or data.get("schema") != 1:
        raise InvalidReport
    if (data.get("kind") != "database-contract"
            or data.get("shard") != shard
            or data.get("shards") != shards):
        raise InvalidReport
    commit = data.get("commit")
    run_id = data.get("runId")
    if commit is not None and (not isinstance(commit, str) or not commit):
        raise InvalidReport
    if run_id is not None and (not isinstance(run_id, str) or not run_id):
        raise InvalidReport
    if expected_commit is not None and commit != expected_commit:
        raise InvalidReport
    if expected_run_id is not None and run_id != expected_run_id:
        raise InvalidReport


def verify(
    directory: Path,
    shards: int = 1,
    expected_commit: str | None = None,
    expected_run_id: str | None = None,
) -> int:
    if (expected_commit is None) != (expected_run_id is None):
        raise InvalidReport
    if expected_commit is not None and (not expected_commit or not expected_run_id):
        raise InvalidReport
    expected = json.loads(MANIFEST.read_text())
    if set(expected) != set(CLASSES) or any(
        not names or len(names) != len(set(names))
        or any(not name.startswith(class_name + ".") for name in names)
        for class_name, names in expected.items()
    ):
        raise InvalidReport
    if not isinstance(shards, int) or isinstance(shards, bool) or shards < 1:
        raise InvalidReport

    if shards == 1:
        paths = list(directory.rglob(REPORT))
        if len(paths) != 1:
            print(f"OIDC matrix: reports={len(paths)} expected=1 status=invalid")
            return 1
        report_paths = paths
    else:
        report_paths = [
            directory / f"database-contract-shard-{index}" / REPORT
            for index in range(1, shards + 1)
        ]
        paths = list(directory.rglob(REPORT))
        if (len(paths) != shards
                or {path.resolve() for path in paths}
                != {path.resolve() for path in report_paths}
                or any(not path.is_file() for path in report_paths)):
            print(f"OIDC matrix: reports={len(paths)} expected={shards} status=invalid")
            return 1

    if shards != 1:
        for index, path in enumerate(report_paths, start=1):
            verify_provenance(
                path.parent,
                shard=index,
                shards=shards,
                expected_commit=expected_commit,
                expected_run_id=expected_run_id,
            )

    report: dict[str, list[tuple[str, str]]] = {}
    seen: set[tuple[str, str]] = set()
    for path in report_paths:
        shard_report = read_report(path)
        for class_name, rows in shard_report.items():
            for name, outcome in rows:
                key = (class_name, name)
                if key in seen:
                    raise InvalidReport
                seen.add(key)
                report.setdefault(class_name, []).append((name, outcome))

    valid = True
    for class_name in CLASSES:
        rows = report.get(class_name, [])
        actual = Counter(name for name, _ in rows)
        wanted = Counter(expected[class_name])
        missing = sum((wanted - actual).values())
        unexpected = sum((actual - wanted).values())
        passed = sum(outcome == "Passed" for _, outcome in rows)
        matches = missing == unexpected == 0 and passed == len(rows)
        valid &= matches
        # Only trusted class names, counts and fixed statuses may reach the log.
        print(f"{class_name}: expected={len(wanted)} executed={len(rows)} "
              f"passed={passed} skipped=0 failed=0 missing={missing} unexpected={unexpected} "
              f"status={'passed' if matches else 'invalid'}")
    return 0 if valid else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", type=Path)
    parser.add_argument("--shards", type=int, default=1,
                        help="Number of database-contract-shard-N report directories.")
    parser.add_argument("--expected-commit",
                        help="Require each shard provenance to match this commit.")
    parser.add_argument("--expected-run-id",
                        help="Require each shard provenance to match this workflow run.")
    args = parser.parse_args()
    try:
        return verify(args.reports, args.shards, args.expected_commit, args.expected_run_id)
    except Exception:
        # XML, paths, case names, exception text and test output may contain secrets.
        # Unexpected validator errors also fail closed without a traceback.
        print("OIDC matrix: status=invalid", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
