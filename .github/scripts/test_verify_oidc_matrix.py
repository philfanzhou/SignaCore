"""Synthetic CLI acceptance tests; no database, network or third-party modules."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

import verify_oidc_matrix as gate


CANARY = "synthetic-value-must-not-reach-validator-output"
COMMIT = "a" * 40
RUN_ID = "1234567890"


def element(parent, tag, **attributes):
    return ET.SubElement(parent, f"{{{gate.NS['t']}}}{tag}", attributes)


def report(cases):
    root = ET.Element(f"{{{gate.NS['t']}}}TestRun")
    definitions = element(root, "TestDefinitions")
    results = element(root, "Results")
    for class_name, names in cases.items():
        for name in names:
            test_id = str(len(results))
            definition = element(definitions, "UnitTest", id=test_id, name=name)
            element(definition, "TestMethod", className=class_name)
            result = element(results, "UnitTestResult", testId=test_id,
                             testName=name, outcome="Passed")
            output = element(result, "Output")
            element(output, "StdOut").text = CANARY
            error = element(output, "ErrorInfo")
            element(error, "Message").text = CANARY
            element(error, "StackTrace").text = CANARY
    summary = element(root, "ResultSummary", outcome="Completed")
    element(summary, "Counters", total=str(len(results)), executed=str(len(results)),
            passed=str(len(results)), failed="0", notExecuted="0")
    return root


class MatrixGateTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.cases = json.loads(gate.MANIFEST.read_text())
        self.integration = report(self.cases)

    def check(self, succeeds=False, raw=None, omit=False, duplicate=False, script=None):
        path = self.directory / gate.REPORT
        if not omit:
            ET.ElementTree(self.integration).write(path, encoding="utf-8", xml_declaration=True)
        if raw is not None:
            path.write_text(raw)
        if duplicate:
            nested = self.directory / "nested"
            nested.mkdir()
            (nested / gate.REPORT).write_bytes(path.read_bytes())
        result = subprocess.run(
            [sys.executable, str(script or Path(gate.__file__)), str(self.directory)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode == 0, succeeds)
        self.assertNotIn(CANARY, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stdout + result.stderr)

    def test_complete_inventory_passes(self):
        self.assertEqual([len(self.cases[c]) for c in gate.CLASSES], [33, 13, 5])
        self.check(succeeds=True)

    def test_missing_report_fails(self):
        self.check(omit=True)

    def test_missing_each_class_fails(self):
        for class_name in gate.CLASSES:
            with self.subTest(class_name=class_name):
                self.integration = report({c: n for c, n in self.cases.items() if c != class_name})
                self.check()

    def test_non_passing_results_fail(self):
        for outcome in ("NotExecuted", "Skipped", "Failed", "Aborted", "Timeout", "", CANARY):
            with self.subTest(outcome=outcome):
                self.integration = report(self.cases)
                self.integration.find("t:Results/t:UnitTestResult", gate.NS).set("outcome", outcome)
                self.check()

    def test_malformed_or_wrong_schema_fails(self):
        for raw in ("", "<" + CANARY, "<TestRun/>", '<TestRun xmlns="urn:wrong"/>'):
            with self.subTest(raw=raw):
                self.check(raw=raw)

    def test_duplicate_report_fails(self):
        self.check(duplicate=True)

    def test_missing_case_or_same_count_replacement_fails(self):
        for replacement in (None, CANARY, self.cases[gate.CLASSES[0]][1]):
            with self.subTest(replacement=replacement):
                cases = copy.deepcopy(self.cases)
                cases[gate.CLASSES[0]].pop(0)
                if replacement is not None:
                    cases[gate.CLASSES[0]].append(replacement)
                self.integration = report(cases)
                self.check()

    def test_extra_case_fails(self):
        self.cases[gate.CLASSES[0]].append(CANARY)
        self.integration = report(self.cases)
        self.check()

    def test_unexecuted_definition_fails(self):
        results = self.integration.find("t:Results", gate.NS)
        results.remove(results[0])
        self.check()

    def test_duplicate_or_unknown_result_id_fails(self):
        for test_id in ("1", CANARY):
            with self.subTest(test_id=test_id):
                self.integration = report(self.cases)
                self.integration.find("t:Results/t:UnitTestResult", gate.NS).set("testId", test_id)
                self.check()

    def test_result_name_must_match_definition(self):
        self.integration.find("t:Results/t:UnitTestResult", gate.NS).set("testName", CANARY)
        self.check()

    def test_failed_summary_or_inconsistent_counters_fail(self):
        for attribute, value in (("outcome", "Failed"), ("total", "49"),
                                 ("executed", "47"), ("passed", "47"),
                                 ("failed", "1"), ("notExecuted", "1"), ("total", CANARY)):
            with self.subTest(attribute=attribute):
                self.integration = report(self.cases)
                path = "t:ResultSummary" if attribute == "outcome" else "t:ResultSummary/t:Counters"
                self.integration.find(path, gate.NS).set(attribute, value)
                self.check()

    def test_missing_summary_fails(self):
        self.integration.remove(self.integration.find("t:ResultSummary", gate.NS))
        self.check()

    def test_validator_exception_fails_without_disclosing_details(self):
        script = self.directory / "verify_oidc_matrix.py"
        script.write_text(Path(gate.__file__).read_text())
        # An invalid manifest type raises an unexpected TypeError inside the validator.
        (self.directory / gate.MANIFEST.name).write_text(json.dumps({c: None for c in gate.CLASSES}))
        self.check(script=script)

    def run_validator(self, *arguments):
        result = subprocess.run(
            [sys.executable, str(Path(gate.__file__)), *arguments],
            capture_output=True, text=True, check=False,
        )
        self.assertNotIn(CANARY, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stdout + result.stderr)
        return result

    def write_shard_report(self, index, cases, shards=4, provenance=None):
        directory = self.directory / f"database-contract-shard-{index}"
        directory.mkdir(parents=True, exist_ok=True)
        ET.ElementTree(report(cases)).write(
            directory / gate.REPORT, encoding="utf-8", xml_declaration=True)
        data = {"schema": 1, "kind": "database-contract", "commit": COMMIT,
                "runId": RUN_ID, "shard": index, "shards": shards}
        if isinstance(provenance, dict):
            data.update(provenance)
        (directory / gate.PROVENANCE).write_text(
            json.dumps(data), encoding="utf-8")

    @staticmethod
    def shard_cases():
        cases = json.loads(gate.MANIFEST.read_text())
        first, second, third = (cases[class_name] for class_name in gate.CLASSES)
        return [
            {gate.CLASSES[0]: first[:20]},
            {gate.CLASSES[0]: first[20:]},
            {gate.CLASSES[1]: second},
            {gate.CLASSES[2]: third},
        ]

    def write_shards(self, cases_per_shard):
        for index, cases in enumerate(cases_per_shard, start=1):
            self.write_shard_report(index, cases, shards=len(cases_per_shard))

    def test_sharded_reports_pass_when_inventory_is_complete(self):
        self.write_shards(self.shard_cases())
        result = self.run_validator(str(self.directory), "--shards", "4")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("status=passed", result.stdout)

    def test_sharded_layout_fails_without_shards_flag(self):
        self.write_shards(self.shard_cases())
        self.assertNotEqual(self.run_validator(str(self.directory)).returncode, 0)

    def test_missing_duplicate_or_extra_shard_report_fails(self):
        cases = self.shard_cases()
        self.write_shards(cases)
        (self.directory / "database-contract-shard-4" / gate.REPORT).unlink()
        self.assertNotEqual(
            self.run_validator(str(self.directory), "--shards", "4").returncode, 0)
        self.write_shard_report(4, cases[3])
        nested = self.directory / "database-contract-shard-4" / "nested"
        nested.mkdir()
        (nested / gate.REPORT).write_bytes(
            (self.directory / "database-contract-shard-4" / gate.REPORT).read_bytes())
        self.assertNotEqual(
            self.run_validator(str(self.directory), "--shards", "4").returncode, 0)
        (nested / gate.REPORT).unlink()
        self.assertNotEqual(
            self.run_validator(str(self.directory), "--shards", "5").returncode, 0)
        self.assertNotEqual(
            self.run_validator(str(self.directory), "--shards", "0").returncode, 0)

    def test_duplicate_case_across_shards_fails(self):
        cases = self.shard_cases()
        cases[1][gate.CLASSES[0]].append(cases[0][gate.CLASSES[0]][0])
        self.write_shards(cases)
        self.assertNotEqual(
            self.run_validator(str(self.directory), "--shards", "4").returncode, 0)

    def test_non_passing_or_malformed_shard_report_fails(self):
        cases = self.shard_cases()
        self.write_shards(cases)
        path = self.directory / "database-contract-shard-3" / gate.REPORT
        tree = ET.parse(path)
        tree.find("t:Results/t:UnitTestResult", gate.NS).set("outcome", "Skipped")
        tree.write(path, encoding="utf-8", xml_declaration=True)
        self.assertNotEqual(
            self.run_validator(str(self.directory), "--shards", "4").returncode, 0)
        path.write_text("<" + CANARY)
        self.assertNotEqual(
            self.run_validator(str(self.directory), "--shards", "4").returncode, 0)

    def test_shard_provenance_is_required_and_matches_run(self):
        cases = self.shard_cases()
        self.write_shards(cases)
        passing = self.run_validator(str(self.directory), "--shards", "4",
                                     "--expected-commit", COMMIT, "--expected-run-id", RUN_ID)
        self.assertEqual(passing.returncode, 0, passing.stdout + passing.stderr)
        for label, index, overrides in (
            ("wrong-commit", 2, {"commit": "old-commit"}),
            ("wrong-run", 3, {"runId": "old-run"}),
            ("wrong-kind", 4, {"kind": "integration"}),
            ("wrong-shard", 1, {"shard": 9}),
            ("wrong-shards", 2, {"shards": 9}),
            ("missing-commit", 3, {"commit": ""}),
        ):
            with self.subTest(label=label):
                self.write_shard_report(index, cases[index - 1], shards=4, provenance=overrides)
                result = self.run_validator(str(self.directory), "--shards", "4",
                                            "--expected-commit", COMMIT, "--expected-run-id", RUN_ID)
                self.assertNotEqual(result.returncode, 0)
                self.write_shard_report(index, cases[index - 1], shards=4)
        self.assertNotEqual(
            self.run_validator(str(self.directory), "--shards", "4",
                               "--expected-commit", "b" * 40, "--expected-run-id", RUN_ID).returncode, 0)
        self.assertNotEqual(
            self.run_validator(str(self.directory), "--shards", "4",
                               "--expected-commit", COMMIT).returncode, 0)
        (self.directory / "database-contract-shard-2" / gate.PROVENANCE).unlink()
        self.assertNotEqual(
            self.run_validator(str(self.directory), "--shards", "4").returncode, 0)

    def test_local_shard_provenance_allows_empty_commit_only_without_expected_flags(self):
        cases = self.shard_cases()
        self.write_shards(cases)
        self.write_shard_report(1, cases[0], shards=4,
                                provenance={"commit": None, "runId": None})
        self.assertEqual(
            self.run_validator(str(self.directory), "--shards", "4").returncode, 0)
        self.assertNotEqual(
            self.run_validator(str(self.directory), "--shards", "4",
                               "--expected-commit", COMMIT,
                               "--expected-run-id", RUN_ID).returncode, 0)


if __name__ == "__main__":
    unittest.main()
