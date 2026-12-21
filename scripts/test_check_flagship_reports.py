"""Tests for the independent flagship report validator."""

import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("check-flagship-reports.py")
SPEC = importlib.util.spec_from_file_location("check_flagship_reports", SCRIPT)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


def control_report(requirements):
    return {
        "verdict": "BEHAVIOR_PASS",
        "checks": [
            {
                "requirement_id": "SEP41-" + requirement,
                "status": "PASS",
                "passed": True,
            }
            for requirement in requirements
        ],
    }


def parity_report(custom_target, defective=False):
    expected = checker.PARITY.copy()
    if defective:
        expected["allowance_expiry_enforcement"] = "UNEXPECTED_DIVERGENCE"
    entries = [
        {
            "scenario": scenario,
            "status": status,
            "sac_outcome": "SUCCEEDED",
            "custom_outcome": "SUCCEEDED",
        }
        for scenario, status in expected.items()
    ]
    if defective:
        expiry = next(
            entry
            for entry in entries
            if entry["scenario"] == "allowance_expiry_enforcement"
        )
        expiry["custom_outcome"] = {
            "EXPIRED_ALLOWANCE_SPENT": {
                "expiration_ledger": 520,
                "spend_ledger": 521,
                "reported_allowance": 90,
                "amount": 10,
                "sender_before": 500,
                "sender_after": 490,
                "recipient_before": 0,
                "recipient_after": 10,
            }
        }
    return {"custom_target": custom_target, "entries": entries}


def valid_reports(wasm):
    behavior = checker.BEHAVIOR
    auth = checker.AUTH
    control = parity_report("ReferenceSep41Token")
    defective = parity_report("DefectiveSep41Token", defective=True)
    mutants = {
        "DefectiveSep41Token": ["ALLOWANCE-BOUNDARY-09"],
        "MissingEventsToken": (
            "TRANSFER-01 TRANSFER-ZERO-02 TRANSFER-SELF-03 APPROVE-04 "
            "TRANSFER-FROM-08 BURN-11 BURN-FROM-12 MUXED-TRANSFER-16"
        ).split(),
        "WrongEventPayloadToken": (
            "TRANSFER-01 TRANSFER-ZERO-02 TRANSFER-SELF-03 "
            "TRANSFER-FROM-08 MUXED-TRANSFER-16"
        ).split(),
        "NegativeAmountToken": ["NEGATIVE-AMOUNT-13"],
        "WrongBalanceMutationToken": [
            "TRANSFER-01",
            "TRANSFER-SELF-03",
            "MUXED-TRANSFER-16",
        ],
        "WrongAllowanceMutationToken": [
            "TRANSFER-FROM-08",
            "ALLOWANCE-BOUNDARY-09",
        ],
        "AcceptsPastApproveToken": ["APPROVE-PAST-LEDGER-06"],
    }
    isolated_defects = [
        {
            "target_name": target,
            "defect_caught": True,
            "verdict": "BEHAVIOR_FAIL",
            "actual_failed_requirements": [
                "SEP41-" + requirement for requirement in requirements
            ],
            "diagnostics": [
                {
                    "requirement_id": "SEP41-" + requirement,
                    "status": "FAIL",
                    "passed": False,
                }
                for requirement in requirements
            ],
        }
        for target, requirements in mutants.items()
    ]
    auth_checks = [
        {
            "requirement_id": "SEP41-" + requirement,
            "status": "FAIL",
            "passed": False,
        }
        for requirement in auth
    ]
    verify_report = {
        "overall_passed": True,
        "summary": {
            "controls_passed": True,
            "authorization_enforcement_verified": True,
            "isolated_defects_caught": True,
            "external_wasm_verified": True,
            "sac_parity_verified": True,
        },
        "controls": {
            name: control_report(behavior)
            for name in ("sac_v2", "reference_vec_events", "reference_map_events")
        },
        "authorization": {
            name: control_report(auth) for name in ("sac_v2", "reference")
        },
        "isolated_defects": isolated_defects,
        "external_wasm": {
            "verdict": "INTERFACE_VALID",
            "wasm_sha256": hashlib.sha256(wasm.read_bytes()).hexdigest(),
            "live_read_probes": [
                {"probe": name, "passed": True}
                for name in ("decimals", "name", "symbol", "balance", "allowance")
            ],
        },
        "parity": {
            "reference_vs_sac": control,
            "defective_vs_sac": defective,
        },
    }
    verify_report["authorization"]["missing_auth_mutant"] = {
        "verdict": "BEHAVIOR_FAIL",
        "checks": auth_checks,
    }
    return {
        "verify-report.json": verify_report,
        "compare.sarif.json": {
            "version": "2.1.0",
            "runs": [
                {
                    "results": [
                        {
                            "ruleId": "SEP41-ALLOWANCE-BOUNDARY-09",
                            "level": "error",
                        }
                    ]
                }
            ],
        },
        "parity-control.json": control,
        "parity-defective.json": defective,
    }


class CheckFlagshipReportsTests(unittest.TestCase):
    def make_fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        reports = Path(temporary.name)
        wasm = reports / "reference.wasm"
        wasm.write_bytes(b"synthetic wasm fixture")
        for name, value in valid_reports(wasm).items():
            (reports / name).write_text(json.dumps(value), encoding="utf8")
        return reports, wasm

    def read_report(self, reports):
        path = reports / "verify-report.json"
        return json.loads(path.read_text(encoding="utf8"))

    def write_report(self, reports, report):
        (reports / "verify-report.json").write_text(
            json.dumps(report), encoding="utf8"
        )

    def test_valid_synthetic_reports_pass(self):
        reports, wasm = self.make_fixture()
        checker.verify(reports, wasm)

    def test_check_control_rejects_missing_requirement_wrong_verdict_and_failed_check(
        self,
    ):
        for mutation in ("missing_requirement", "wrong_verdict", "failed_check"):
            with self.subTest(mutation=mutation):
                report = control_report(checker.BEHAVIOR)
                if mutation == "missing_requirement":
                    report["checks"].pop()
                elif mutation == "wrong_verdict":
                    report["verdict"] = "BEHAVIOR_FAIL"
                else:
                    report["checks"][0]["passed"] = False
                with self.assertRaises(ValueError):
                    checker.check_control(report, checker.BEHAVIOR)

    def test_check_parity_rejects_missing_scenario_wrong_status_and_mutated_deltas(
        self,
    ):
        for mutation in (
            "missing_scenario",
            "wrong_status",
            "ledger_delta",
            "balance_delta",
        ):
            with self.subTest(mutation=mutation):
                control = parity_report("ReferenceSep41Token")
                defective = parity_report("DefectiveSep41Token", defective=True)
                expiry = next(
                    entry
                    for entry in defective["entries"]
                    if entry["scenario"] == "allowance_expiry_enforcement"
                )
                if mutation == "missing_scenario":
                    defective["entries"].pop()
                elif mutation == "wrong_status":
                    expiry["status"] = "MATCH"
                elif mutation == "ledger_delta":
                    expiry["custom_outcome"]["EXPIRED_ALLOWANCE_SPENT"][
                        "spend_ledger"
                    ] = 520
                else:
                    expiry["custom_outcome"]["EXPIRED_ALLOWANCE_SPENT"][
                        "sender_after"
                    ] = 500
                with self.assertRaises(ValueError):
                    checker.check_parity(control, defective)

    def test_verify_rejects_wasm_hash_mismatch(self):
        reports, wasm = self.make_fixture()
        report = self.read_report(reports)
        report["external_wasm"]["wasm_sha256"] = "0" * 64
        self.write_report(reports, report)
        with self.assertRaises(ValueError):
            checker.verify(reports, wasm)

    def test_verify_rejects_wrong_sarif_level_or_rule_id(self):
        for field, value in (("level", "warning"), ("ruleId", "OTHER-RULE")):
            with self.subTest(field=field):
                reports, wasm = self.make_fixture()
                path = reports / "compare.sarif.json"
                sarif = json.loads(path.read_text(encoding="utf8"))
                sarif["runs"][0]["results"][0][field] = value
                path.write_text(json.dumps(sarif), encoding="utf8")
                with self.assertRaises(ValueError):
                    checker.verify(reports, wasm)

    def test_verify_rejects_missing_behavioral_mutant(self):
        reports, wasm = self.make_fixture()
        report = self.read_report(reports)
        report["isolated_defects"].pop()
        self.write_report(reports, report)
        with self.assertRaises(ValueError):
            checker.verify(reports, wasm)


if __name__ == "__main__":
    unittest.main()
