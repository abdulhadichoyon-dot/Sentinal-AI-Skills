import json
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from adapters.cloudflare_to_sentinel import cloudflare_to_sentinel
from adapters.sentinel_to_cloudflare import sentinel_to_cloudflare
from sentinel_core.cloudflare_validation import validate_cloudflare_coverage_ledger, validate_cloudflare_findings
from sentinel_core.engine import run_cloudflare_audit

ROOT = Path(__file__).resolve().parents[1]


def scope_for(root: Path):
    now = datetime.now(timezone.utc)
    return {
        "scope_id": "scope-cloudflare-test",
        "asset_id": "authorized-fixture",
        "owner": "fixture-owner",
        "authorizer": "fixture-authorizer",
        "methods": ["source_review", "static_analysis"],
        "asset_root": str(root),
        "in_scope_paths": ["."],
        "exclusions": [],
        "valid_from": (now - timedelta(minutes=1)).isoformat(),
        "valid_until": (now + timedelta(minutes=10)).isoformat(),
        "evidence_ref": "approval-record-cloudflare-test",
    }


def findings_fixture():
    return [
        {
            "verdict": "confirmed", "fingerprint": "a-confirmed", "title": "Confirmed boundary issue",
            "description": "A controlled fixture reaches a protected operation.",
            "root_cause": "The fixture omits the ownership check.", "intended_behavior": "Only the owner may update.",
            "trace": [{"kind": "entrypoint", "file": "src/app.py", "line": 10, "scope": "update", "description": "Input enters the operation."}],
            "evidence": [{"file": "src/app.py", "line": 10, "description": "The check is absent."}],
            "conditions": [], "execution": {"attacker_perspective": "A normal fixture user", "payloads": ["id"], "instructions": ["Submit id"], "observed_result": "Protected fixture object changes."},
            "remediation": {"strategy": "Check ownership before update."},
            "severity": {"likelihood": {"score": "medium", "reason": "Reachable in fixture."}, "impact": {"score": "medium", "reason": "One object."}, "overall_severity": "medium"},
            "confidence": {"score": "high", "reason": "Independently reproduced."},
        },
        {
            "verdict": "needs_validation", "fingerprint": "b-needs-validation", "title": "Deployment-dependent boundary",
            "description": "A source path may cross a boundary.", "claimed_root_cause": "The deployment wrapper is not present.",
            "trace": [{"kind": "sink", "file": "src/parser.py", "line": 20, "scope": "parse", "description": "Input reaches parser."}],
            "evidence": [{"file": "src/parser.py", "line": 20, "description": "Source evidence only."}],
            "blockers": ["Deployment wrapper is unavailable."], "validation_plan": {"local": "Use an approved fixture."},
        },
        {
            "verdict": "rejected", "fingerprint": "c-rejected", "title": "Refuted route claim",
            "description": "The candidate does not survive source review.", "claimed_root_cause": "The route was claimed to bypass auth.",
            "trace": [{"kind": "sink", "file": "src/router.py", "line": 30, "scope": "route", "description": "Route is checked."}],
            "evidence": [{"file": "src/router.py", "line": 30, "description": "The auth wrapper is present."}],
            "reason": "All routes pass through the authorization wrapper.",
        },
    ]


def ledger_fixture():
    refs = {"surface": "src/app.py#update", "boundary": "src/auth.py#owner", "subsystem": "fixture", "attack_class": "ATTACK-CLASSES.md#Access control"}
    return [{
        "coverage_id": "src%2Fapp.py%23update::src%2Fauth.py%23owner::fixture::ATTACK-CLASSES.md%23Access%20control", "canonical_refs": refs, "surface": "Update route", "boundary": "Ownership", "subsystem": "API", "attack_class": "Access control",
        "starting_paths": ["src/app.py"], "ordinary_attack_class_block": "ATTACK-CLASSES.md#Access control", "selected_companion_blocks": [], "excluded_blocks": [],
        "prior_status": "new", "attempts": [], "wave": 1, "status": "planned", "agent_id": None, "reviewed_paths": [], "local_checks": [], "result_fingerprints": [], "unresolved": [],
    }]


class CloudflareMergeTests(unittest.TestCase):
    def test_invalid_scope_refuses_before_runner(self):
        called = []
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bad = scope_for(root); bad["evidence_ref"] = "replace_with_real_owner_approval_reference"
            with self.assertRaisesRegex(ValueError, "actual authorization"):
                run_cloudflare_audit(bad, root, runner=lambda **_: called.append(True))
        self.assertEqual(called, [])

    def test_valid_scope_without_attestation_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            result = run_cloudflare_audit(scope_for(root), root, runner=lambda **_: (_ for _ in ()).throw(AssertionError("must not run")))
        self.assertEqual(result["status"], "blocked")

    def test_verdict_mapping_and_native_validators(self):
        findings = findings_fixture()
        self.assertEqual(validate_cloudflare_findings(findings), [])
        self.assertEqual(validate_cloudflare_coverage_ledger(ledger_fixture()), [])
        verification = {"a-confirmed": {"independent": True, "decision": "confirmed", "validator_id": "reviewer-1"}}
        records = [cloudflare_to_sentinel(item, asset_id="asset", source_ref="commit:test", verification=verification.get(item["fingerprint"])) for item in findings]
        self.assertEqual([r["verdict"] for r in records], ["confirmed", "needs_validation", "rejected"])
        self.assertEqual([r["status"] for r in records], ["confirmed", "needs_validation", "rejected"])
        self.assertEqual(records[0]["validator"]["independent"], True)

    def test_confirmed_import_requires_verification_and_preserves_locations(self):
        with self.assertRaisesRegex(ValueError, "independent verification"):
            cloudflare_to_sentinel(findings_fixture()[0], asset_id="asset", source_ref="commit:test")
        record = cloudflare_to_sentinel(
            findings_fixture()[0], asset_id="asset", source_ref="commit:test",
            verification={"independent": True, "decision": "confirmed", "validator_id": "reviewer-1"},
        )
        self.assertEqual(record["evidence"][0]["kind"], "source_location")
        self.assertEqual(record["evidence"][0]["path"], "src/app.py")
        self.assertEqual(record["evidence"][0]["start_line"], 10)
        self.assertNotIn("Input enters", record["evidence"][0]["description"])

    def test_reverse_export_requires_details_and_maps_locations(self):
        source = {
            "fingerprint": "a" * 64, "title": "Confirmed issue", "status": "confirmed", "verdict": "confirmed",
            "summary": "A source-grounded issue.", "severity": "medium", "confidence": "high",
            "evidence": [{"kind": "source_location", "description": "redacted", "source_ref": "commit:test", "path": "src/app.py", "start_line": 10, "redacted": True}],
        }
        with self.assertRaisesRegex(ValueError, "requires details"):
            sentinel_to_cloudflare(source)
        exported = sentinel_to_cloudflare(source, details={
            "root_cause": "Missing check.", "intended_behavior": "Check ownership.",
            "execution": {"attacker_perspective": "fixture user", "payloads": ["id"], "instructions": ["submit"], "observed_result": "protected object changed"},
            "remediation": {"strategy": "Add the check."},
            "severity": {"likelihood": {"score": "medium", "reason": "reachable"}, "impact": {"score": "medium", "reason": "limited"}, "overall_severity": "medium"},
            "confidence": {"score": "high", "reason": "independent source review"},
            "conditions": [],
        })
        self.assertEqual(exported["trace"][0]["file"], "src/app.py")
        self.assertEqual(exported["evidence"][0]["line"], 10)

    def test_multi_location_export_requires_ordered_trace(self):
        source = {
            "fingerprint": "b" * 64, "title": "Rejected issue", "status": "rejected", "verdict": "rejected",
            "summary": "A refuted claim.", "evidence": [
                {"kind": "source_location", "description": "redacted", "source_ref": "commit:test", "path": "src/handler.py", "start_line": 10, "redacted": True},
                {"kind": "source_location", "description": "redacted", "source_ref": "commit:test", "path": "src/auth.py", "start_line": 20, "redacted": True},
            ],
        }
        details = {"claimed_root_cause": "Claimed bypass.", "reason": "Authorization wrapper is present."}
        with self.assertRaisesRegex(ValueError, "ordered Cloudflare trace"):
            sentinel_to_cloudflare(source, details=details)
        exported = sentinel_to_cloudflare(source, details={**details, "trace": [
            {"kind": "entrypoint", "file": "src/handler.py", "line": 10, "scope": "request", "description": "Request enters."},
            {"kind": "sink", "file": "src/auth.py", "line": 20, "scope": "authorization", "description": "Authorization is applied."},
        ]})
        self.assertEqual(exported["trace"][0]["kind"], "entrypoint")

    def test_native_validator_rejects_incomplete_findings_and_covered_units(self):
        incomplete = findings_fixture()[1].copy(); incomplete.pop("validation_plan")
        self.assertTrue(validate_cloudflare_findings([incomplete]))
        covered = ledger_fixture()[0].copy(); covered["status"] = "covered"; covered["agent_id"] = None; covered["reviewed_paths"] = []; covered["local_checks"] = []
        self.assertTrue(validate_cloudflare_coverage_ledger([covered]))

    def test_runner_method_and_artifact_gates(self):
        class Runner:
            worker_id = "worker-1"
            launch_id = "launch-1"
            sandbox_receipt = {
                "verification_method": "external-supervisor", "supervisor_id": "test-supervisor", "worker_id": "worker-1", "launch_id": "launch-1", "scope_id": "scope-cloudflare-test", "asset_id": "authorized-fixture", "target_root": "PLACEHOLDER", "signature": "signed",
                "os_enforced": True, "network_isolated": True, "unprivileged": True, "no_host_sockets": True,
                "no_credentials": True, "resource_limits": True, "read_only_target": True, "scratch_only": True, "cleanup_guaranteed": True,
            }
            def run(self, **kwargs):
                return {"findings": [], "coverage_ledger": ledger_fixture(), "report": "# report", "source_ref": "commit:test", "verification_records": {}}
        class ReceiptVerifier:
            verifier_id = "receipt-verifier-1"
            def verify(self, receipt):
                return receipt.get("signature") == "signed"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            Runner.sandbox_receipt["target_root"] = str(root)
            report_only = scope_for(root); report_only["methods"] = ["owner_report_import"]
            with self.assertRaisesRegex(ValueError, "source_review or static_analysis"):
                run_cloudflare_audit(report_only, root, runner=Runner())
            result = run_cloudflare_audit(scope_for(root), root, runner=Runner(), receipt_verifier=ReceiptVerifier())
            self.assertEqual(result["status"], "completed")
            self.assertIn("cloudflare-coverage-ledger.json", result["artifacts"])
            broken = Runner()
            broken.run = lambda **kwargs: {"findings": [], "report": "# report", "source_ref": "commit:test", "verification_records": {}}
            self.assertEqual(run_cloudflare_audit(scope_for(root), root, runner=broken, receipt_verifier=ReceiptVerifier())["status"], "incomplete")

    def test_receipt_and_independent_verifier_are_external_trust_boundaries(self):
        class Runner:
            worker_id = "worker-1"
            launch_id = "launch-1"
            sandbox_receipt = {"verification_method": "external-supervisor", "supervisor_id": "sup", "worker_id": "worker-1", "launch_id": "launch-1", "scope_id": "scope-cloudflare-test", "asset_id": "authorized-fixture", "signature": "bad", **{key: True for key in {"os_enforced", "network_isolated", "unprivileged", "no_host_sockets", "no_credentials", "resource_limits", "read_only_target", "scratch_only", "cleanup_guaranteed"}}}
            def run(self, **kwargs):
                return {"findings": findings_fixture(), "coverage_ledger": ledger_fixture(), "report": "# report", "source_ref": "commit:test"}
        class ReceiptVerifier:
            verifier_id = "trusted-receipt-verifier"
            def verify(self, receipt): return receipt.get("signature") == "good"
        class IndependentVerifier:
            verifier_id = "trusted-independent-verifier"
            def verify(self, fingerprint, finding): return {"independent": True, "decision": "confirmed", "validator_id": self.verifier_id}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); runner = Runner(); runner.sandbox_receipt["target_root"] = str(root)
            self.assertEqual(run_cloudflare_audit(scope_for(root), root, runner=runner, receipt_verifier=ReceiptVerifier(), independent_verifier=IndependentVerifier())["status"], "blocked")
            runner.sandbox_receipt["signature"] = "good"
            result = run_cloudflare_audit(scope_for(root), root, runner=runner, receipt_verifier=ReceiptVerifier(), independent_verifier=IndependentVerifier())
            self.assertEqual(result["status"], "completed")

    def test_candidate_coverage_is_partial_and_unresolved_status_is_incomplete(self):
        candidate = ledger_fixture()[0].copy(); candidate["status"] = "candidate"; candidate["unresolved"] = ["validation budget exhausted"]
        from adapters.cloudflare_to_sentinel import cloudflare_ledger_to_sentinel
        converted = cloudflare_ledger_to_sentinel([candidate], run_id="run")
        self.assertEqual(converted["units"][0]["state"], "partial")

    def test_resolved_candidate_coverage_is_covered(self):
        candidate = ledger_fixture()[0].copy()
        candidate.update(status="candidate", unresolved=[], result_fingerprints=["a-confirmed"])
        from adapters.cloudflare_to_sentinel import cloudflare_ledger_to_sentinel
        converted = cloudflare_ledger_to_sentinel([candidate], run_id="run", final_dispositions={"a-confirmed"})
        self.assertEqual(converted["units"][0]["state"], "covered")

    def test_receipt_is_bound_to_authorized_launch(self):
        class Runner:
            worker_id = "worker-1"
            launch_id = "launch-1"
            sandbox_receipt = {"verification_method": "external-supervisor", "supervisor_id": "sup", "worker_id": "worker-1", "launch_id": "launch-1", "scope_id": "scope-cloudflare-test", "asset_id": "authorized-fixture", "target_root": "wrong", **{key: True for key in {"os_enforced", "network_isolated", "unprivileged", "no_host_sockets", "no_credentials", "resource_limits", "read_only_target", "scratch_only", "cleanup_guaranteed"}}}
            def run(self, **kwargs):
                raise AssertionError("must not run")
        class ReceiptVerifier:
            verifier_id = "receipt-verifier"
            def verify(self, receipt): return True
        with tempfile.TemporaryDirectory() as temp:
            result = run_cloudflare_audit(scope_for(Path(temp)), Path(temp), runner=Runner(), receipt_verifier=ReceiptVerifier())
        self.assertEqual(result["status"], "blocked")

    def test_negative_independent_decision_does_not_confirm_finding(self):
        class Runner:
            worker_id = "worker-1"; launch_id = "launch-1"
            sandbox_receipt = {"verification_method": "external-supervisor", "supervisor_id": "sup", "worker_id": "worker-1", "launch_id": "launch-1", "scope_id": "scope-cloudflare-test", "asset_id": "authorized-fixture", **{key: True for key in {"os_enforced", "network_isolated", "unprivileged", "no_host_sockets", "no_credentials", "resource_limits", "read_only_target", "scratch_only", "cleanup_guaranteed"}}}
            def run(self, **kwargs):
                return {"findings": findings_fixture(), "coverage_ledger": ledger_fixture(), "report": "# report", "source_ref": "commit:test"}
        class ReceiptVerifier:
            verifier_id = "receipt-verifier"
            def verify(self, receipt): return True
        class IndependentVerifier:
            verifier_id = "reviewer"
            def verify(self, fingerprint, finding): return {"independent": True, "decision": "rejected", "validator_id": self.verifier_id}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            Runner.sandbox_receipt["target_root"] = str(root)
            result = run_cloudflare_audit(scope_for(root), root, runner=Runner(), receipt_verifier=ReceiptVerifier(), independent_verifier=IndependentVerifier())
        self.assertEqual(result["status"], "incomplete")

    def test_conditions_and_traces_match_cloudflare_schema(self):
        finding = findings_fixture()[0].copy()
        self.assertEqual(validate_cloudflare_findings([finding]), [])
        finding["conditions"] = [{"kind": "deployment", "description": "unsupported"}]
        self.assertTrue(validate_cloudflare_findings([finding]))
        finding["conditions"] = []
        finding["trace"] = [{"kind": "propagation", "file": "src/app.py", "line": 10, "scope": "update", "description": "only propagation"}]
        self.assertTrue(validate_cloudflare_findings([finding]))

    def test_export_rejects_invalid_conditions_and_traces(self):
        source = {"fingerprint": "a" * 64, "title": "Confirmed issue", "status": "confirmed", "verdict": "confirmed", "summary": "A source-grounded issue.", "evidence": [{"path": "src/app.py", "start_line": 10}]}
        details = {"root_cause": "Missing check.", "intended_behavior": "Check ownership.", "execution": {"payloads": ["id"], "observed_result": "changed"}, "remediation": {"strategy": "Add check."}, "severity": {"likelihood": {"score": "medium", "reason": "r"}, "impact": {"score": "medium", "reason": "i"}, "overall_severity": "medium"}, "confidence": {"score": "high", "reason": "r"}}
        with self.assertRaisesRegex(ValueError, "conversion failed"):
            sentinel_to_cloudflare(source, details={**details, "conditions": [{"kind": "deployment", "description": "bad"}]})
        with self.assertRaisesRegex(ValueError, "conversion failed"):
            sentinel_to_cloudflare(source, details={**details, "conditions": [], "trace": [{"kind": "propagation", "file": "src/app.py", "line": 10, "scope": "x", "description": "x"}]})

    def test_preserved_node_validators_accept_engine_shaped_artifacts(self):
        if not shutil_which("node"):
            self.skipTest("node is not installed")
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            findings_path = directory / "findings.json"; ledger_path = directory / "coverage-ledger.json"
            findings_path.write_text(json.dumps(findings_fixture()), encoding="utf-8")
            ledger_path.write_text(json.dumps(ledger_fixture()), encoding="utf-8")
            checks = [
                ["node", str(ROOT / "third_party/cloudflare-security-audit/validate-findings.cjs"), str(findings_path)],
                ["node", str(ROOT / "third_party/cloudflare-security-audit/validate-coverage-ledger.cjs"), str(ledger_path)],
            ]
            for command in checks:
                result = subprocess.run(command, capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


def shutil_which(command):
    import shutil
    return shutil.which(command)


if __name__ == "__main__":
    unittest.main()
