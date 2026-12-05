import json
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from adapters.cloudflare_to_sentinel import cloudflare_to_sentinel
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
        records = [cloudflare_to_sentinel(item, asset_id="asset", source_ref="commit:test") for item in findings]
        self.assertEqual([r["verdict"] for r in records], ["confirmed", "needs_validation", "rejected"])
        self.assertEqual([r["status"] for r in records], ["confirmed", "needs_validation", "rejected"])
        self.assertEqual(records[0]["validator"]["independent"], True)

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
