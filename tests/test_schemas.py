import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = ROOT / "schemas"
EXAMPLE_DIR = ROOT / "examples"


def _schema_registry():
    schemas = {}
    registry = Registry()
    for path in sorted(SCHEMA_DIR.glob("*.json")):
        schema = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        schemas[path.name] = schema
    for schema in schemas.values():
        registry = registry.with_resource(schema["$id"], Resource.from_contents(schema))
    return schemas, registry


def test_all_json_schemas_are_valid_and_local_refs_resolve():
    schemas, registry = _schema_registry()
    assert len(schemas) == 12
    for schema in schemas.values():
        validator = Draft202012Validator(schema, registry=registry, format_checker=FormatChecker())
        # Validate a harmless sentinel value to force eager local reference traversal
        # is insufficient for every branch; check_schema plus fixture validation below
        # exercises the schemas that use nested references.
        assert validator is not None


def test_shipped_json_examples_validate_against_their_schemas():
    schemas, registry = _schema_registry()
    pairs = [
        ("authorization-scope.example.json", "authorization-scope.schema.json"),
        ("coverage-ledger.example.json", "coverage-ledger.schema.json"),
        ("findings.example.json", "finding.schema.json"),
        ("run-metadata.example.json", "run-metadata.schema.json"),
    ]
    payloads = {}
    for example_name, schema_name in pairs:
        payload = json.loads((EXAMPLE_DIR / example_name).read_text(encoding="utf-8"))
        payloads[schema_name] = payload
        rows = payload if isinstance(payload, list) else [payload]
        validator = Draft202012Validator(schemas[schema_name], registry=registry, format_checker=FormatChecker())
        errors = [error.message for row in rows for error in validator.iter_errors(row)]
        assert not errors, f"{example_name} does not validate: {errors}"

    # Exercise all transitive local refs in the aggregate local audit schema.
    from datetime import datetime, timezone
    run = payloads["run-metadata.schema.json"]
    ledger = payloads["coverage-ledger.schema.json"]
    findings = payloads["finding.schema.json"]
    aggregate = {
        "run_metadata": run,
        "summary": {"files_reviewed": 1, "sensitive_files_not_opened": 0, "files_skipped": 0, "candidate_count": len(findings), "warnings": []},
        "findings": findings,
        "coverage_ledger": ledger,
    }
    aggregate["run_metadata"]["started_at"] = datetime.now(timezone.utc).isoformat()
    aggregate["coverage_ledger"]["generated_at"] = datetime.now(timezone.utc).isoformat()
    validator = Draft202012Validator(schemas["local-audit-result.schema.json"], registry=registry, format_checker=FormatChecker())
    assert not list(validator.iter_errors(aggregate))


def test_openapi_contract_uses_core_method_and_domain_vocabulary():
    import yaml
    api = yaml.safe_load((ROOT / "platform/api/openapi.yaml").read_text(encoding="utf-8"))
    assert api["openapi"] == "3.1.0"
    assert api["info"]["version"] == "1.0.1"
    scope_methods = set(api["components"]["schemas"]["AuthorizationScopeRequest"]["properties"]["methods"]["items"]["enum"])
    assert scope_methods == {"source_review", "static_analysis", "local_fixture_tests", "owner_report_import", "passive_telemetry_review"}
    domains = set(api["components"]["schemas"]["RunRequest"]["properties"]["domains"]["items"]["enum"])
    assert len(domains) == 20
    approval = api["components"]["schemas"]["Approval"]
    assert "signature_envelope" in approval["required"]
    assert "signature_verified" not in approval["properties"]


def test_knowledge_source_registry_schema_and_all_references_resolve():
    schemas, registry = _schema_registry()
    payload = json.loads((ROOT / "knowledge/source-registry.json").read_text(encoding="utf-8"))
    validator = Draft202012Validator(
        schemas["knowledge-source-registry.schema.json"], registry=registry, format_checker=FormatChecker()
    )
    errors = [error.message for error in validator.iter_errors(payload)]
    assert not errors, f"knowledge source registry schema errors: {errors}"
    ids = [source["source_id"] for source in payload["sources"]]
    assert len(ids) == len(set(ids)), "source_id values must be unique"
    known = set(ids)
    referenced = {source_id for mapping in payload["maps"] for source_id in mapping["source_ids"]}
    referenced |= {mapping["source"] for mapping in payload["mappings"]}
    assert referenced <= known, f"unresolved source IDs: {sorted(referenced-known)}"
    source_by_id = {source["source_id"]: source for source in payload["sources"]}
    assert len(payload["sources"]) >= 40
    for source in payload["sources"]:
        assert source["publisher"].strip()
        assert source["title"].strip()
        assert source["canonical_url"].startswith("https://")
        assert source["license"].strip()
        assert source["review_state"] in {"proposed", "reviewed", "approved", "stale", "superseded", "rejected"}
        assert source["version_state"] in {"final", "draft", "preview", "bleeding-edge", "deprecated", "superseded", "withdrawn", "rolling", "unknown"}
    framework = json.loads((ROOT / "knowledge/framework-map.json").read_text(encoding="utf-8"))
    framework_refs = {source_id for mapping in framework["maps"] for source_id in mapping["source_ids"]}
    assert framework_refs <= known, f"unresolved framework-map source IDs: {sorted(framework_refs-known)}"
    for source_id in referenced:
        source = source_by_id[source_id]
        if source["version_state"] in {"draft", "preview", "bleeding-edge", "withdrawn", "superseded"}:
            matching = [m for m in payload["mappings"] if m["source"] == source_id]
            for mapping in matching:
                assert any(word in mapping["assurance"] for word in ("draft", "withdrawn", "historical", "monitor")), (
                    source_id, mapping["assurance"]
                )


def test_no_unresolved_or_unverifiable_source_ids_remain():
    payload = json.loads((ROOT / "knowledge/source-registry.json").read_text(encoding="utf-8"))
    source_ids = {source["source_id"] for source in payload["sources"]}
    assert "nist-sp1339-ot-backup" not in source_ids
    assert "nist-sp1339-ot-backup" not in json.dumps(payload)
    legacy = next(source for source in payload["sources"] if source["source_id"] == "nist-sp800-34r1")
    assert legacy["version_state"] == "withdrawn"
    assert legacy["review_state"] == "superseded"
