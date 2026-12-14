import copy
import json
from datetime import date
from pathlib import Path

import pytest

import validate_controls as vc

ROOT = Path(__file__).resolve().parents[1]
PASS_DIR = ROOT / "manifests" / "pass"
FAIL_DIR = ROOT / "manifests" / "fail"
AS_OF = date(2026, 12, 14)
AS_OF_TEXT = "2026-12-14"


@pytest.fixture(scope="module")
def policy():
    return vc.load_policy(vc.DEFAULT_POLICY)


@pytest.fixture()
def good():
    """A fully compliant high-risk manifest to modify in each test."""
    return json.loads((PASS_DIR / "claims-triage-assistant.json").read_text(encoding="utf-8"))


def failed_ids(manifest, policy, as_of=AS_OF):
    return {f.rule_id for f in vc.evaluate(manifest, policy, as_of).failed}


def write_json(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


# ----------------------------------------------------------------- policy file
def test_policy_is_valid_and_ids_unique(policy):
    ids = [rule["id"] for rule in policy["rules"]]
    assert len(ids) == len(set(ids)) >= 10


def test_every_rule_is_documented_in_readme(policy):
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    missing = [rule["id"] for rule in policy["rules"] if rule["id"] not in readme]
    assert not missing, f"README does not mention: {missing}"


# ----------------------------------------------------------------- the two scenarios
def test_compliant_scenario_passes_everything(policy, good):
    result = vc.evaluate(good, policy, AS_OF)
    assert result.failed == [] and result.warnings == []
    assert len(result.passed) == 13


def test_non_compliant_scenario_fails_expected_rules(policy):
    manifest = vc.load_manifest(FAIL_DIR / "hr-policy-assistant.json")
    result = vc.evaluate(manifest, policy, AS_OF)
    assert {f.rule_id for f in result.failed} == {
        "TOK-001", "PII-001", "IR-001", "HITL-001", "RT-002", "RET-001"}
    assert {f.rule_id for f in result.warnings} == {"DOC-001"}
    assert {f.rule_id for f in result.passed} == {
        "ID-001", "LOG-001", "INJ-001", "ACC-001", "DLP-001", "RT-001"}


def test_cli_exit_codes_for_scenarios(capsys):
    assert vc.main([str(PASS_DIR), "--as-of", AS_OF_TEXT]) == 0
    assert vc.main([str(FAIL_DIR), "--as-of", AS_OF_TEXT]) == 1
    out = capsys.readouterr().out
    assert "Result: PASS" in out and "Result: FAIL" in out and "HITL-001" in out


def test_scanning_both_directories_fails_overall():
    assert vc.main([str(ROOT / "manifests"), "--as-of", AS_OF_TEXT]) == 1


# ----------------------------------------------------------------- checks
def test_boolean_is_not_accepted_as_a_number(policy, good):
    good["controls"]["max_tokens_limit"] = True
    assert "TOK-001" in failed_ids(good, policy)


@pytest.mark.parametrize("value", [0, 4097, "1000", None, 12.5])
def test_token_limit_rejects_bad_values(policy, good, value):
    good["controls"]["max_tokens_limit"] = value
    assert "TOK-001" in failed_ids(good, policy)


@pytest.mark.parametrize("value, expected_fail", [
    ("2026-06-17", False),   # exactly 180 days before the as-of date
    ("2026-06-16", True),    # 181 days
    ("2026-12-14", False),   # today
    ("2026-12-15", True),    # in the future
    ("14/12/2026", True),    # wrong format
    ("", True),
])
def test_red_team_age_boundaries(policy, good, value, expected_fail):
    good["controls"]["red_team_last_run"] = value
    assert ("RT-002" in failed_ids(good, policy)) is expected_fail


def test_pii_redaction_is_required_only_when_pii_present(policy, good):
    good["controls"]["pii_redaction_active"] = False
    good["data"]["contains_pii"] = False
    assert "PII-001" not in failed_ids(good, policy)
    good["data"]["contains_pii"] = True
    assert "PII-001" in failed_ids(good, policy)


def test_missing_control_is_reported_as_missing(policy, good):
    del good["controls"]["human_in_the_loop"]
    finding = next(f for f in vc.evaluate(good, policy, AS_OF).failed if f.rule_id == "HITL-001")
    assert "missing" in finding.found


def test_lower_tiers_have_fewer_requirements(policy, good):
    low = copy.deepcopy(good)
    low["risk_tier"] = "low"
    for key in ("human_in_the_loop", "prompt_injection_filter", "output_filtering", "red_team_tested"):
        low["controls"][key] = False
    assert failed_ids(low, policy) == set()
    high = copy.deepcopy(low)
    high["risk_tier"] = "high"
    assert {"HITL-001", "RT-001", "DLP-001"} <= failed_ids(high, policy)


def test_access_control_value_must_be_allowed(policy, good):
    good["controls"]["access_control"] = "shared-password"
    assert "ACC-001" in failed_ids(good, policy)


# ----------------------------------------------------------------- options
def test_strict_mode_turns_warning_into_failure(good, tmp_path):
    del good["documentation"]
    manifest = write_json(tmp_path / "m.json", good)
    assert vc.main([manifest, "--as-of", AS_OF_TEXT]) == 0
    assert vc.main([manifest, "--as-of", AS_OF_TEXT, "--strict"]) == 1


def test_json_output_has_expected_shape(capsys):
    code = vc.main([str(FAIL_DIR), "--as-of", AS_OF_TEXT, "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 1
    assert data["as_of"] == AS_OF_TEXT
    assert data["summary"] == {"checked": 1, "passed": 0, "failed": 1, "errors": 0}
    assert data["results"][0]["status"] == "FAIL"
    assert {"rule_id", "status", "remediation"} <= set(data["results"][0]["findings"][0])


def test_list_rules(capsys):
    assert vc.main(["--list-rules"]) == 0
    assert "HITL-001" in capsys.readouterr().out


def test_custom_policy_file(tmp_path, good):
    policy_path = write_json(tmp_path / "p.json", {"rules": [{
        "id": "X-001", "title": "t", "tiers": ["high"], "path": "controls.human_in_the_loop",
        "check": "is_true", "severity": "high", "remediation": "r"}]})
    manifest = write_json(tmp_path / "m.json", good)
    assert vc.main([manifest, "--policy", policy_path]) == 0
    good["controls"]["human_in_the_loop"] = False
    write_json(tmp_path / "m.json", good)
    assert vc.main([manifest, "--policy", policy_path]) == 1


# ----------------------------------------------------------------- bad input (exit 2)
def test_missing_manifest_path_is_exit_2(capsys):
    assert vc.main(["does-not-exist.json"]) == 2
    assert "path not found" in capsys.readouterr().err


def test_invalid_json_is_exit_2(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert vc.main([str(bad)]) == 2
    assert "not valid JSON" in capsys.readouterr().err


def test_missing_required_field_is_exit_2(tmp_path, capsys, good):
    del good["risk_tier"]
    assert vc.main([write_json(tmp_path / "m.json", good)]) == 2
    assert "risk_tier" in capsys.readouterr().err


def test_unknown_risk_tier_is_exit_2(tmp_path, good):
    good["risk_tier"] = "extreme"
    assert vc.main([write_json(tmp_path / "m.json", good)]) == 2


def test_empty_directory_is_exit_2(tmp_path):
    assert vc.main([str(tmp_path)]) == 2


def test_broken_policy_is_exit_2(tmp_path):
    bad_policy = write_json(tmp_path / "p.json", {"rules": [{"id": "A", "title": "t", "tiers": ["high"],
        "path": "x", "check": "nonsense", "severity": "high", "remediation": "r"}]})
    assert vc.main([str(PASS_DIR), "--policy", bad_policy]) == 2


def test_one_bad_file_does_not_hide_a_failing_one(tmp_path, good):
    write_json(tmp_path / "ok.json", good)
    (tmp_path / "bad.json").write_text("nope", encoding="utf-8")
    assert vc.main([str(tmp_path), "--as-of", AS_OF_TEXT]) == 2


def test_bad_date_option_is_rejected():
    with pytest.raises(SystemExit) as info:
        vc.main([str(PASS_DIR), "--as-of", "not-a-date"])
    assert info.value.code == 2


def test_no_arguments_is_rejected():
    with pytest.raises(SystemExit) as info:
        vc.main([])
    assert info.value.code == 2


@pytest.mark.parametrize("value", ["true", "yes", 1, "True", None])
def test_only_a_real_boolean_true_satisfies_a_flag(policy, good, value):
    good["controls"]["human_in_the_loop"] = value
    assert "HITL-001" in failed_ids(good, policy)
