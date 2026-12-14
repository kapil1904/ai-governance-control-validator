#!/usr/bin/env python3
"""Validate AI system manifests against a policy-as-code control catalogue.

Exit codes
  0  every manifest meets every required control
  1  at least one manifest fails a required control
  2  a manifest, the policy or the command line is invalid (nothing was judged)
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

EXIT_PASS, EXIT_FAIL, EXIT_ERROR = 0, 1, 2
RISK_TIERS = ("low", "medium", "high")
SEVERITIES = ("critical", "high", "medium", "advisory")
DEFAULT_POLICY = Path(__file__).resolve().parent / "policy" / "control_policy.json"
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_MISSING = object()


class ValidationError(Exception):
    """A manifest, policy or option is unusable (exit code 2)."""


# --------------------------------------------------------------------------- checks
def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def check_is_true(value, params, as_of):
    return value is True


def check_int_between(value, params, as_of):
    return _is_int(value) and params["min"] <= value <= params["max"]


def check_min_int(value, params, as_of):
    return _is_int(value) and value >= params["min"]


def check_one_of(value, params, as_of):
    return isinstance(value, str) and value in params["values"]


def check_non_empty_string(value, params, as_of):
    return isinstance(value, str) and value.strip() != ""


def check_email(value, params, as_of):
    return isinstance(value, str) and EMAIL_RE.match(value) is not None


def check_date_within_days(value, params, as_of):
    """The date must be today or earlier, and no more than `days` days before as_of."""
    if not isinstance(value, str):
        return False
    try:
        when = date.fromisoformat(value)
    except ValueError:
        return False
    return 0 <= (as_of - when).days <= params["days"]


# check name -> (function, required parameter names)
CHECKS = {
    "is_true": (check_is_true, ()),
    "int_between": (check_int_between, ("min", "max")),
    "min_int": (check_min_int, ("min",)),
    "one_of": (check_one_of, ("values",)),
    "non_empty_string": (check_non_empty_string, ()),
    "email": (check_email, ()),
    "date_within_days": (check_date_within_days, ("days",)),
}


# --------------------------------------------------------------------------- loading
def load_json(path, what):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except OSError as exc:
        raise ValidationError(f"cannot read {what} '{path}': {exc.strerror or exc}")
    except json.JSONDecodeError as exc:
        raise ValidationError(f"{what} '{path}' is not valid JSON: {exc}")


def validate_policy(policy, label="policy"):
    """Check the shape of a policy document; raise ValidationError if it is unusable."""
    if not isinstance(policy, dict) or not isinstance(policy.get("rules"), list) or not policy["rules"]:
        raise ValidationError(f"{label} must be a JSON object with a non-empty 'rules' list")
    seen = set()
    for index, rule in enumerate(policy["rules"], start=1):
        where = f"{label} rule #{index}"
        if not isinstance(rule, dict):
            raise ValidationError(f"{where} must be an object")
        for key in ("id", "title", "tiers", "path", "check", "severity", "remediation"):
            if key not in rule:
                raise ValidationError(f"{where} is missing '{key}'")
        if rule["id"] in seen:
            raise ValidationError(f"{where}: duplicate rule id '{rule['id']}'")
        seen.add(rule["id"])
        where = f"{label} rule '{rule['id']}'"
        tiers = rule["tiers"]
        if not isinstance(tiers, list) or not tiers or any(t not in RISK_TIERS for t in tiers):
            raise ValidationError(f"{where}: 'tiers' must be a non-empty list drawn from {list(RISK_TIERS)}")
        if rule["check"] not in CHECKS:
            raise ValidationError(f"{where}: unknown check '{rule['check']}' (known: {sorted(CHECKS)})")
        params = rule.get("params", {})
        for name in CHECKS[rule["check"]][1]:
            if name not in params:
                raise ValidationError(f"{where}: check '{rule['check']}' needs parameter '{name}'")
        if rule["severity"] not in SEVERITIES:
            raise ValidationError(f"{where}: severity must be one of {list(SEVERITIES)}")
        when = rule.get("when")
        if when is not None and (not isinstance(when, dict) or "path" not in when or "equals" not in when):
            raise ValidationError(f"{where}: 'when' needs 'path' and 'equals'")
        refs = rule.get("references", [])
        if not isinstance(refs, list):
            raise ValidationError(f"{where}: 'references' must be a list")
    return policy


def load_policy(path):
    return validate_policy(load_json(path, "policy"), label=f"policy '{path}'")


def load_manifest(path):
    data = load_json(path, "manifest")
    if not isinstance(data, dict):
        raise ValidationError(f"manifest '{path}' must be a JSON object")
    for key in ("system_name", "risk_tier", "controls"):
        if key not in data:
            raise ValidationError(f"manifest '{path}' is missing required field '{key}'")
    if not isinstance(data["system_name"], str) or not data["system_name"].strip():
        raise ValidationError(f"manifest '{path}': 'system_name' must be a non-empty string")
    if data["risk_tier"] not in RISK_TIERS:
        raise ValidationError(f"manifest '{path}': 'risk_tier' must be one of {list(RISK_TIERS)}")
    for key in ("controls", "data", "documentation", "model"):
        if key in data and not isinstance(data[key], dict):
            raise ValidationError(f"manifest '{path}': '{key}' must be an object")
    return data


# --------------------------------------------------------------------------- evaluation
def get_path(data, dotted):
    current = data
    for part in dotted.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return _MISSING
    return current


def _same(a, b):
    return type(a) is type(b) and a == b


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    status: str  # "pass", "fail" or "warn"
    found: str
    remediation: str
    references: list = field(default_factory=list)


@dataclass
class Result:
    source: str
    system_name: str
    risk_tier: str
    findings: list = field(default_factory=list)

    @property
    def failed(self):
        return [f for f in self.findings if f.status == "fail"]

    @property
    def warnings(self):
        return [f for f in self.findings if f.status == "warn"]

    @property
    def passed(self):
        return [f for f in self.findings if f.status == "pass"]


def describe(path, value):
    if value is _MISSING:
        return f"{path} is missing"
    return f"{path} = {json.dumps(value)}"


def evaluate(manifest, policy, as_of, source="<memory>"):
    """Apply every rule that matches the manifest's risk tier and return a Result."""
    tier = manifest["risk_tier"]
    result = Result(source=source, system_name=manifest["system_name"], risk_tier=tier)
    for rule in policy["rules"]:
        if tier not in rule["tiers"]:
            continue
        when = rule.get("when")
        if when is not None and not _same(get_path(manifest, when["path"]), when["equals"]):
            continue
        value = get_path(manifest, rule["path"])
        func = CHECKS[rule["check"]][0]
        ok = value is not _MISSING and bool(func(value, rule.get("params", {}), as_of))
        if ok:
            status = "pass"
        else:
            status = "warn" if rule["severity"] == "advisory" else "fail"
        result.findings.append(Finding(
            rule_id=rule["id"],
            title=rule["title"],
            severity=rule["severity"],
            status=status,
            found=describe(rule["path"], value),
            remediation=rule["remediation"],
            references=list(rule.get("references", [])),
        ))
    return result


# --------------------------------------------------------------------------- output
def _plural(count, word):
    return f"{count} {word}{'' if count == 1 else 's'}"


def verdict(result, strict):
    return "FAIL" if result.failed or (strict and result.warnings) else "PASS"


def render_text(result, strict=False):
    lines = [f"{result.system_name}  (risk tier: {result.risk_tier})", f"  {result.source}"]
    for finding in result.failed + result.warnings:
        label = "FAIL" if finding.status == "fail" else "WARN"
        lines.append(f"  {label}  {finding.rule_id}  [{finding.severity}]  {finding.title}")
        lines.append(f"        found: {finding.found}")
        lines.append(f"        fix:   {finding.remediation}")
        if finding.references:
            lines.append(f"        refs:  {'; '.join(finding.references)}")
    if result.passed:
        lines.append(f"  Passed {len(result.passed)} rule(s): " + ", ".join(f.rule_id for f in result.passed))
    lines.append(
        f"  Result: {verdict(result, strict)} ({len(result.failed)} failed, "
        f"{_plural(len(result.warnings), 'warning')}, {len(result.passed)} passed)"
    )
    return "\n".join(lines)


def result_to_dict(result, strict=False):
    return {
        "source": result.source,
        "system_name": result.system_name,
        "risk_tier": result.risk_tier,
        "status": verdict(result, strict),
        "findings": [vars(f) for f in result.findings],
    }


def render_rules(policy):
    lines = [f"{'ID':<9} {'SEVERITY':<9} {'TIERS':<20} TITLE"]
    for rule in policy["rules"]:
        lines.append(f"{rule['id']:<9} {rule['severity']:<9} {','.join(rule['tiers']):<20} {rule['title']}")
    return "\n".join(lines)


# --------------------------------------------------------------------------- command line
def iso_date(text):
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{text}' is not a valid YYYY-MM-DD date")


def build_parser():
    parser = argparse.ArgumentParser(
        description="Validate AI system manifests against required controls.",
        epilog="Exit codes: 0 = pass, 1 = control failures, 2 = invalid input.",
    )
    parser.add_argument("paths", nargs="*", help="manifest JSON files or directories to scan")
    parser.add_argument("--policy", default=str(DEFAULT_POLICY), help="policy JSON (default: policy/control_policy.json)")
    parser.add_argument("--as-of", type=iso_date, default=None, metavar="YYYY-MM-DD",
                        help="date used for age checks (default: today); pin it for reproducible runs")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="output format")
    parser.add_argument("--strict", action="store_true", help="treat advisory warnings as failures")
    parser.add_argument("--list-rules", action="store_true", help="print the rules in the policy and exit")
    return parser


def collect_manifest_paths(paths):
    found, errors = [], []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            files = sorted(path.rglob("*.json"))
            if not files:
                errors.append(f"no .json manifests found in '{raw}'")
            found.extend(files)
        elif path.is_file():
            found.append(path)
        else:
            errors.append(f"path not found: '{raw}'")
    return list(dict.fromkeys(found)), errors


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.paths and not args.list_rules:
        parser.error("give at least one manifest file or directory (or use --list-rules)")
    as_of = args.as_of or date.today()

    try:
        policy = load_policy(args.policy)
    except ValidationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.list_rules:
        print(render_rules(policy))
        return EXIT_PASS

    paths, errors = collect_manifest_paths(args.paths)
    results = []
    for path in paths:
        try:
            results.append(evaluate(load_manifest(path), policy, as_of, str(path)))
        except ValidationError as exc:
            errors.append(str(exc))

    failing = [r for r in results if verdict(r, args.strict) == "FAIL"]
    summary = {
        "checked": len(results),
        "passed": len(results) - len(failing),
        "failed": len(failing),
        "errors": len(errors),
    }
    if args.format == "json":
        print(json.dumps({
            "as_of": as_of.isoformat(),
            "strict": args.strict,
            "results": [result_to_dict(r, args.strict) for r in results],
            "errors": errors,
            "summary": summary,
        }, indent=2))
    else:
        for result in results:
            print(render_text(result, args.strict))
            print()
        print(f"Checked {_plural(summary['checked'], 'manifest')}: {summary['passed']} passed, "
              f"{summary['failed']} failed, {_plural(summary['errors'], 'error')} (as of {as_of.isoformat()})")
    for message in errors:
        print(f"ERROR: {message}", file=sys.stderr)

    if errors:
        return EXIT_ERROR
    return EXIT_FAIL if failing else EXIT_PASS


if __name__ == "__main__":
    sys.exit(main())
