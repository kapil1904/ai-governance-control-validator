# AI Governance Control Validator

A small command-line tool that checks an AI system's **declared controls** against a **written policy** and fails the build when a required control is missing. It is an example of *policy-as-code* for AI governance: the rules live in a reviewable JSON file, the evidence lives in a manifest, and a script decides pass or fail the same way every time.

Built by Kapil Sharma as part of an AI governance engineering portfolio. All systems, names and addresses in this repository are fictional.

## What it does

1. Reads one or more **AI system manifests** (JSON) that describe a system: owner, risk tier, data handled and the controls in place.
2. Applies the rules in `policy/control_policy.json` that match the system's **risk tier** (`low`, `medium` or `high`). Higher tiers must meet more rules.
3. Prints each failed rule with what was found, how to fix it, and indicative ISO/IEC 27001:2022 and OWASP LLM Top 10 (2025) references.
4. Exits with a code a CI/CD pipeline can act on.

| Exit code | Meaning |
| --- | --- |
| 0 | Every manifest meets every required control |
| 1 | At least one manifest fails a required control |
| 2 | A manifest, the policy or an option is invalid, so nothing was judged |

Only the Python standard library is needed to run it (tested on Python 3.11, 3.12 and 3.13).

## Quick start

```bash
git clone <this repository>
cd ai-governance-control-validator

python3 validate_controls.py manifests/pass --as-of 2026-12-14   # exit code 0
python3 validate_controls.py manifests/fail --as-of 2026-12-14   # exit code 1
python3 validate_controls.py --list-rules                         # show the policy
```

`--as-of` pins the date used for age checks so the demo output never changes. Leave it out to use today's date.

**Windows:** use `py` (or `python`) instead of `python3`, for example `py validate_controls.py manifests/pass --as-of 2026-12-14`. On Windows the exit code is shown with `echo %ERRORLEVEL%` in Command Prompt or `$LASTEXITCODE` in PowerShell.

## The two example scenarios

### Compliant: `manifests/pass/claims-triage-assistant.json`

A high-risk insurance claims assistant that handles personal data. Every control is in place, including a human reviewer, output redaction, a recent red-team test and a published model card.

```text
Claims-Triage-Assistant  (risk tier: high)
  manifests/pass/claims-triage-assistant.json
  Passed 13 rule(s): ID-001, LOG-001, TOK-001, PII-001, INJ-001, ACC-001, IR-001, HITL-001, DLP-001, RT-001, RT-002, RET-001, DOC-001
  Result: PASS (0 failed, 0 warnings, 13 passed)

Checked 1 manifest: 1 passed, 0 failed, 0 errors (as of 2026-12-14)
```

### Non-compliant: `manifests/fail/hr-policy-assistant.json`

A high-risk HR assistant that handles personal data but ships with six gaps: no personal-data redaction, no human review, an oversized token limit, a red-team test that is more than a year old, short log retention and no incident contact. It also lacks documentation, which is only a warning.

```text
HR-Policy-Assistant  (risk tier: high)
  manifests/fail/hr-policy-assistant.json
  FAIL  TOK-001  [high]  Output length is capped
        found: controls.max_tokens_limit = 16000
        fix:   Set max_tokens_limit to a whole number between 1 and 4096 and enforce it in the application.
        refs:  OWASP LLM10:2025 Unbounded Consumption
  FAIL  PII-001  [critical]  Personal data is redacted from outputs
        found: controls.pii_redaction_active = false
        fix:   Add output redaction (for example Microsoft Presidio) and set pii_redaction_active to true.
        refs:  ISO/IEC 27001:2022 Annex A 5.34 (Privacy and protection of PII); OWASP LLM02:2025 Sensitive Information Disclosure
  FAIL  IR-001  [medium]  Incident response contact is named
        found: controls.incident_response_contact is missing
        fix:   Add the email address of the on-call team that handles AI incidents as incident_response_contact.
        refs:  ISO/IEC 27001:2022 Annex A 5.24 (Incident management planning and preparation)
  FAIL  HITL-001  [critical]  A human reviews high-impact outputs
        found: controls.human_in_the_loop = false
        fix:   Add a human approval step before model output acts on people or records, then set human_in_the_loop to true.
        refs:  OWASP LLM06:2025 Excessive Agency
  FAIL  RT-002  [high]  Red-team test is recent (180 days)
        found: controls.red_team_last_run = "2025-09-01"
        fix:   Repeat the red-team test and set red_team_last_run to its date (YYYY-MM-DD); it must be within 180 days and not in the future.
  FAIL  RET-001  [medium]  Logs are kept for at least 365 days
        found: controls.log_retention_days = 90
        fix:   Retain audit logs for at least 365 days and set log_retention_days accordingly.
        refs:  ISO/IEC 27001:2022 Annex A 8.15 (Logging)
  WARN  DOC-001  [advisory]  Model documentation is linked
        found: documentation.model_card_url is missing
        fix:   Publish a model card or system description and add its link as documentation.model_card_url.
  Passed 6 rule(s): ID-001, LOG-001, INJ-001, ACC-001, DLP-001, RT-001
  Result: FAIL (6 failed, 1 warning, 6 passed)

Checked 1 manifest: 0 passed, 1 failed, 0 errors (as of 2026-12-14)
```

## Policy rules

Rules apply by risk tier. A rule marked *advisory* produces a warning and does not fail the run unless you pass `--strict`.

| ID | Severity | Applies to | Control checked |
| --- | --- | --- | --- |
| ID-001 | high | low, medium, high | System has an accountable owner |
| LOG-001 | critical | low, medium, high | Prompts and responses are audit logged |
| TOK-001 | high | low, medium, high | Output length is capped |
| PII-001 | critical | low, medium, high | Personal data is redacted from outputs (only if `data.contains_pii` is true) |
| INJ-001 | high | medium, high | Prompt injection filter is active |
| ACC-001 | high | medium, high | Access is role-based |
| IR-001 | medium | medium, high | Incident response contact is named |
| HITL-001 | critical | high | A human reviews high-impact outputs |
| DLP-001 | high | high | Outputs are filtered for leakage |
| RT-001 | high | high | System has been red-team tested |
| RT-002 | high | high | Red-team test is recent (180 days) |
| RET-001 | medium | high | Logs are kept for at least 365 days |
| DOC-001 | advisory | medium, high | Model documentation is linked |

The ISO/IEC 27001:2022 and OWASP references are indicative mappings to help readers find related guidance. They are not an assessment of compliance with either framework.

## Manifest format

```json
{
  "system_name": "Example-Assistant",
  "risk_tier": "high",
  "owner": "owner@example.com",
  "data": {"contains_pii": true},
  "controls": {
    "audit_logging_enabled": true,
    "log_retention_days": 730,
    "pii_redaction_active": true,
    "human_in_the_loop": true,
    "max_tokens_limit": 2048,
    "prompt_injection_filter": true,
    "output_filtering": true,
    "access_control": "rbac",
    "red_team_tested": true,
    "red_team_last_run": "2026-10-20",
    "incident_response_contact": "security-oncall@example.com"
  },
  "documentation": {"model_card_url": "https://example.com/model-card"}
}
```

`system_name`, `risk_tier` and `controls` are required. Everything else is read only if a rule asks for it. Missing controls are reported as missing, and a boolean is never accepted where a number is required.

## Command-line options

| Option | Purpose |
| --- | --- |
| `paths` | Manifest files or directories (scanned recursively for `.json`) |
| `--policy FILE` | Use a different policy file |
| `--as-of YYYY-MM-DD` | Date for age checks such as red-team recency |
| `--format json` | Machine-readable output for other tools |
| `--strict` | Treat advisory warnings as failures |
| `--list-rules` | Print the rules in the policy and exit |

## Use it in CI

`.github/workflows/validate.yml` runs the unit tests, checks that the compliant manifest passes, and checks that the non-compliant manifest is rejected with exit code 1. In your own pipeline, point the validator at your real manifests and let a non-zero exit code fail the build:

```bash
python validate_controls.py path/to/manifests
```

## Change the policy

Each rule in `policy/control_policy.json` has an `id`, the `tiers` it applies to, a `path` into the manifest, a `check`, a `severity` and `remediation` text. Available checks: `is_true`, `int_between`, `min_int`, `one_of`, `non_empty_string`, `email` and `date_within_days`. A rule can be made conditional with `"when": {"path": "...", "equals": ...}`. A broken policy file is reported with exit code 2.

## Run the tests

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m pytest
```

On Windows, replace `python3` with `py`.

The tests cover both scenarios, every check and its boundaries (for example exactly 180 days versus 181 days), conditional rules, exit codes, JSON output and bad input. One test also fails if a rule is missing from this README.

## Limitations

- The tool trusts what a manifest declares. It does not inspect a running system to prove a control works.
- The sample policy is illustrative. Real policies need review by your security, privacy and legal teams.
- Passing this check is not evidence of compliance with any law or standard.

## Licence

MIT. Copyright (c) 2026 Kapil Sharma.
