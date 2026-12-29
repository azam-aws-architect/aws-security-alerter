# AWS Security Alerter

Read-only CloudTrail / EventBridge security alerter in Python 3.11+ with centralized PII/secret redaction (`src/redact.py`) and offline fixture testing.

## Local Test
```bash
PYTHONPATH=src python3 src/alerter.py --event fixtures/sample_cloudtrail_iam_event.json
# AWS Security Alerter

Read-only, offline-testable AWS CloudTrail / EventBridge security alerter built in Python 3.11+ with centralized PII and secret redaction (`src/redact.py`). Designed as part of a Junior DevSecOps / Cloud portfolio focused on automation, detection logic, and operational hygiene.

## Why This Project Exists

Security triage scripts often leak sensitive identifiers (account IDs, ARNs, access keys, emails, and source IPs) into logs, tickets, or CI output. This project demonstrates how to evaluate high-risk IAM and authentication events deterministically while sanitizing sensitive fields before output.

## Architecture & Repository Layout

- `.github/workflows/security-alert-test.yml` — GitHub Actions CI check running the offline alerter fixture test on pushes and pull requests.
- `fixtures/sample_cloudtrail_iam_event.json` — Sample CloudTrail/EventBridge IAM fixture (`AttachRolePolicy`) for offline testing.
- `src/alerter.py` — Event evaluator, CLI entrypoint (`--event`, `--fail-on-high`), and Lambda-compatible handler (`lambda_handler`).
- `src/redact.py` — Recursive PII/secret sanitizer masking AWS account IDs, ARNs, access keys, emails, and IPv4 addresses.
- `requirements.txt` — Dependency manifest (Python 3.11+ standard library only).

## Detection Logic

- Flags high-risk IAM/auth events (`CreateUser`, `AttachUserPolicy`, `AttachRolePolicy`, `PutUserPolicy`, `PutRolePolicy`, `CreateAccessKey`, `UpdateAssumeRolePolicy`, `ConsoleLogin`) as `HIGH`.
- Escalates `ConsoleLogin` events without MFA (`MFAUsed != "Yes"`) to `CRITICAL`.
- Captures CloudTrail `errorCode` context when present and marks outputs with `read_only_mode: true`.

## Local Usage

```bash
PYTHONPATH=src python3 src/alerter.py --event fixtures/sample_cloudtrail_iam_event.json
