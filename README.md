# AWS Security Alerter

Read-only CloudTrail / EventBridge security alerter in Python 3.11+ with centralized PII/secret redaction (`src/redact.py`) and offline fixture testing.

## Local Test
```bash
PYTHONPATH=src python3 src/alerter.py --event fixtures/sample_cloudtrail_iam_event.json