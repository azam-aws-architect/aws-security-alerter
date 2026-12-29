import argparse
import json
from pathlib import Path
from redact import redact_value

HIGH_RISK_EVENTS = {
    "CreateUser",
    "AttachUserPolicy",
    "AttachRolePolicy",
    "PutUserPolicy",
    "PutRolePolicy",
    "CreateAccessKey",
    "UpdateAssumeRolePolicy",
    "ConsoleLogin",
}


def evaluate_event(event: dict) -> dict:
    detail = event.get("detail", {})
    event_name = detail.get("eventName", "UnknownEvent")
    event_source = detail.get("eventSource", "unknown")
    source_ip = detail.get("sourceIPAddress", "unknown")
    user_identity = detail.get("userIdentity", {})
    actor = user_identity.get("arn") or user_identity.get("userName") or "unknown"

    severity = "HIGH" if event_name in HIGH_RISK_EVENTS else "LOW"
    reasons = []

    if event_name in HIGH_RISK_EVENTS:
        reasons.append(f"High-risk IAM/auth action: {event_name}")
    if event_name == "ConsoleLogin":
        mfa = detail.get("additionalEventData", {}).get("MFAUsed", "No")
        if mfa != "Yes":
            severity = "CRITICAL"
            reasons.append("Console login without MFA")
    if detail.get("errorCode"):
        reasons.append(f"API error: {detail.get('errorCode')}")

    alert = {
        "severity": severity,
        "event_name": event_name,
        "event_source": event_source,
        "actor": actor,
        "source_ip": source_ip,
        "reasons": reasons or ["Informational CloudTrail event"],
        "read_only_mode": True,
    }
    return redact_value(alert)


def lambda_handler(event, context):
    alert = evaluate_event(event)
    return {"statusCode": 200, "alert": alert}


def main():
    parser = argparse.ArgumentParser(description="Read-only AWS CloudTrail security alerter")
    parser.add_argument("--event", required=True, help="Path to EventBridge/CloudTrail JSON fixture")
    parser.add_argument("--fail-on-high", action="store_true", help="Exit 1 on HIGH or CRITICAL")
    args = parser.parse_args()

    payload = json.loads(Path(args.event).read_text(encoding="utf-8"))
    alert = evaluate_event(payload)
    print(json.dumps(alert, indent=2))

    if args.fail_on_high and alert["severity"] in {"HIGH", "CRITICAL"}:
        raise SystemExit(1)


if __name__ == "__main__":
    main()