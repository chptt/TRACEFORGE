# TRACEFORGE

A cybersecurity project for threat detection and incident investigation. This starter triages synthetic authentication events. It groups failed logins by account and flags accounts that cross a threshold within a five-minute window.

Run the demo with Python 3.10 or later.

```text
python triage.py sample-events.jsonl
```

The output includes the account, failure count, and event IDs that support the finding. Telemetry ingestion, forensic evidence handling, and AI-assisted investigation are planned.
