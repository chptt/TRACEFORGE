"""Triage synthetic authentication events."""
import argparse
import json
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path


def detect_failures(events, threshold=3, window=timedelta(minutes=5)):
    failures = []
    for event in events:
        if event["type"] == "login_failed":
            timestamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                raise ValueError("Event timestamps must include a timezone.")
            failures.append((timestamp.astimezone(timezone.utc), event))

    recent = defaultdict(deque)
    alerts = []
    for timestamp, event in sorted(failures, key=lambda item: item[0]):
        account = event["account"]
        queue = recent[account]
        while queue and timestamp - queue[0][0] > window:
            queue.popleft()
        queue.append((timestamp, event["id"]))
        if len(queue) == threshold:
            alerts.append({
                "rule": "repeated_failed_logins",
                "account": account,
                "failure_count": len(queue),
                "event_ids": [event_id for _, event_id in queue],
            })
    return alerts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path, help="Synthetic JSON Lines event file")
    args = parser.parse_args()
    with args.events.open(encoding="utf-8") as source:
        events = [json.loads(line) for line in source if line.strip()]
    print(json.dumps(detect_failures(events), indent=2))


if __name__ == "__main__":
    main()
