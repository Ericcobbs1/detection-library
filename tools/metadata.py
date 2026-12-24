"""Offline enrichment of the library's portable detection format."""
import json
import re
from datetime import date
from pathlib import Path
from uuid import UUID

import yaml

ROOT = Path(__file__).resolve().parents[1]
MITRE = json.loads((ROOT / "profiles/mitre.json").read_text())
GENERATED = {"mitre", "schedule", "alert", "requirements", "testing", "queries", "connector_queries"}


def link(key, kind="techniques"):
    if key.startswith("AML."):
        return f"https://atlas.mitre.org/{kind}/{key}"
    return f"https://attack.mitre.org/{kind}/{key.replace('.', '/')}/"


def mitre_details(ids):
    mappings = {"status": "mapped" if ids else "unmapped", "attack": [], "atlas": []}
    for key in ids:
        if key not in MITRE:
            raise ValueError(f"Unreviewed MITRE identifier {key}. Check profiles/mitre.json")
        info = MITRE[key]
        atlas = key.startswith("AML.")
        has_sub = key.count(".") > int(atlas)
        parent = key.rsplit(".", 1)[0] if has_sub else key
        if has_sub != bool(info["subtechnique_name"]) or not info["tactics"]:
            raise ValueError(f"Incomplete MITRE metadata for {key}")
        entry = {
            "framework": "MITRE ATLAS" if atlas else "MITRE ATT&CK Enterprise",
            "technique_id": parent,
            "technique_name": info["technique_name"],
            "technique_url": link(parent),
        }
        if has_sub:
            entry.update(subtechnique_id=key, subtechnique_name=info["subtechnique_name"],
                         subtechnique_url=link(key))
        entry["tactics"] = [
            {"id": tid, "name": title, "url": link(tid, "tactics")}
            for tid, title in info["tactics"].items()
        ]
        mappings["atlas" if atlas else "attack"].append(entry)
    return mappings


def duration(minutes):
    if minutes % 1440 == 0:
        return f"P{minutes // 1440}D"
    if minutes % 60 == 0:
        return f"PT{minutes // 60}H"
    return f"PT{minutes}M"


def schedule(rule):
    logic = rule["logic"]
    period = logic["window_minutes"]
    frequency = rule["run_every_minutes"]
    if frequency > period:
        raise ValueError("Run interval exceeds the detection window")
    lookback = period * (1 + logic.get("baseline", {}).get("history_days", 0))
    if lookback > 20160 or (lookback >= 2880 and frequency < 60):
        raise ValueError("Long history requires an hourly cadence and at most 14 days")
    # Explicit minute lists stagger executions while retaining a fixed cadence.
    offset = int(rule["id"][-3:]) % frequency
    minutes = ",".join(str(m) for m in range(offset, 60, frequency))
    cron = f"{minutes} * * * *"
    span = f"{lookback // 1440}d" if "baseline" in logic else f"{lookback}m"
    cortex = {"execution_mode": "SCHEDULED"}
    if frequency < 10 or lookback > 7 * 1440:
        cortex = {"execution_mode": "REVIEW_REQUIRED",
                  "reason": "Verify support for this cadence and lookback before creating a correlation rule."}
    else:
        cortex.update(crontab=cron, search_window=f"{lookback} minutes")
    return {
        "enabled": False, "timezone": "UTC", "lookback_minutes": lookback,
        "splunk": {"cron_schedule": cron, "dispatch.earliest_time": "-" + span, "dispatch.latest_time": "now"},
        "sentinel": {"queryFrequency": duration(frequency), "queryPeriod": duration(lookback),
                     "triggerOperator": "GreaterThan", "triggerThreshold": 0},
        "xsiam": cortex,
    }


def validate_source(rule, identities):
    if GENERATED.intersection(rule):
        raise ValueError("Generated sections must follow the generated marker")
    if date.fromisoformat(rule["created"]) > date.fromisoformat(rule["modified"]):
        raise ValueError("modified must be on or after created")
    uid = UUID(rule["uuid"])
    if uid in identities:
        raise ValueError(f"Duplicate UUID also used by {identities[uid]}")
    identities[uid] = rule["id"]
    if (rule["id"].startswith("EXAMPLE-") or rule["logic"]["where"]["feed"] == "example_feed"
            or rule["reference"].startswith("https://example.org/") or rule["author"] == "Example Author"
            or rule["source"] in ("Example authorization audit", "Example AWS audit")
            or rule.get("unmapped_reason", "").startswith("Replace this rationale")
            or rule["uuid"] == "00000000-0000-4000-8000-000000000001"):
        raise ValueError("Replace example identifiers before adding a detection")
    for field in ("author", "title", "description", "source", "tuning", "unmapped_reason"):
        value = rule.get(field, "unused")
        if not value.strip() or re.search(r"(?i)\b(TODO|TBD|FIXME|CHANGEME)\b|\{\{|<[^>]+>", value):
            raise ValueError(f"Unfilled {field}")


def generate(rule, fields):
    logic = rule["logic"]
    kind = "ordered_pair" if "preceded_by" in logic else "baseline" if "baseline" in logic else "distinct_count"
    return {
        "mitre": mitre_details(rule["techniques"]),
        "schedule": schedule(rule),
        "alert": {
            "condition": "result_rows > 0",
            "group_by": list(logic["group_by"]),
            "suppression_enabled": False,
        },
        "requirements": {
            "detection_type": kind,
            "fields": fields,
            "timestamp": {"splunk": "_time", "sentinel": "TimeGenerated", "xsiam": "_time"},
        },
        "testing": {
            "fixture": "tests/examples.yaml", "case_id": rule["id"],
            "expected_rows": 1, "expected_hits": logic.get("threshold", 1),
        },
    }


def dump_metadata(rule, fields):
    return yaml.safe_dump(generate(rule, fields), sort_keys=False, allow_unicode=True, width=120)
