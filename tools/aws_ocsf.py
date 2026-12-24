"""Project supported OCSF CloudTrail JSON lines into the AWS detection fields."""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

OPERATIONS = json.loads((Path(__file__).resolve().parents[1] / "profiles/aws-ocsf.json").read_text())


def field(obj, key):
    if not isinstance(obj, dict):
        return None
    # Some request codecs preserve the initial capital of AWS API parameter names.
    return obj.get(key, obj.get(key[0].upper() + key[1:]))


def items(value):
    return value if isinstance(value, list) else []


def resources(params, mapping):
    if mapping == "auto_enable_sources":
        for entry in items(field(params, "autoEnableNewAccount")):
            for source in items(field(entry, "sources")):
                yield dict(region_id=field(entry, "region"), target_id=field(source, "sourceName"))
    elif mapping == "removed_sources":
        for source in items(field(params, "sources")):
            for region in items(field(source, "regions")):
                yield dict(region_id=region, target_id=field(source, "sourceName"))
    else:
        yield {key: field(params, param) for key, param in mapping.items()}


def usable(value):
    excluded = {"-", "unknown", "null", "redacted", "<redacted>", "hidden_due_to_security_reasons"}
    return isinstance(value, str) and value.strip() and value == value.strip() and value.lower() not in excluded


def project(event):
    """Yield successful, attributable API calls with explicit resource identifiers."""
    if not isinstance(event, dict) or event.get("class_uid") != 6003 or type(event.get("status_id")) is not int or event["status_id"] != 1:
        return
    api, cloud = event.get("api"), event.get("cloud")
    if field(field(api, "response"), "error"):
        return
    service, op = field(field(api, "service"), "name"), field(api, "operation")
    if not isinstance(service, str) or not isinstance(op, str):
        return
    mapping = OPERATIONS.get(service, {}).get(op)
    if not mapping:
        return
    params = field(field(api, "request"), "data")
    if isinstance(params, str):
        try:
            params = json.loads(params)
        except json.JSONDecodeError:
            return
    stamp = event.get("time")
    if type(stamp) is not int or not 10**12 <= stamp < 10**13:
        return
    instant = datetime.fromtimestamp(stamp / 1000, timezone.utc)
    base = dict(tenant_id=field(field(cloud, "account"), "uid"),
                actor_id=field(field(event.get("actor"), "user"), "uid"),
                region_id=field(cloud, "region"), feed=service, operation=op, outcome="success")
    for target in resources(params, mapping):
        row = base | target
        if all(usable(v) for v in row.values()):
            yield dict(event_time=instant.isoformat(timespec="milliseconds"), **row)


def validate_aws(logic):
    keys = set(logic["group_by"])
    if not {"tenant_id", "actor_id", "region_id"} <= keys:
        raise ValueError("AWS correlations require account, actor and region")
    if "distinct_by" in logic:
        keys.add(logic["distinct_by"])
    for stage in [logic["where"], logic.get("preceded_by", logic["where"])]:
        mapping = OPERATIONS.get(stage["feed"], {}).get(stage["operation"])
        if not mapping or stage != dict(feed=logic["where"]["feed"], operation=stage["operation"], outcome="success"):
            raise ValueError("Unsupported AWS operation or outcome")
        targets = set(mapping) if isinstance(mapping, dict) else {"target_id"}
        if keys != {"tenant_id", "actor_id", "region_id"} | targets:
            raise ValueError("AWS group or distinct key disagrees with request mapping")


if __name__ == "__main__":
    count = skipped = 0
    for n, line in enumerate(sys.stdin, 1):
        try:
            rows = list(project(json.loads(line)))
        except json.JSONDecodeError:
            sys.exit(f"Invalid JSON on input line {n}")
        skipped += int(not rows)
        for row in rows:
            count += 1
            print(json.dumps(row))
    print(f"{count} rows projected, {skipped} input records skipped", file=sys.stderr)
