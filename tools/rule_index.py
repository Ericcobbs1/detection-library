"""Build the Markdown rule directory and README totals from the same inventory."""
from pathlib import Path


def cell(value):
    return " ".join(value.split()).replace("|", r"\|")


def trigger(logic):
    if "preceded_by" in logic:
        condition = "Ordered pair"
    elif "baseline" in logic:
        b = logic["baseline"]
        condition = f"≥{logic['threshold']} distinct and >{b['multiplier']}× daily mean"
    else:
        condition = f"≥{logic['threshold']} distinct"
    return f"{condition} / {logic['window_minutes']} min"


def documents(root: Path, rules: list):
    count = len(rules)
    queries = sum(len(r["queries"]) for r in rules)
    variant_count = sum(len(r.get("connector_queries", {})) for r in rules)
    summary = f"**{count} detections · {queries} portable queries · {variant_count} connector variants**"
    readme = root / "README.md"
    start, end = "<!-- inventory -->", "<!-- /inventory -->"
    text = readme.read_text()
    if text.count(start) != 1 or text.count(end) != 1 or text.index(start) > text.index(end):
        raise ValueError("Restore the inventory markers in README.md")
    yield readme, text.split(start)[0] + f"{start}\n{summary}\n{end}" + text.split(end)[1]

    lines = ["# Detection index", "", summary, "",
             "[First search](quickstart.md) · [Field matrix](field-matrix.md) · "
             "[Schedules](schedules.md) · [Back to the project](../README.md)", "",
             "Open a rule ID for its YAML and searches. Every rule includes SPL, XQL and KQL. "
             "The connector column lists additional source-specific versions. "
             "A dash means all three platforms require a mapped source.", "",
             "For a distinct count, the field in the last column identifies what to count. "
             "For an ordered pair, both events must share the grouping keys and occur in order.", ""]
    for family, guide in [("AI", "telemetry.md"), ("AWS", "aws-ocsf.md")]:
        group = [r for r in rules if r["id"].startswith(family + "-")]
        lines += [f"## {family} detections", "", f"{len(group)} rules · [Source mapping]({guide})", "",
                  "| ID | Detection | Severity | Source | Connector | Trigger | Counted field |",
                  "|---|---|---|---|---|---|---|"]
        for r in group:
            rid, logic = r["id"], r["logic"]
            platforms = {"sentinel": "Sentinel", "xsiam": "XSIAM"}
            variants = ", ".join(platforms[p] for p in r.get("connector_queries", {})) or "—"
            field = "`" + logic["distinct_by"] + "`" if "distinct_by" in logic else "—"
            lines.append(f"| [{rid}](../detections/{family.lower()}/{rid}.yaml) | {cell(r['title'])} | "
                         f"{r['severity'].title()} | {cell(r['source'])} | {variants} | {trigger(logic)} | {field} |")
        lines.append("")
    yield root / "docs/detections.md", "\n".join(lines)


def update_index(root, rules, rebuild):
    for path, expected in documents(root, rules):
        if path.exists() and path.read_text() == expected:
            continue
        if not rebuild:
            raise ValueError(f"Stale {path.name}. Run tools/library.py build")
        path.write_text(expected)
