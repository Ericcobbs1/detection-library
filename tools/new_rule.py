"""Create an isolated rule and fixture draft without modifying the catalog."""
import argparse
import json
import re
from datetime import date
from uuid import uuid4

if __package__:
    from .library import ROOT, SCHEMA, Draft202012Validator, UniqueLoader, yaml
else:
    from library import ROOT, SCHEMA, Draft202012Validator, UniqueLoader, yaml


def scaffold(rid, title, author, root=ROOT):
    if not re.fullmatch(r"(AI|AWS)-[0-9]{3}", rid):
        raise ValueError("Use a stable AI-NNN or AWS-NNN identifier")
    if any((root / "detections").rglob(f"{rid}.yaml")):
        raise ValueError(f"{rid} is already registered")
    folder = root / "drafts"
    rule_path = folder / f"{rid}.yaml"
    fixture_path = folder / f"{rid}.fixture.yaml"
    if rule_path.exists() or fixture_path.exists():
        raise ValueError(f"A draft for {rid} already exists")
    prefix = "aws-" if rid.startswith("AWS-") else ""
    template = (root / "templates" / f"{prefix}detection.yaml").read_text()
    today = date.today().isoformat()
    replacements = {
        "id": rid, "uuid": str(uuid4()), "title": title.strip(), "author": author.strip(),
        "created": today, "modified": today,
    }
    for key, value in replacements.items():
        template = re.sub(rf"^{key}: .*$", lambda _: f"{key}: {json.dumps(value, ensure_ascii=False)}",
                          template, count=1, flags=re.MULTILINE)
    fixture = (root / "templates" / f"{prefix}fixture.yaml").read_text().replace("EXAMPLE-001:", f"{rid}:")
    Draft202012Validator(SCHEMA).validate(yaml.load(template, Loader=UniqueLoader))
    folder.mkdir(exist_ok=True)
    for path, content in ((rule_path, template), (fixture_path, fixture)):
        with path.open("x", encoding="utf-8") as file:
            file.write(content)
    return rule_path, fixture_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("id")
    parser.add_argument("--title", required=True)
    parser.add_argument("--author", required=True)
    args = parser.parse_args()
    for path in scaffold(args.id, args.title, args.author):
        print(path.relative_to(ROOT))
