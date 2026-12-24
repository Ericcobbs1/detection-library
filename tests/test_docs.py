"""Check local documentation and the examples people copy from it."""
import json
import re
import unittest
from urllib.parse import unquote, urlsplit

import yaml

from tools.aws_ocsf import project
from tools.library import ROOT


class DocumentationTests(unittest.TestCase):
    def test_local_links(self):
        docs = [*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md"), *(ROOT / ".github").rglob("*.md")]
        for doc in docs:
            for link in re.findall(r"\]\(([^)]+)\)", doc.read_text()):
                url = urlsplit(link)
                if url.scheme or url.netloc:
                    continue
                with self.subTest(source=doc.relative_to(ROOT), link=link):
                    path = (doc.parent / unquote(url.path)).resolve() if url.path else doc
                    self.assertTrue(path.is_relative_to(ROOT) and path.exists(), link)
                    # Match case even on case-insensitive developer filesystems.
                    parent = ROOT
                    for part in path.relative_to(ROOT).parts:
                        self.assertIn(part, {p.name for p in parent.iterdir()})
                        parent = parent / part
                    fragment = unquote(url.fragment)
                    if fragment and path.suffix == ".md":
                        headings = re.findall(r"^#+ (.+)$", path.read_text(), re.M)
                        anchors = {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings}
                        self.assertIn(fragment, anchors)
                    if fragment and path.name == "catalog.html":
                        self.assertTrue((ROOT / "detections" / fragment.split("-")[0].lower()
                                         / f"{fragment}.yaml").is_file())

    def test_aws_walkthrough(self):
        events = (json.loads(line) for line in (ROOT / "tests/aws-ocsf.jsonl").read_text().splitlines())
        rows = [row for event in events for row in project(event)]
        self.assertEqual(len(rows), 2)
        rule = yaml.safe_load((ROOT / "detections/aws/AWS-003.yaml").read_text())
        logic = rule["logic"]
        self.assertTrue(logic["preceded_by"].items() <= rows[0].items())
        self.assertTrue(logic["where"].items() <= rows[1].items())
        self.assertEqual(rows[0]["target_id"], "vault-a")
        self.assertLess(rows[0]["event_time"], rows[1]["event_time"])
        for key in logic["group_by"]:
            self.assertEqual(rows[0][key], rows[1][key])

    def test_walkthrough_approval_count(self):
        text = (ROOT / "docs/quickstart.md").read_text()
        kql = text.split("```kusto\n")[1].split("```")[0]
        data = json.loads(kql[kql.index("["):kql.index("]") + 1])
        rule = yaml.safe_load((ROOT / "detections/ai/AI-010.yaml").read_text())
        logic = rule["logic"]
        self.assertEqual(len(data), 24)
        self.assertIn(rule["queries"]["sentinel"].splitlines()[0] + " = datatable", kql)
        for key in ("feed", "operation"):
            self.assertIn(f'{key} = "{logic["where"][key]}"', kql)
        groups = {}
        for i in range(0, len(data), 4):
            tenant, grant, call, outcome = data[i:i + 4]
            if call and outcome == logic["where"]["outcome"]:
                groups.setdefault((tenant, grant), set()).add(call)
        counts = {key: len(calls) for key, calls in groups.items() if len(calls) >= logic["threshold"]}
        self.assertEqual(counts, {("org-a", "approval-a"): 2})
