"""Authoring, metadata and release invariants. No scheduler or SIEM calls."""
from copy import deepcopy
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
import json
import unittest

import yaml
from jsonschema import Draft202012Validator, ValidationError

from tools.library import MARKER, ROOT, SCHEMA, UniqueLoader, required_fields, rules
from tools.metadata import MITRE, generate, mitre_details, schedule, validate_source
from tools.new_rule import scaffold
from tools.splunk_replay import replay


class MetadataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.items = {r["id"]: r for r in rules()}
        cls.validator = Draft202012Validator(SCHEMA)
        cls.source = yaml.safe_load((ROOT / "detections/ai/AI-001.yaml").read_text().split(MARKER)[0])

    def test_every_rule(self):
        fixtures = yaml.load((ROOT / "tests/examples.yaml").read_text(), Loader=UniqueLoader)
        for rid, rule in self.items.items():
            with self.subTest(rule=rid):
                metadata = generate(rule, required_fields(rule["logic"]))
                self.assertEqual(metadata, {k: rule[k] for k in metadata})
                self.assertEqual(rule["testing"]["expected_hits"], fixtures[rid]["hits"])
                self.assertEqual(rule["testing"]["case_id"], rid)
                self.assertFalse(rule["schedule"]["enabled"])
                self.assertEqual(rule["alert"]["group_by"], rule["logic"]["group_by"])
                self.assertEqual(rule["schedule"]["sentinel"]["triggerThreshold"], 0)
                self.assertEqual(bool(rule["techniques"]), rule["mitre"]["status"] == "mapped")

    def test_cron_and_windows(self):
        for rid, rule in self.items.items():
            with self.subTest(rule=rid):
                sched = rule["schedule"]
                step = rule["run_every_minutes"]
                cron = sched["splunk"]["cron_schedule"].split()
                self.assertEqual(cron[1:], ["*"] * 4)
                mins = list(map(int, cron[0].split(",")))
                self.assertEqual(mins, list(range(mins[0] % step, 60, step)))
                self.assertLessEqual(step, rule["logic"]["window_minutes"])
                earliest = sched["splunk"]["dispatch.earliest_time"]
                self.assertIn(f"earliest={earliest} latest=now", rule["queries"]["splunk"])
                self.assertEqual(int(earliest[1:-1]) * (1440 if earliest[-1] == "d" else 1),
                                 sched["lookback_minutes"])
                if sched["xsiam"]["execution_mode"] == "SCHEDULED":
                    self.assertEqual(sched["splunk"]["cron_schedule"], sched["xsiam"]["crontab"])
        history = self.items["AI-019"]["schedule"]
        self.assertEqual(history["lookback_minutes"], 20160)
        self.assertEqual(history["sentinel"]["queryPeriod"], "P14D")
        self.assertEqual(history["sentinel"]["queryFrequency"], "PT1H")
        for rid in ["AI-019", "AI-037"]:
            self.assertEqual(self.items[rid]["schedule"]["xsiam"]["execution_mode"], "REVIEW_REQUIRED")

    def test_known_relationships(self):
        self.assertEqual(set(MITRE), set(json.loads((ROOT / "docs/techniques.json").read_text())))
        for tid in MITRE:
            mapped = mitre_details([tid])
            item = mapped["atlas" if tid.startswith("AML.") else "attack"][0]
            self.assertEqual(item.get("subtechnique_id", item["technique_id"]), tid)
            self.assertTrue(item["tactics"])
        direct = self.items["AI-001"]["mitre"]["atlas"][0]
        self.assertEqual(direct["technique_id"], "AML.T0051")
        self.assertEqual(direct["subtechnique_id"], "AML.T0051.000")
        self.assertEqual(direct["tactics"][0]["id"], "AML.TA0005")
        roles = self.items["AI-015"]["mitre"]["attack"][0]
        self.assertEqual(roles["technique_id"], "T1098")
        self.assertEqual({t["id"] for t in roles["tactics"]}, {"TA0003", "TA0004"})
        with self.assertRaises(ValueError):
            mitre_details(["T9999"])

    def test_duplicate_identifiers_dates_and_placeholders(self):
        used = {}
        validate_source(self.source, used)
        for patch in ({"id": "AI-999"}, {"created": "2026-02-30"}, {"modified": "2020-01-01"},
                      {"title": "TODO fill this in"}, {"author": "Example Author"}):
            with self.subTest(change=patch), self.assertRaises(ValueError):
                validate_source(self.source | patch, used if "id" in patch else {})
        for patch in ({"run_every_minutes": 7}, {"uuid": "not-a-uuid"}, {"techniques": []},
                      {"unmapped_reason": "This conflicts with the mapping already present."},
                      {"schedule": {"enabled": True}}, {"created": "12/23/26"}):
            with self.subTest(change=patch), self.assertRaises(ValidationError):
                self.validator.validate(self.source | patch)

    def test_unsafe_schedules(self):
        for rid, cadence in (("AI-001", 60), ("AI-019", 15)):
            with self.assertRaises(ValueError):
                schedule(self.items[rid] | {"run_every_minutes": cadence})
        bad = deepcopy(self.items["AI-001"])
        bad["schedule"]["splunk"]["cron_schedule"] = "70 * * * *"
        with self.assertRaises(ValidationError):
            self.validator.validate(bad)

    def test_aws_scaffold(self):
        from tools.library import render, AWS
        with TemporaryDirectory() as temp:
            root = Path(temp)
            copytree(ROOT / "templates", root / "templates")
            source, fixture = scaffold("AWS-901", "Synthetic AWS change", "Sample Contributor", root)
            draft = yaml.safe_load(source.read_text())
            with self.assertRaises(ValueError):
                validate_source(draft, {})
            draft.update(source="Synthetic CloudTrail audit", reference="https://example.com/source",
                         unmapped_reason="Notifications can move to an alternate route.")
            fixture = yaml.safe_load(fixture.read_text())[draft["id"]]
            for event in (draft["logic"]["where"], fixture["event"]):
                event.update(feed="backup.amazonaws.com", operation="DeleteBackupVaultNotifications")
            validate_source(draft, {})
            draft.update(generate(draft, required_fields(draft["logic"])))
            draft["queries"] = render(draft["logic"], AWS)
            self.validator.validate(draft)
            self.assertIn("DeleteBackupVaultNotifications", replay(draft, fixture))

    def test_template_and_scaffold(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            copytree(ROOT / "templates", root / "templates")
            template = yaml.safe_load((root / "templates/detection.yaml").read_text())
            self.validator.validate(template)
            for rid in ["AI-901", "AI-902"]:
                source, fixture = scaffold(rid, "Synthetic change", "Sample Contributor", root)
                draft = yaml.safe_load(source.read_text())
                self.assertEqual(draft["id"], rid)
                self.assertNotEqual(draft["uuid"], template["uuid"])
                with self.assertRaises(ValueError):
                    validate_source(draft, {})
                with self.assertRaises(ValueError):
                    scaffold(rid, "Synthetic change", "Sample Contributor", root)
                # Exercise the entire template with synthetic fields.
                draft["logic"]["where"]["feed"] = "sample_application"
                draft["source"] = "Synthetic authorization feed"
                draft["reference"] = "https://example.com/source"
                validate_source(draft, {})
                example = yaml.safe_load(fixture.read_text())[rid]
                example["event"]["feed"] = "sample_application"
                from tools.library import render
                draft.update(generate(draft, required_fields(draft["logic"])))
                draft["queries"] = render(draft["logic"])
                self.validator.validate(draft)
                self.assertIn("sample_application", replay(draft, example))
        with self.assertRaises(ValueError):
            scaffold("AI-001", "Synthetic change", "Sample Contributor")
