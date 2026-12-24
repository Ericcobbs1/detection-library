"""Offline tests. Synthetic metadata only. No tenant connections."""
import re
import unittest
from collections import defaultdict

from tools.splunk_replay import replay

import yaml
from jsonschema import ValidationError

from tools.library import AI, AWS, ROOT, SCHEMA, Draft202012Validator, UniqueLoader, render, rules


def match(logic, rows):
    """Reference semantics for canonical events. Age is in seconds at search time."""
    if "preceded_by" in logic:
        start, end = defaultdict(list), defaultdict(list)
        for row in rows:
            group = tuple(row.get(k) for k in logic["group_by"])
            if not all(group) or not 0 < row["age"] <= logic["window_minutes"] * 60:
                continue
            if logic["preceded_by"].items() <= row.items():
                start[group].append(row["age"])
            if logic["where"].items() <= row.items():
                end[group].append(row["age"])
        return {k: 1 for k in start.keys() & end.keys() if max(start[k]) > min(end[k])}
    if "baseline" in logic:
        config = logic["baseline"]
        buckets = defaultdict(lambda: defaultdict(set))
        for row in rows:
            group = tuple(row.get(k) for k in logic["group_by"])
            uid = row.get(logic["distinct_by"])
            day = row["age"] // 86400
            if all(group) and uid and 0 < row["age"] and day <= config["history_days"]:
                if logic["where"].items() <= row.items():
                    buckets[group][day].add(uid)
        result = {}
        for group, periods in buckets.items():
            now = len(periods[0])
            history = [len(files) for day, files in periods.items() if day]
            if (len(history) >= config["min_active_days"] and now >= logic["threshold"]
                    and now * len(history) > config["multiplier"] * sum(history)):
                result[group] = now
        return result
    grouped = defaultdict(set)
    for row in rows:
        if not 0 < row.get("age", 10) <= 60 * logic["window_minutes"]:
            continue
        if any(row.get(k) != v for k, v in logic["where"].items()):
            continue
        group = tuple(row.get(k) for k in logic["group_by"])
        uid = row.get(logic["distinct_by"])
        if all(group) and uid:
            grouped[group].add(uid)
    return {k: len(v) for k, v in grouped.items() if len(v) >= logic["threshold"]}


def read_xql(text):
    """Parse only this library's six-stage XQL subset as an independent check."""
    stages = [s.strip() for s in text.strip().split("|")]
    config, dataset, filters, first, second, cutoff = stages
    if dataset not in ("dataset = ai_audit", "dataset = aws_ocsf_api") or not filters.startswith("filter "):
        raise ValueError("Unexpected dataset or filter")
    minutes = int(re.fullmatch(r"config timeframe = (\d+)m", config)[1])
    threshold = int(re.fullmatch(r"filter hits >= (\d+)", cutoff)[1])
    fields = re.fullmatch(r"comp max\(_time\) as last_seen by ([a-z_, ]+)", first)[1].split(", ")
    keys = re.fullmatch(
        r"comp count\(\) as hits, max\(last_seen\) as last_event_time by ([a-z_, ]+)", second
    )[1].split(", ")
    where, guards = {}, []
    for clause in filters.removeprefix("filter ").split(" and "):
        name, op, value = re.fullmatch(r'([a-z_]+) (!?=) "([a-zA-Z0-9._-]*)"', clause).groups()
        if op == "!=" and value == "":
            guards.append(name)
        elif op == "=" and value and name not in where:
            where[name] = value
        else:
            raise ValueError(clause)
    if fields[:-1] != keys or guards != fields:
        raise ValueError("Grouping mismatch")
    return dict(group_by=keys, where=where, threshold=threshold,
                window_minutes=minutes, distinct_by=fields[-1])


class LibraryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.items = {r["id"]: r for r in rules()}
        cls.fixtures = yaml.load((ROOT / "tests/examples.yaml").read_text(), Loader=UniqueLoader)

    def test_coverage(self):
        self.assertEqual(set(self.items), set(self.fixtures))
        for rid, rule in self.items.items():
            with self.subTest(rule=rid):
                self.assertEqual(rule["logic"].get("threshold", 1), self.fixtures[rid]["hits"])
                self.assertNotIn("actor_id", rule["logic"]["where"])
                self.assertEqual(rule["queries"], render(rule["logic"], AWS if rid.startswith("AWS-") else AI))

    def test_xql_roundtrip(self):
        for rid, rule in self.items.items():
            with self.subTest(rule=rid):
                logic, query = rule["logic"], rule["queries"]["xsiam"]
                if "preceded_by" in logic:
                    self.assertIn("min(start_time) as first_seen, max(end_time) as last_event_time", query)
                    self.assertIn("by " + ", ".join(logic["group_by"]), query)
                    self.assertIn("filter last_event_time > first_seen", query)
                elif "baseline" in logic:
                    self.assertIn("config timeframe = 14d", query)
                    self.assertIn("by tenant_id, actor_id, period, target_id", query)
                    self.assertIn("active_days >= 7 and hits >= 20 and hits > multiply(daily_mean, 3)", query)
                else:
                    self.assertEqual(read_xql(query), logic)

    def test_boundaries(self):
        for rid, rule in self.items.items():
            with self.subTest(rule=rid):
                logic = rule["logic"]
                if "preceded_by" in logic or "baseline" in logic:
                    continue  # Dedicated sequence and historical fixtures below.
                example = self.fixtures[rid]
                uid, n = logic["distinct_by"], example["hits"]
                rows = [dict(example["event"], **{uid: f"item-{i}"}) for i in range(n)]
                group = tuple(rows[0][k] for k in logic["group_by"])
                self.assertEqual(match(logic, rows * 2), {group: n})
                self.assertEqual(match(logic, rows[:-1]), {})
                self.assertEqual(match(logic, [r | example["noise"] for r in rows]), {})
                self.assertEqual(match(logic, [dict(r, age=0) for r in rows]), {})
                edge = 60 * logic["window_minutes"]
                self.assertEqual(match(logic, [dict(r, age=edge) for r in rows]), {group: n})
                self.assertEqual(match(logic, [dict(r, age=edge + 1) for r in rows]), {})
                for key in rows[0]:
                    self.assertEqual(match(logic, [r | {key: ""} for r in rows]), {}, key)
                    missing = [{k: v for k, v in r.items() if k != key} for r in rows]
                    self.assertEqual(match(logic, missing), {}, key)
                for key in logic["group_by"]:
                    changed = [r | {key: "other"} for r in rows]
                    self.assertEqual(len(match(logic, rows + changed)), 2, key)
                    if n > 1:
                        self.assertEqual(match(logic, rows[:-1] + changed[-1:]), {}, key)

    def test_ordered_session(self):
        logic, f = self.items["AI-018"]["logic"], self.fixtures["AI-018"]
        start, end = f["start"], f["event"]
        self.assertEqual(match(logic, [end, start, start]), {("org-a", "user-a", "session-a"): 1})
        for patch in ({"age": 5}, {"age": 60}, {"age": 7201}, {"outcome": "failure"},
                      {"verdict": "clear"}, {"operation": "logout"}, {"feed": "other"}):
            self.assertEqual(match(logic, [start | patch, end]), {})
        for key in logic["group_by"]:
            self.assertEqual(match(logic, [start, end | {key: "another"}]), {})
            self.assertEqual(match(logic, [start | {key: ""}, end | {key: ""}]), {})
        for rows in ([start], [end], [start, end | f["noise"]]):
            self.assertEqual(match(logic, rows), {})

    def test_rolling_file_counts(self):
        logic, f = self.items["AI-019"]["logic"], self.fixtures["AI-019"]

        def day(d, n):
            return [dict(f["event"], age=d*86400 + 60, target_id=f"file-{i}") for i in range(n)]

        days = f["history"]["days"]
        history = [row for d in range(1, days+1) for row in day(d, f["history"]["files_per_day"])]
        current = day(0, f["hits"])
        self.assertEqual(match(logic, (history + current)*2), {("org-a", "user-a"): 20})
        self.assertEqual(match(logic, history + current[:-1]), {})
        self.assertEqual(match(logic, history + [r | f["noise"] for r in current]), {})
        self.assertEqual(match(logic, history + [dict(r, actor_id="other") for r in current]), {})
        self.assertEqual(match(logic, history + [dict(r, tenant_id="other") for r in current]), {})
        self.assertEqual(match(logic, history + [dict(r, target_id="") for r in current]), {})
        six = history[4:]
        self.assertEqual(match(logic, six + current + day(14, 4)), {})
        self.assertTrue(match(logic, six + current + day(13, 4)))
        seven = [row for d in range(1, 8) for row in day(d, 7)]
        self.assertEqual(match(logic, seven + day(0, 21)), {})
        self.assertTrue(match(logic, seven + day(0, 22)))

    def test_synthetic_replays(self):
        for rid, rule in self.items.items():
            with self.subTest(rule=rid):
                q = replay(rule, self.fixtures[rid])
                self.assertTrue(q.startswith("| makeresults count="))
                self.assertNotIn("index=", q)
                self.assertTrue(q.endswith(rule["queries"]["splunk"].split("\n", 1)[1]))
                self.assertLess(len(q), 5000)

    def test_invalid_correlations(self):
        seq, hist = self.items["AI-018"]["logic"], self.items["AI-019"]["logic"]
        with self.assertRaises(ValueError):
            render(seq | {"preceded_by": seq["where"]})
        with self.assertRaises(ValueError):
            render(hist | {"window_minutes": 60})
        with self.assertRaises(ValueError):
            render(hist | {"baseline": hist["baseline"] | {"min_active_days": 14}})
        with self.assertRaises(ValidationError):
            Draft202012Validator(SCHEMA).validate(self.items["AI-018"] | {"logic": seq | {"threshold": 1}})

    def test_input_guards(self):
        with self.assertRaises(ValueError):
            yaml.load("id: a\nid: b", Loader=UniqueLoader)
        rule = next(iter(self.items.values()))
        logic = rule["logic"]
        with self.assertRaises(ValueError):
            render(logic | {"distinct_by": "tenant_id"})
        for patch in [{"where": {"feed": "demo", "operation": "bad | syntax"}},
                      {"threshold": 0}, {"group_by": ["actor_id"]}]:
            with self.assertRaises(ValidationError):
                Draft202012Validator(SCHEMA).validate(rule | {"logic": logic | patch})

    def test_validation_badge_expires(self):
        from tools.library import evidence_digest
        rule = self.items["AI-010"]
        demo = replay(rule, self.fixtures[rule["id"]])
        before = evidence_digest(rule, demo)
        self.assertNotEqual(before, evidence_digest(rule, demo + " "))
        for key in rule["queries"]:
            changed = rule | {"queries": rule["queries"] | {key: "changed"}}
            self.assertNotEqual(before, evidence_digest(changed, demo))

    def test_catalog_metadata_and_index(self):
        import json
        names = json.loads((ROOT / "docs/techniques.json").read_text())
        index = (ROOT / "docs/detections.md").read_text()
        for rid, item in self.items.items():
            with self.subTest(rule=rid):
                self.assertTrue(all(names[t] for t in item["techniques"]))
                self.assertIn(f"[{rid}](../detections/", index)
