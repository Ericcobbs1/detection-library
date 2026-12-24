"""Synthetic OCSF input through to portable AWS rule semantics."""
import json
import unittest

from tools.aws_ocsf import project, validate_aws
from tools.library import rules
from test_library import match


def event(service, op, data):
    return {"class_uid": 6003, "status_id": 1, "time": 1767225600123,
            "actor": {"user": {"uid": "principal-a"}},
            "cloud": {"account": {"uid": "org-a"}, "region": "region-a"},
            "api": {"service": {"name": service + ".amazonaws.com"},
                    "operation": op, "request": {"data": data}}}


SAMPLES = {
    "AWS-001": ("securitylake", "UpdateSubscriber", "UpdateSubscriberNotification", "subscriberId"),
    "AWS-003": ("backup", "DeleteBackupVaultLockConfiguration", "UpdateRecoveryPointLifecycle", "backupVaultName"),
}
BURSTS = {
    "AWS-004": ("backup", "DeleteRestoreTestingSelection", "RestoreTestingSelectionName",
                {"RestoreTestingPlanName": "plan-a"}, 3),
    "AWS-005": ("backup", "DeleteBackupVaultNotifications", "backupVaultName", {}, 3),
    "AWS-006": ("backup", "CancelLegalHold", "legalHoldId", {}, 2),
    "AWS-007": ("route53resolver", "DisassociateResolverQueryLogConfig", "ResourceId",
                {"ResolverQueryLogConfigId": "config-a"}, 3),
    "AWS-008": ("guardduty", "DeleteMalwareProtectionPlan", "MalwareProtectionPlanId", {}, 2),
}


class OcsfTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.aws = {r["id"]: r for r in rules() if r["id"].startswith("AWS-")}

    def test_profile(self):
        for rule in self.aws.values():
            logic = rule["logic"]
            validate_aws(logic)
            with self.assertRaises(ValueError):
                validate_aws(logic | dict(where=logic["where"] | {"operation": "unknown"}))
            with self.assertRaises(ValueError):
                validate_aws(logic | dict(group_by=["tenant_id", "actor_id"]))
            for lang, name in zip(("splunk", "sentinel", "xsiam"),
                                  ("aws:ocsf:api", "AwsOcsfApi_CL", "aws_ocsf_api")):
                q = rule["queries"][lang]
                self.assertIn(name, q)
                for stage in [logic["where"], logic.get("preceded_by", {})]:
                    for value in stage.values():
                        self.assertIn('"' + value + '"', q)

    def check_pair(self, rid, start, end):
        logic = self.aws[rid]["logic"]
        a, b = dict(start, age=90), dict(end, age=10)
        self.assertEqual(list(match(logic, [b, a, b]).values()), [1])
        for bad in [{"age": 1}, {"age": 10}, {"age": 3601}, {"outcome": "failed"},
                    {"feed": "other"}, {"operation": "other"}]:
            self.assertFalse(match(logic, [a | bad, b]))
        for key in logic["group_by"]:
            self.assertFalse(match(logic, [a, b | {key: "other"}]))
            self.assertFalse(match(logic, [a | {key: ""}, b]))

    def test_same_resource(self):
        for rid, (service, before, after, field) in SAMPLES.items():
            a, = project(event(service, before, {field: "one"}))
            b, = project(event(service, after, json.dumps({field: "one"})))
            self.check_pair(rid, a, b)

    def test_affected_region(self):
        src = {"sourceName": "VPC_FLOW"}
        start = event("securitylake", "DeleteDataLakeOrganizationConfiguration", {
            "autoEnableNewAccount": [{"region": "region-b", "sources": [src, {"sourceName": "SH_FINDINGS"}]}]})
        end = event("securitylake", "DeleteAwsLogSource", {
            "sources": [dict(src, regions=["region-b", "region-c"])]})
        a, unrelated = project(start)
        b, elsewhere = project(end)
        self.assertEqual((a["target_id"], b["region_id"]), ("VPC_FLOW", "region-b"))
        self.check_pair("AWS-002", a, b)
        logic = self.aws["AWS-002"]["logic"]
        self.assertFalse(match(logic, [dict(a, age=20), dict(elsewhere, age=5)]))
        self.assertFalse(match(logic, [dict(unrelated, age=20), dict(b, age=5)]))

    def test_distinct_resources(self):
        for rid, (service, op, param, extra, size) in BURSTS.items():
            with self.subTest(rid=rid):
                logic = self.aws[rid]["logic"]
                rows = [next(project(event(service, op, extra | {param: f"item-{i}"}))) for i in range(size)]
                self.assertEqual(list(match(logic, rows * 2).values()), [size])
                self.assertFalse(match(logic, rows[:-1] * 4))
                if extra:
                    self.assertFalse(match(logic, rows[:-1] + [rows[-1] | dict(policy_id="other")]))

    def test_fail_closed_and_minimize(self):
        raw = event("backup", "CancelLegalHold", {"legalHoldId": "hold-a", "cancelDescription": "synthetic"})
        row, = project(raw)
        self.assertNotIn("synthetic", json.dumps(row))
        self.assertEqual(row["event_time"], "2026-01-01T00:00:00.123+00:00")
        for patch in [{"class_uid": 6002}, {"status_id": 2}, {"time": 10}, {"actor": None},
                      {"cloud": {}}, {"api": raw["api"] | {"response": {"error": "Denied"}}},
                      *({"api": raw["api"] | {"request": {"data": d}}}
                        for d in ["broken", {}, {"legalHoldId": " "}, {"legalHoldId": []}, {"legalHoldId": "REDACTED"}])]:
            self.assertEqual(list(project(raw | patch)), [])
