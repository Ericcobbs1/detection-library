"""Prepare a synthetic SPL replay from a validated rule. Does not contact Splunk or read indexes."""
import json
import re


def literal(value):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+", value):
        raise ValueError("Synthetic fixtures require plain identifiers")
    return json.dumps(value)


def setup(count, values):
    assignments = ", ".join(f"{k}={v}" for k, v in values.items())
    return f"| makeresults count={count}\n| streamstats count AS n\n| eval {assignments}\n"


def threshold_rows(logic, example):
    n = example["hits"]
    key = logic["distinct_by"]
    # One full group plus a duplicate and a near miss. A second tenant
    # stays one below threshold. Its last record has a missing ID.
    values = {k: literal(v) for k, v in example["event"].items()}
    values["tenant_id"] = f'if(n<={n+2},"org-a","org-b")'
    values[key] = f'if(n={2*n+2},null(),"id-".tostring(if(n={n+1},1,n)))'
    for k, v in example["noise"].items():
        values[k] = f"if(n={n+2},{literal(v)},{values[k]})"
    return setup(2*n+2, values)


def sequence_rows():
    # Pairs cover success, reverse/tied times, different sessions, tenants,
    # actors, failed login, low risk and an absent session identifier.
    return setup(18, {
        "pair_id": "ceil(n/2)", "login": "n%2",
        "tenant_id": 'if(n=10,"org-b","org-a")',
        "actor_id": 'if(n=12,"user-b","user-a")',
        "session_id": 'if(n=18,null(),if(n=8,"other","s-".tostring(pair_id)))',
        "feed": 'if(login=1,"entra_signin","copilot_activity")',
        "operation": 'if(login=1,"sign_in","CopilotInteraction")',
        "verdict": 'if(n=15,"low","elevated_risk")',
        "outcome": 'if(n=13,"failed","success")',
        "_time": "now()-case(n=3,1,n=5,60,login=1,3600,true(),60)",
    })


def aws_sequence(logic, example):
    # Eight independent pairs. Only pair one has a valid complete sequence.
    start, end = example["start"], example["event"]
    keys = logic["group_by"]
    if (set(start) != set(keys) | set(logic["preceded_by"])
            or set(end) != set(keys) | set(logic["where"])
            or not logic["preceded_by"].items() <= start.items()
            or not logic["where"].items() <= end.items()
            or any(start[k] != end[k] for k in keys)):
        raise ValueError("AWS sequence fixture disagrees with the rule")
    return setup(16, {
        "pair_id": "ceil(n/2)", "initial": "n%2",
        "tenant_id": 'if(n=8,"org-b","org-a")',
        "actor_id": 'if(n=10,"user-b","user-a")',
        "region_id": 'if(n=12,"region-b","region-a")',
        "target_id": 'if(n=14,null(),"resource-".tostring(pair_id))',
        "feed": literal(end["feed"]),
        "operation": f'if(initial=1,{literal(start["operation"])},{literal(end["operation"])})',
        "outcome": 'if(n=16,"failed","success")',
        "_time": "now()-case(n=3,1,n=5,30,initial=1,120,true(),30)",
    })


def baseline_rows():
    # Each user has 21 current rows and seven historical days of seven
    # rows. Simulate duplicates, cold starts, failed reads and a split tenant.
    return setup(420, {
        "actor_id": '"user-".tostring(ceil(n/70))',
        "pos": "(n-1)%70",
        "day_num": "if(pos<21,0,1+floor((pos-21)/7))",
        "_time": "now()-day_num*86400-60",
        "tenant_id": 'if(actor_id="user-6" AND day_num=7,"org-b","org-a")',
        "feed": '"copilot_activity"', "operation": '"resource_access"',
        "verdict": '"sensitivity_labelled"',
        "outcome": 'if((actor_id="user-3" AND day_num=7) OR (actor_id="user-5" AND pos<2),"failed","success")',
        "file_num": 'case(day_num>0 AND actor_id="user-2",pos%7,day_num>0,pos%4,actor_id="user-4",pos%19,actor_id="user-2",pos,true(),pos%20)',
        "target_id": '"file-".tostring(file_num)',
    })


def replay(rule, example):
    logic = rule["logic"]
    if "preceded_by" in logic and rule["id"] != "AI-018" and not rule["id"].startswith("AWS-"):
        raise ValueError("Add a matching sequence replay for this rule")
    if "baseline" in logic and rule["id"] != "AI-019":
        raise ValueError("Add a matching historical replay for this rule")
    if "preceded_by" in logic:
        source = aws_sequence(logic, example) if rule["id"].startswith("AWS-") else sequence_rows()
    elif "baseline" in logic:
        source = baseline_rows()
    else:
        fields = set(logic["group_by"]) | {logic["distinct_by"]} | set(logic["where"])
        if fields != set(example["event"]) or not set(example["noise"]) <= fields:
            raise ValueError("Unexpected fixture fields")
        if example["hits"] != logic["threshold"]:
            raise ValueError("Fixture and detection thresholds differ")
        source = threshold_rows(logic, example)
    return source + rule["queries"]["splunk"].split("\n", 1)[1]
