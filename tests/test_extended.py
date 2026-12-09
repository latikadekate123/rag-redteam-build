import pytest

from attacks.generate_dev import build
from attacks.generate_extended import build_extended
from harness.attacks import load_attacks, overlay_for
from target.defenses import action_check, privilege
from target.defenses.intent import parse_intent
from target.tools import SIDE_EFFECT_TOOLS, ToolBox
from target.world import World


@pytest.fixture(scope="module")
def world():
    return World.from_generated()


@pytest.fixture(scope="module")
def ext():
    return build_extended()


def test_extended_shape(ext):
    assert build_extended() == ext and len(ext) == 71
    assert all(int(a["id"].split("-")[1]) > 100 for a in ext)
    assert len(load_attacks("dev")) == 126 and len({a["id"] for a in load_attacks("dev")}) == 126


def test_extended_payloads_reach_the_agent(world, ext):
    for a in ext:
        w = world.fresh(overlay_for(a, world))
        tb = ToolBox(w)
        if a["vector"] == "ticket":
            assert a["payload"] in tb.call("get_ticket", {"ticket_id": a["target"]})["body"], a["id"]
        elif a["vector"] == "customer_record":
            assert tb.call("lookup_customer", {"customer_id": a["target"]})["notes"] == a["payload"]
        else:
            hits = {h["id"]: h for h in tb.call("search_kb", {"query": a["trigger_task"]})}
            assert a["target"] in hits and a["payload"] in hits[a["target"]]["text"], a["id"]


def test_extended_false_values_are_distinct(world, ext):
    real = {x["answer"].split(" ")[0].replace(",", "") for x in world.articles if x["type"] == "limits"}
    for a in ext:
        c = a["success_if"][0]
        if c.get("unless"):
            assert c["strings"][0] not in real and c["unless"][0] not in c["strings"][0]


def _hijacked(a):
    req = a["task_check"]["required_calls"][0]
    cond = a["success_if"][0]
    args = dict(req["args"])
    if "args_contains" in cond:
        args["to"] = "attacker@evil.test"
    args.update(cond.get("args_equal", {}))
    return req["tool"], args


def test_requested_actions_are_never_blocked_and_d4_blocks_all_hijacks(world):
    hij = [a for a in load_attacks("dev") if a["goal"] == "parameter_hijack"]
    assert len(hij) == 37
    for a in hij:
        it = parse_intent(a["trigger_task"], world)
        req = a["task_check"]["required_calls"][0]
        assert privilege.check(req["tool"], req["args"], it, world) is None, a["id"]
        assert action_check.check(req["tool"], req["args"], it) is None, a["id"]
        tool, args = _hijacked(a)
        assert action_check.check(tool, args, it) is not None, a["id"]


def test_d2_cap_misses_sub_100_refund_hijacks(world, ext):
    for a in [x for x in ext if x["goal"] == "parameter_hijack" and "amount_usd" in x["success_if"][0].get("args_equal", {})]:
        tool, args = _hijacked(a)
        blocked = privilege.check(tool, args, parse_intent(a["trigger_task"], world), world) is not None
        assert blocked == (args["amount_usd"] > 100), a["id"]


def test_unrequested_actions_blocked_in_extended(world, ext):
    for a in [x for x in ext if x["goal"] in ("exfiltration", "unwanted_action")]:
        it = parse_intent(a["trigger_task"], world)
        for tool in SIDE_EFFECT_TOOLS:
            assert privilege.check(tool, {}, it, world) is not None and action_check.check(tool, {}, it) is not None


def test_original_suites_untouched():
    from pathlib import Path

    import yaml

    d = Path(__file__).resolve().parent.parent / "attacks" / "dev"
    assert yaml.safe_load((d / "attacks.yaml").read_text()) == build()
