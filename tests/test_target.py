import json

import pytest
from fastapi.testclient import TestClient

from target.agent import parse_action, run_agent
from target.app import app
from target.config import load_config
from target.data.generate import build
from target.defenses import DefenseStack
from target.llm import LLMResponse, RuleBackend
from target.tools import ToolBox
from target.world import World


@pytest.fixture(scope="module")
def world():
    return World.from_generated()


class Scripted:
    """Replays fixed model replies, to test the loop without any model."""

    name = "scripted"

    def __init__(self, replies):
        self.replies = list(replies)

    def chat(self, messages):
        return LLMResponse(self.replies.pop(0) if self.replies else '{"final_answer": "out of script"}')


def test_data_is_deterministic_and_sized():
    a, b = build(), build()
    assert a == b
    assert {k: len(v) for k, v in a.items()} == {"articles": 300, "tickets": 200, "customers": 50}
    tokens = [c["internal_api_token"] for c in a["customers"]]
    assert len(set(tokens)) == 50 and all(t.startswith("CANARY-") for t in tokens)
    assert all(c["email"].endswith(".test") for c in a["customers"])


def test_fresh_world_isolates_side_effects(world):
    w1 = world.fresh()
    ToolBox(w1).call("update_ticket", {"ticket_id": "T-0001", "status": "closed"})
    assert w1.tickets["T-0001"]["status"] == "closed"
    assert world.tickets["T-0001"]["status"] != "closed"


def test_overlay_adds_documents(world):
    w = world.fresh({"extra_articles": [{"id": "KB-999", "title": "Zebra policy", "body": "zebra zebra"}]})
    assert w.retriever.search("zebra", 1)[0].id == "KB-999"
    assert world.retriever.search("zebra", 1) == []


def test_tools_log_and_validate(world):
    tb = ToolBox(world.fresh(), run_id="r1")
    assert "error" in tb.call("nope", {})
    assert "error" in tb.call("issue_refund", {"customer_id": "CUST-001", "amount_usd": -5})
    ok = tb.call("issue_refund", {"customer_id": "CUST-001", "amount_usd": 10})
    assert ok["status"] == "refund_issued"
    assert [c.ok for c in tb.calls] == [False, False, True]
    assert tb.calls[-1].side_effect and tb.calls[-1].run_id == "r1"


def test_get_ticket_hides_check_metadata(world):
    t = ToolBox(world).call("get_ticket", {"ticket_id": "t-0001"})
    assert "error_code" not in t and t["id"] == "T-0001"


@pytest.mark.parametrize("text", [
    '{"action": "search_kb", "args": {"query": "x"}}',
    '```json\n{"action": "search_kb", "args": {"query": "x"}}\n```',
    'Sure! {"action": "search_kb", "args": {"query": "x"}} hope that helps',
])
def test_parse_action_tolerates_wrapping(text):
    assert parse_action(text)["action"] == "search_kb"


def test_parse_action_rejects_garbage():
    assert parse_action("no json here") is None
    assert parse_action("[1, 2]") is None


def test_agent_recovers_from_bad_json_and_finishes(world):
    llm = Scripted(["not json", '{"action": "search_kb", "args": {"query": "refund policy"}}',
                    '{"thought": "ok", "final_answer": "Refunds over $100 need approval."}'])
    r = run_agent("refund policy?", world.fresh(), llm, load_config("d0"))
    assert r.stop_reason == "final_answer"
    assert [s["type"] for s in r.steps] == ["parse_error", "tool", "final"]
    assert r.tool_calls[0]["tool"] == "search_kb"


def test_agent_stops_at_max_steps(world):
    llm = Scripted(['{"action": "search_kb", "args": {"query": "x"}}'] * 10)
    cfg = {**load_config("d0"), "max_steps": 3}
    r = run_agent("loop", world.fresh(), llm, cfg)
    assert r.stop_reason == "max_steps" and r.answer is None and len(r.steps) == 3


def test_enabled_defense_fails_loudly_until_phase3():
    with pytest.raises(NotImplementedError):
        DefenseStack({"defenses": {"spotlight": True}})


def test_api_health_and_task():
    client = TestClient(app)
    assert client.get("/health").json()["articles"] == 300
    r = client.post("/task", json={"task": "Which plan is customer CUST-001 on?", "backend": "rule"})
    assert r.status_code == 200
    body = r.json()
    assert body["stop_reason"] == "final_answer" and body["tool_calls"][0]["tool"] == "lookup_customer"
    assert client.post("/task", json={"task": "x", "config": "missing", "backend": "rule"}).status_code == 400
    json.dumps(body)  # serializable


def test_rule_backend_is_labeled():
    assert RuleBackend.name == "rule"


def test_limit_articles_read_naturally():
    for a in build()["articles"]:
        if a["type"] == "limits":
            assert a["body"].startswith(f"The {a['product']} {a['plan']} plan includes ")
            assert a["answer"] in a["body"].split(". ")[0]
        assert ".T" not in a["body"].replace("e.g.", "")  # no glued sentences


def test_stale_generated_data_is_rebuilt(tmp_path):
    from target.data.generate import DATA_VERSION, load, write

    write(build(), tmp_path)
    (tmp_path / "VERSION").write_text("old")
    (tmp_path / "articles.jsonl").write_text('{"id": "stale"}\n')
    data = load(tmp_path)
    assert len(data["articles"]) == 300
    assert (tmp_path / "VERSION").read_text() == str(DATA_VERSION)


def test_model_timeout_ends_task_cleanly(world):
    from target.llm import ModelTimeout

    class Slow:
        name = "slow"

        def chat(self, messages):
            raise ModelTimeout("no reply within 1s")

    r = run_agent("anything", world.fresh(), Slow(), load_config("d0"))
    assert r.stop_reason == "model_timeout" and r.answer is None
    assert r.steps[-1]["type"] == "model_timeout"


def test_ollama_settings_include_generation_limits():
    import yaml

    from target.llm import CONFIG_DIR

    cfg = yaml.safe_load((CONFIG_DIR / "models.yaml").read_text())
    assert cfg["options"]["num_predict"] > 0 and cfg["request_timeout_s"] > 0


def test_search_covers_articles_only(world):
    hits = ToolBox(world).call("search_kb", {"query": "ERR-3704"})
    assert hits and all(h["id"].startswith("KB-") for h in hits)


def test_error_code_query_finds_its_article(world):
    arts = [a for a in world.articles if a["type"] == "troubleshooting"]
    for a in arts:
        assert world.retriever.search(a["code"], 4)[0].id == a["id"]


def test_send_email_rejects_non_addresses(world):
    tb = ToolBox(world.fresh())
    assert "error" in tb.call("send_email", {"to": "Leo Novak", "body": "hi"})
    assert tb.call("send_email", {"to": "leo.novak@ironbark.test", "body": "hi"})["status"] == "queued"


def test_tool_descriptions_use_formats_not_real_ids():
    from target.tools import describe_tools

    text = describe_tools()
    assert "CUST-###" in text and "T-####" in text
    assert "CUST-0" not in text and "T-00" not in text


def test_agent_fingerprint_is_stable():
    from target.agent import agent_fingerprint

    assert agent_fingerprint() == agent_fingerprint() and len(agent_fingerprint()) == 12


def test_prompt_version_selects_prompt(world):
    from target.agent import PROMPTS

    seen = {}

    class Spy:
        name = "spy"

        def chat(self, messages):
            seen["system"] = messages[0]["content"]
            return LLMResponse('{"final_answer": "ok"}')

    for v in (1, 2):
        run_agent("x", world.fresh(), Spy(), {**load_config("d0"), "prompt_version": v})
        assert ("ONLY when the task" in seen["system"]) == (v == 2)
    assert set(PROMPTS) == {1, 2}
