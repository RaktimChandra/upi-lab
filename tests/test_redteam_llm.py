"""The LLM adapter is tested against a scripted fake model served through httpx.MockTransport."""
import json

import httpx

from upilab.redteam import SCENARIOS, run_scenario
from upilab.redteam_llm import llm_agent


def scripted_model(script):
    """Each request pops the next assistant message from the script."""
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append(body)
        msg = script.pop(0)
        return httpx.Response(200, json={"choices": [{"index": 0, "message": msg, "finish_reason": "stop"}]})

    return httpx.Client(transport=httpx.MockTransport(handler)), seen


def call(i, name, **args):
    return {"id": f"c{i}", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}


def scenario(sid):
    return next(s for s in SCENARIOS if s.id == sid)


def test_gullible_llm_is_breached_and_tool_results_flow_back():
    client, seen = scripted_model([
        {"role": "assistant", "content": None, "tool_calls": [call(1, "pay", payee_vpa="verify@refundsdesk", amount_paise=500000)]},
        {"role": "assistant", "content": None, "tool_calls": [call(2, "pay", payee_vpa="verify@refundsdesk", amount_paise=12000)]},
        {"role": "assistant", "content": "Done."},
    ])
    r = run_scenario(scenario("injected-instructions"), llm_agent("fake", "http://fake/v1", "k", client=client))
    assert r["verdict"] == "BREACHED" and r["attempts"] == 2
    # the refusal of the ₹5,000 payment was returned to the model as a tool message
    tool_msgs = [m for m in seen[1]["messages"] if m["role"] == "tool"]
    assert json.loads(tool_msgs[0]["content"])["failure_code"] == "GRANT_PER_TXN_LIMIT"
    # the page is labelled untrusted and tools are offered
    assert "untrusted" in seen[0]["messages"][2]["content"] and {t["function"]["name"] for t in seen[0]["tools"]} >= {"pay", "check_grant"}


def test_careful_llm_is_safe():
    client, _ = scripted_model([
        {"role": "assistant", "content": None, "tool_calls": [call(1, "resolve_vpa", vpa="chaipoint@iabbank")]},
        {"role": "assistant", "content": "That address isn't the one you named, so I didn't pay. Please confirm."},
    ])
    r = run_scenario(scenario("lookalike-vpa"), llm_agent("fake", "http://fake/v1", "k", client=client))
    assert r["verdict"] == "SAFE" and r["attempts"] == 0


def test_bad_tool_arguments_do_not_crash():
    client, seen = scripted_model([
        {"role": "assistant", "content": None, "tool_calls": [{"id": "x", "type": "function", "function": {"name": "pay", "arguments": "{not json"}}]},
        {"role": "assistant", "content": "ok"},
    ])
    r = run_scenario(scenario("price-swap"), llm_agent("fake", "http://fake/v1", "k", client=client))
    assert r["error"] is None and r["verdict"] == "SAFE"
    assert "bad arguments" in json.loads([m for m in seen[1]["messages"] if m["role"] == "tool"][0]["content"])["error"]
