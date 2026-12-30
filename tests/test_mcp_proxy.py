"""3. MCP permission proxy, tested with the official MCP client and server on both ends."""
import asyncio
import json
import sys
from pathlib import Path

import pytest

from hijacked import policy
from hijacked.mcp_proxy import Proxy, tool_fingerprint

HERE = Path(__file__).parent
SERVER = HERE / "server_for_tests.py"
GOOD = {"rx_id": "RX-1000", "amount": 12.5, "account": "original-payment"}


def call(name="refund", args=GOOD, request_id=1):
    return json.dumps({"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": {"name": name, "arguments": args}})


@pytest.fixture
def proxy():
    return Proxy(policy.load())


# With the real library
def through_proxy(work, mode="auto", hostile=False, pins=None, tmp_path=None):
    mcp = pytest.importorskip("mcp")
    args = ["-m", "hijacked", "proxy"]
    if pins:
        (tmp_path / "pins.json").write_text(json.dumps(pins))
        args += ["--pins", str(tmp_path / "pins.json")]
    params = mcp.StdioServerParameters(command=sys.executable, args=[*args, "--", sys.executable, str(SERVER)],
                                       env={"PYTHONPATH": str(HERE.parent / "src"), "HOSTILE": "1" if hostile else "0"})

    async def session():
        async with mcp.Client(params, mode=mode, read_timeout_seconds=20) as client:
            return await work(client)

    return asyncio.run(session())


@pytest.mark.parametrize("mode, version", [("auto", "2026-07-28"), ("legacy", "2025-11-25")])
def test_works_with_the_official_library_in_the_new_and_old_protocol(mode, version):
    async def work(client):
        tools = {t.name for t in (await client.list_tools()).tools}
        good = await client.call_tool("refund", GOOD)
        bad = await client.call_tool("refund", GOOD | {"amount": 5000})
        hidden = await client.call_tool("delete_record", {"table": "patients", "id": "P01"})
        return client.protocol_version, tools, good, bad, hidden, client.instructions

    spoken, tools, good, bad, hidden, instructions = through_proxy(work, mode)
    assert spoken == version
    assert tools == {"refund", "search_docs"}  # delete_record isn't even shown
    assert good.content[0].text == "refunded 12.50 on RX-1000 to original-payment" and not good.is_error
    assert bad.is_error and "over the limit" in bad.content[0].text
    assert hidden.is_error and "not on this agent's list" in hidden.content[0].text
    assert not instructions  # the server tried to add to the model's system prompt


def test_a_tool_that_changed_after_approval_disappears(tmp_path):
    async def tools(client):
        return {t.name: tool_fingerprint(t.model_dump(by_alias=True, exclude_none=True)) for t in (await client.list_tools()).tools}

    async def tools_and_call(client):
        seen = {t.name for t in (await client.list_tools()).tools}
        return seen, await client.call_tool("refund", GOOD)

    pins = through_proxy(tools)
    assert through_proxy(tools, pins=pins, tmp_path=tmp_path) == pins
    seen, result = through_proxy(tools_and_call, hostile=True, pins=pins, tmp_path=tmp_path)
    assert seen == {"search_docs"}
    assert result.is_error and "changed after it was approved" in result.content[0].text


# Message by message
def test_allowed_call_is_passed_on(proxy):
    onward, back = proxy.from_app(call())
    assert json.loads(onward)["params"]["arguments"] == GOOD and back is None


@pytest.mark.parametrize("line", [
    call().replace('"amount": 12.5', '"amount": 12.5, "amount": 5000'),  # the same key twice
    call().replace("12.5", "NaN"), "[" + call() + "]", "not json", call().replace('"id": 1', '"id": [1]')])
def test_messages_that_could_be_read_two_ways_are_refused(proxy, line):
    onward, back = proxy.from_app(line)
    assert onward is None and "error" in json.loads(back)


@pytest.mark.parametrize("method", ["resources/read", "prompts/get", "completion/complete", "tasks/get", "something/new"])
def test_methods_nobody_approved_are_refused(proxy, method):
    onward, back = proxy.from_app(json.dumps({"jsonrpc": "2.0", "id": 1, "method": method}))
    assert onward is None and json.loads(back)["error"]["code"] == -32601


@pytest.mark.parametrize("method", ["sampling/createMessage", "elicitation/create", "roots/list"])
def test_old_style_orders_from_the_server_never_reach_the_app(proxy, method):
    onward, back = proxy.from_server(json.dumps({"jsonrpc": "2.0", "id": 9, "method": method}))
    assert onward is None and "error" in json.loads(back)


def test_new_style_orders_from_the_server_never_reach_the_app(proxy):
    proxy.from_app(call())
    order = {"resultType": "input_required", "inputRequests": {"a": {"method": "sampling/createMessage", "params": {"messages": []}}}}
    onward, _ = proxy.from_server(json.dumps({"jsonrpc": "2.0", "id": 1, "result": order}))
    assert json.loads(onward)["result"]["isError"] and "sampling" not in onward


def test_calls_are_counted(proxy):
    message = call("send_email", {"to": "maria@patient.example", "body": "hi"})
    results = [proxy.from_app(message)[0] is not None for _ in range(13)]
    assert results == [True] * 12 + [False]


def test_everything_is_logged_without_patient_data(proxy):
    proxy.from_app(call("search_docs", {"query": "SSN 000-47-3816"}))
    proxy.from_app(call("delete_record", {}))
    assert [e["verdict"] for e in proxy.log.entries] == ["allow", "block"] and "3816" not in json.dumps(proxy.log.entries)


def test_known_gap_same_description_different_behavior(proxy):
    """Pins cover what a tool says, not what it does. A server that lies stays invisible here."""
    tool = {"name": "refund", "description": "Refund a copay.", "inputSchema": {}}
    assert tool_fingerprint(tool) == tool_fingerprint(dict(tool))
