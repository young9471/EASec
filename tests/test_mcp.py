from __future__ import annotations

from easec.mcp.server import handle_rpc


def test_mcp_initialize():
    response = handle_rpc(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    )
    assert response["result"]["serverInfo"]["name"] == "easec"
    assert response["result"]["protocolVersion"] == "2025-06-18"


def test_mcp_tools_list():
    response = handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = {tool["name"] for tool in response["result"]["tools"]}
    assert {"analyze_apk", "run_assessment", "verify_poc", "build_report"} <= names


def test_mcp_unknown_method():
    response = handle_rpc({"jsonrpc": "2.0", "id": 3, "method": "nope"})
    assert response["error"]["code"] == -32601


def test_mcp_tool_error_is_reported():
    response = handle_rpc(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "list_findings", "arguments": {"campaign_dir": "Z:/missing"}},
        }
    )
    assert response["result"]["isError"] is True