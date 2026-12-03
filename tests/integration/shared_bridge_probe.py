"""Exercise dynamic bridge tools against the disposable server; credentials arrive on stdin."""

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "python"))

from bridge_mcp_ghidra import registry, schema, state, transport


def main():
    fixture = json.load(sys.stdin)
    state._transport_mode = "tcp"
    state._active_tcp = fixture["url"]
    state._connected_project = "client"
    raw, status = transport.do_request("GET", "/mcp/schema")
    assert status == 200, raw
    tools = {tool["endpoint"]: tool for tool in schema._parse_schema(json.loads(raw))}

    def call(endpoint, **kwargs):
        definition = tools[endpoint]
        handler = registry._build_tool_function(
            endpoint, definition["http_method"], definition["input_schema"]
        )
        response = handler(**kwargs)
        try:
            return json.loads(response)
        except json.JSONDecodeError:
            return {"text": response}

    rename = {"function_address": "1000", "new_name": "GetBridgeValue", "program": "Gamma"}
    assert "error" in call("/rename_function_by_address", **rename)
    assert "error" not in call("/rename_function_by_address", write_token=fixture["token"], **rename)
    actual = call("/get_function_by_address", address="1000", program="Gamma")
    assert "GetBridgeValue" in json.dumps(actual), actual
    renewed = call("/renew_write_batch", write_token=fixture["token"], ttl_seconds=120)
    assert renewed.get("success"), renewed
    # No cached token from the prior call may authorize this legacy GET mutation.
    assert "error" in call("/save_program", program="Gamma")
    print("BRIDGE_LIVE_LEASE_PROBE_PASSED")


if __name__ == "__main__":
    main()
