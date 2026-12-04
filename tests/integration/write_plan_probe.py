"""Exercise durable static tools against the disposable SDK fixture across processes."""

import asyncio
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "python"))

from bridge_mcp_ghidra import registry, schema, state, static_tools, transport


def decoded(result):
    if not isinstance(result, str):
        return result
    try:
        return json.loads(result)
    except json.JSONDecodeError:
        return {"text": result}


def main():
    fixture = json.load(sys.stdin)
    state._transport_mode = "tcp"
    state._active_tcp = fixture["url"]
    state._connected_project = "client"
    definitions = None

    def call(endpoint, **arguments):
        nonlocal definitions
        if definitions is None:
            raw, status = transport.do_request("GET", "/mcp/schema")
            assert status == 200, raw
            definitions = {tool["endpoint"]: tool for tool in schema._parse_schema(json.loads(raw))}
        definition = definitions[endpoint]
        handler = registry._build_tool_function(endpoint, definition["http_method"], definition["input_schema"])
        return decoded(handler(**arguments))

    if fixture["mode"] == "create":
        before = call("/get_write_batch_status")
        assert before["state"] == "idle", before
        status = call("/get_program_version_control_status", path="/Delta")
        assert status.get("success"), status
        target = status.get("data", status)
        observed = call("/get_function_by_address", address="1000", program="Delta")
        assert "GetInitialValue" in json.dumps(observed), observed
        plan = {
            "owner": "synthetic_plan_actor",
            "program_path": "/Delta",
            "file_id": target["file_id"],
            "base_version": target["local_version"],
            "notes": ["Observed the synthetic function before proposing a name and prototype."],
            "batches": [{"id": "coherent_names", "operations": [
                {"id": "intermediate", "endpoint": "/rename_function_by_address",
                 "arguments": {"function_address": "1000", "new_name": "GetIntermediateValue"}},
                {"id": "final", "endpoint": "/rename_function_by_address",
                 "arguments": {"function_address": "1000", "new_name": "GetPlannedValue"}},
                {"id": "prototype", "endpoint": "/set_function_prototype",
                 "arguments": {"function_address": "1000", "prototype": "int GetPlannedValue(int value)"}},
            ]}],
        }
        saved = decoded(static_tools.save_write_plan(plan))
        assert saved.get("success"), saved
        plan["owner"] = "synthetic_stale_actor"
        stale = decoded(static_tools.save_write_plan(plan))
        assert stale.get("success"), stale
        after = call("/get_write_batch_status")
        assert after["state"] == "idle", after
        assert target["server_version"] == target["local_version"], target
        print(json.dumps({"plan_id": saved["plan_id"], "stale_plan_id": stale["plan_id"],
                          "base_version": target["local_version"], "notes": plan["notes"]}))
    elif fixture["mode"] == "get":
        result = decoded(static_tools.get_write_plan(fixture["plan_id"]))
        assert result.get("success"), result
        print(json.dumps(result))
    elif fixture["mode"] == "apply":
        print(json.dumps(decoded(asyncio.run(static_tools.apply_write_plan(fixture["plan_id"])))))
    else:
        raise ValueError("Unknown disposable probe mode")


if __name__ == "__main__":
    main()
