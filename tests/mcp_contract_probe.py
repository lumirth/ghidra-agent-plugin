"""Inspect the shipped FastMCP contract without starting Ghidra."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT
SERVER_PATH = PLUGIN / "scripts" / "native_server.py"
sys.path.insert(0, str(SERVER_PATH.parent))
SPEC = importlib.util.spec_from_file_location(
    "ghidra_agent_contract_server", SERVER_PATH
)
assert SPEC is not None and SPEC.loader is not None
SERVER = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = SERVER
SPEC.loader.exec_module(SERVER)
mcp = SERVER.mcp


READ_TOOLS = {
    "select_program",
    "search_program",
    "inspect_function",
    "inspect_address",
    "decompile",
    "read_listing",
    "references",
    "trace_value",
}
WRITE_TOOLS = {"apply_changes", "reanalyze"}


def main() -> int:
    tools = asyncio.run(mcp.list_tools())
    by_name = {tool.name: tool for tool in tools}
    assert set(by_name) == READ_TOOLS | WRITE_TOOLS, sorted(by_name)

    for name in READ_TOOLS:
        annotations = by_name[name].annotations
        assert annotations is not None
        assert annotations.readOnlyHint is True
        assert annotations.destructiveHint is False
        assert annotations.openWorldHint is False
    for name in WRITE_TOOLS:
        annotations = by_name[name].annotations
        assert annotations is not None
        assert annotations.readOnlyHint is False
        assert annotations.openWorldHint is False

    expected_properties = {
        "select_program": {"project_path", "program_path"},
        "search_program": {"kind", "query", "start", "end", "offset", "limit"},
        "inspect_function": {"function", "include_raw_pcode", "max_pcode_ops"},
        "decompile": {
            "functions",
            "style",
            "timeout_seconds",
            "include_high_pcode",
            "max_c_characters",
        },
        "references": {"target", "start", "end", "direction", "offset", "limit"},
        "trace_value": {"function", "value_id", "direction", "max_operations"},
        "apply_changes": {"changes", "description"},
        "reanalyze": {"start", "end"},
    }
    for name, properties in expected_properties.items():
        actual = set(by_name[name].inputSchema.get("properties", {}))
        assert properties <= actual, {
            "tool": name,
            "missing": sorted(properties - actual),
        }

    def enum_values(schema: dict, property_name: str) -> set[str]:
        value = schema["properties"][property_name]
        return set(value.get("enum", []))

    assert enum_values(by_name["search_program"].inputSchema, "kind") == {
        "functions",
        "symbols",
        "strings",
        "data",
        "types",
        "instructions",
        "bytes",
    }
    assert enum_values(by_name["decompile"].inputSchema, "style") == {
        "decompile",
        "normalize",
        "register",
        "firstpass",
    }
    assert enum_values(by_name["references"].inputSchema, "direction") == {
        "to",
        "from",
        "both",
    }
    assert enum_values(by_name["trace_value"].inputSchema, "direction") == {
        "backward",
        "forward",
    }
    changes = by_name["apply_changes"].inputSchema["properties"]["changes"]["items"]
    assert changes.get("discriminator", {}).get("propertyName") == "kind", changes
    assert len(changes["discriminator"]["mapping"]) == 17
    definitions = by_name["apply_changes"].inputSchema["$defs"]
    assert "category" in definitions["DefineDataType"]["required"]
    assert "reference_type" in definitions["AddMemoryReference"]["required"]

    config = json.loads((ROOT / ".mcp.json").read_text(encoding="utf-8"))
    server = config["mcpServers"]["ghidra"]
    assert "disabled_tools" not in server
    assert server["required"] is True

    portable = json.loads((ROOT / "mcp.json").read_text(encoding="utf-8"))
    assert portable["mcpServers"]["ghidra"]["type"] == "stdio"

    print(
        json.dumps(
            {
                "registered_count": len(by_name),
                "read_tools": sorted(READ_TOOLS),
                "write_tools": sorted(WRITE_TOOLS),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
