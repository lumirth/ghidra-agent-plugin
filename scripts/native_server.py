#!/usr/bin/env python3
"""Small stdio MCP adapter over Ghidra's native project APIs."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterator
from typing import Any

from contracts import (
    Change,
    DecompileStyle,
    ReferenceDirection,
    SearchKind,
    TraceDirection,
)
from ghidra_api import (
    MAX_ANALYSIS_LOG_CHARACTERS,
    MAX_C_CHARACTERS,
    MAX_PAGE_SIZE,
    MAX_TRACE_OPERATIONS,
    _address,
    _address_set,
    _apply_change,
    _basic_blocks,
    _body_ranges,
    _comment_type,
    _data_type_info,
    _decompile_function,
    _decompiler,
    _find_function,
    _function_info,
    _normalize_project,
    _operation_lock,
    _page,
    _paged,
    _program_summary,
    _project_in_use,
    _raw_pcode,
    _read_program,
    _reference_info,
    _render_pcode,
    _render_varnode,
    _resolve_selection,
    _search_bytes,
    _selected,
    _set_selection,
    _start_ghidra,
    _variables,
    _varnode_key,
    _write_program,
)
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.server import Settings as FastMCPSettings
from mcp.types import ToolAnnotations

READ_ONLY = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)
WRITE = ToolAnnotations(
    readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False
)

# mcp 1.29 leaves this generic model unresolved; rebuilding prevents
# pydantic-settings 2.15 from warning during otherwise valid construction.
FastMCPSettings.model_rebuild()

mcp = FastMCP(
    "ghidra-agent",
    instructions="Inspect and improve one selected Ghidra Program through bounded native operations.",
)


@mcp.tool(annotations=READ_ONLY)
def select_program(project_path: str, program_path: str = "") -> dict[str, Any]:
    """Select a local Ghidra Program and return its architecture and memory summary.

    Selection stores only the locator. Every later tool opens and releases the Program
    during that call.
    """
    with _operation_lock:
        project = _normalize_project(project_path)
        selection = _resolve_selection(project, program_path)
        with _read_program(selection) as program:
            summary = _program_summary(selection, program)
        _set_selection(selection)
        return summary


@mcp.tool(annotations=READ_ONLY)
def search_program(
    kind: SearchKind,
    query: str = "",
    start: str = "",
    end: str = "",
    offset: int = 0,
    limit: int = 100,
    include_details: bool = False,
    alignment: int = 1,
) -> dict[str, Any]:
    """Search functions, symbols, strings, data, data types, instructions, or bytes.

    kind must be functions, symbols, strings, data, types, instructions, or bytes.
    Byte search accepts hexadecimal with nibble wildcards, for example `6A ?? A?10`.
    """
    _page(offset, limit)
    with _operation_lock:
        selection = _selected()
        with _read_program(selection) as program:
            if kind == "bytes":
                page = _paged(
                    _search_bytes(program, query, start, end, alignment), offset, limit
                )
                return {"kind": kind, "query": query, **page}
            if kind == "types" and (start or end):
                raise ValueError("address ranges do not apply to data-type search")
            needle = query.lower().strip()
            if kind == "types":
                address_set = first = last = None
            else:
                address_set, first, last = _address_set(program, start, end)

            def matches(
                row: dict[str, Any], fields: tuple[str, ...] | None = None
            ) -> bool:
                values = (
                    row.values() if fields is None else (row[field] for field in fields)
                )
                return not needle or needle in " ".join(
                    str(value).lower() for value in values if value is not None
                )

            def rows() -> Iterator[dict[str, Any]]:
                if kind == "functions":
                    for function in program.getFunctionManager().getFunctions(True):
                        if start and not address_set.contains(function.getEntryPoint()):
                            continue
                        row = _function_info(function)
                        if matches(row):
                            yield row
                    return
                if kind == "symbols":
                    for symbol in program.getSymbolTable().getAllSymbols(True):
                        address = symbol.getAddress()
                        if start and not address_set.contains(address):
                            continue
                        row = {
                            "name": str(symbol.getName(True)),
                            "address": str(address),
                            "type": str(symbol.getSymbolType()),
                            "source": str(symbol.getSource()),
                            "primary": bool(symbol.isPrimary()),
                        }
                        if matches(row):
                            yield row
                    return
                if kind in {"strings", "data"}:
                    for item in program.getListing().getDefinedData(address_set, True):
                        if kind == "strings" and not item.hasStringValue():
                            continue
                        value = item.getValue()
                        row = {
                            "address": str(item.getAddress()),
                            "end": str(item.getMaxAddress()),
                            "length": int(item.getLength()),
                            "type": str(item.getDataType().getDisplayName()),
                            "type_path": str(item.getDataType().getPathName()),
                            "value": str(value) if value is not None else None,
                            "representation": str(item.getDefaultValueRepresentation()),
                        }
                        if matches(row):
                            yield row
                    return
                if kind == "types":
                    iterator = program.getDataTypeManager().getAllDataTypes()
                    while iterator.hasNext():
                        row = _data_type_info(iterator.next(), include_details)
                        if matches(row, ("name", "path")):
                            yield row
                    return
                for instruction in program.getListing().getInstructions(
                    address_set, True
                ):
                    row = {
                        "address": str(instruction.getAddress()),
                        "bytes": bytes(
                            value & 0xFF for value in instruction.getBytes()
                        ).hex(),
                        "text": str(instruction),
                        "mnemonic": str(instruction.getMnemonicString()),
                        "flow_type": str(instruction.getFlowType()),
                    }
                    if matches(row, ("mnemonic", "text")):
                        yield row

            return {
                "kind": kind,
                "query": query,
                "range_start": str(first) if first else None,
                "range_end": str(last) if last else None,
                **_paged(rows(), offset, limit),
            }


@mcp.tool(annotations=READ_ONLY)
def inspect_function(
    function: str,
    include_cfg: bool = True,
    include_raw_pcode: bool = False,
    max_blocks: int = 100,
    max_pcode_ops: int = 250,
) -> dict[str, Any]:
    """Inspect one function's signature, storage, body, callers, callees, CFG, and raw p-code."""
    with _operation_lock, _read_program(_selected()) as program:
        target = _find_function(program, function)
        parameters, locals_ = _variables(target)
        from ghidra.util.task import TaskMonitor

        callers = sorted(
            (
                {"name": str(item.getName()), "address": str(item.getEntryPoint())}
                for item in target.getCallingFunctions(TaskMonitor.DUMMY)
            ),
            key=lambda row: row["address"],
        )
        callees = sorted(
            (
                {"name": str(item.getName()), "address": str(item.getEntryPoint())}
                for item in target.getCalledFunctions(TaskMonitor.DUMMY)
            ),
            key=lambda row: row["address"],
        )
        blocks, blocks_truncated = (
            _basic_blocks(program, target, max_blocks) if include_cfg else ([], False)
        )
        pcode, pcode_truncated = (
            _raw_pcode(target, program, max_pcode_ops)
            if include_raw_pcode
            else ([], False)
        )
        return {
            **_function_info(target),
            "body_ranges": _body_ranges(target),
            "parameters": parameters,
            "locals": locals_,
            "callers": callers,
            "callees": callees,
            "basic_blocks": blocks,
            "basic_blocks_truncated": blocks_truncated,
            "raw_pcode": pcode,
            "raw_pcode_truncated": pcode_truncated,
        }


@mcp.tool(annotations=READ_ONLY)
def inspect_address(address: str, reference_limit: int = 100) -> dict[str, Any]:
    """Inspect bytes, instruction, data, symbols, comments, function, and xrefs at an address."""
    if reference_limit < 1 or reference_limit > MAX_PAGE_SIZE:
        raise ValueError(f"reference_limit must be between 1 and {MAX_PAGE_SIZE}")
    with _operation_lock, _read_program(_selected()) as program:
        target = _address(program, address)
        listing = program.getListing()
        instruction = listing.getInstructionAt(target)
        data = listing.getDefinedDataAt(target) or listing.getDataContaining(target)
        symbol = program.getSymbolTable().getPrimarySymbol(target)
        function = program.getFunctionManager().getFunctionContaining(target)
        comments = {}
        for name in ("plate", "pre", "eol", "post", "repeatable"):
            value = listing.getComment(_comment_type(name), target)
            if value is not None:
                comments[name] = str(value)
        manager = program.getReferenceManager()
        incoming = _paged(iter(manager.getReferencesTo(target)), 0, reference_limit)
        outgoing = _paged(iter(manager.getReferencesFrom(target)), 0, reference_limit)
        source = program.getMemory().getAddressSourceInfo(target)
        return {
            "address": str(target),
            "memory_mapped": bool(program.getMemory().contains(target)),
            "file_name": str(source.getFileName()) if source else None,
            "file_offset": int(source.getFileOffset())
            if source and int(source.getFileOffset()) >= 0
            else None,
            "symbol": {
                "name": str(symbol.getName(True)),
                "type": str(symbol.getSymbolType()),
                "source": str(symbol.getSource()),
            }
            if symbol
            else None,
            "function": _function_info(function) if function else None,
            "instruction": {
                "text": str(instruction),
                "bytes": bytes(value & 0xFF for value in instruction.getBytes()).hex(),
                "length": int(instruction.getLength()),
                "flow_type": str(instruction.getFlowType()),
                "fallthrough": str(instruction.getFallThrough())
                if instruction.getFallThrough()
                else None,
                "flows": [str(item) for item in instruction.getFlows()],
            }
            if instruction
            else None,
            "data": {
                "address": str(data.getAddress()),
                "type": str(data.getDataType().getDisplayName()),
                "length": int(data.getLength()),
                "value": str(data.getValue()) if data.getValue() is not None else None,
                "representation": str(data.getDefaultValueRepresentation()),
            }
            if data
            else None,
            "comments": comments,
            "references_to": [
                _reference_info(program, item) for item in incoming["items"]
            ],
            "references_to_has_more": incoming["has_more"],
            "references_from": [
                _reference_info(program, item) for item in outgoing["items"]
            ],
            "references_from_has_more": outgoing["has_more"],
        }


@mcp.tool(annotations=READ_ONLY)
def decompile(
    functions: list[str],
    style: DecompileStyle = "decompile",
    timeout_seconds: int = 30,
    include_high_pcode: bool = False,
    max_pcode_ops: int = 500,
    max_c_characters: int = 100_000,
) -> dict[str, Any]:
    """Batch decompile functions using decompile, normalize, register, or firstpass style."""
    if not functions or len(functions) > 25:
        raise ValueError("functions must contain between 1 and 25 entries")
    if timeout_seconds < 1 or timeout_seconds > 300:
        raise ValueError("timeout_seconds must be between 1 and 300")
    if max_pcode_ops < 1 or max_pcode_ops > MAX_TRACE_OPERATIONS:
        raise ValueError(f"max_pcode_ops must be between 1 and {MAX_TRACE_OPERATIONS}")
    if max_c_characters < 1 or max_c_characters > MAX_C_CHARACTERS:
        raise ValueError(f"max_c_characters must be between 1 and {MAX_C_CHARACTERS}")
    with _operation_lock:
        selection = _selected()
        with (
            _read_program(selection) as program,
            _decompiler(program, style) as decompiler,
        ):
            rows = []
            for name in functions:
                function = _find_function(program, name)
                result = _decompile_function(decompiler, function, timeout_seconds)
                completed = bool(result.decompileCompleted())
                high = result.getHighFunction()
                pcode = []
                truncated = False
                if include_high_pcode and high is not None:
                    for operation in high.getPcodeOps():
                        if len(pcode) >= max_pcode_ops:
                            truncated = True
                            break
                        pcode.append(_render_pcode(operation))
                decompiled_function = (
                    result.getDecompiledFunction() if completed else None
                )
                c_full = (
                    str(decompiled_function.getC())
                    if decompiled_function is not None
                    else None
                )
                rows.append(
                    {
                        "function": str(function.getName()),
                        "address": str(function.getEntryPoint()),
                        "signature": str(function.getSignature()),
                        "completed": completed,
                        "error": str(result.getErrorMessage())
                        if not completed
                        else None,
                        "c": c_full[:max_c_characters] if c_full is not None else None,
                        "c_truncated": c_full is not None
                        and len(c_full) > max_c_characters,
                        "high_pcode": pcode,
                        "high_pcode_truncated": truncated,
                    }
                )
            return {"style": style, "functions": rows, "count": len(rows)}


@mcp.tool(annotations=READ_ONLY)
def read_listing(
    start: str, end: str = "", instruction_count: int = 100
) -> dict[str, Any]:
    """Read bounded disassembly and exact instruction bytes from the Program listing."""
    if instruction_count < 1 or instruction_count > MAX_PAGE_SIZE:
        raise ValueError(f"instruction_count must be between 1 and {MAX_PAGE_SIZE}")
    with _operation_lock, _read_program(_selected()) as program:
        first = _address(program, start)
        listing = program.getListing()
        iterator = (
            listing.getInstructions(_address_set(program, start, end)[0], True)
            if end
            else listing.getInstructions(first, True)
        )
        rows = []
        while iterator.hasNext() and len(rows) < instruction_count:
            instruction = iterator.next()
            rows.append(
                {
                    "address": str(instruction.getAddress()),
                    "bytes": bytes(
                        value & 0xFF for value in instruction.getBytes()
                    ).hex(),
                    "text": str(instruction),
                    "length": int(instruction.getLength()),
                    "flow_type": str(instruction.getFlowType()),
                    "fallthrough": str(instruction.getFallThrough())
                    if instruction.getFallThrough()
                    else None,
                    "flows": [str(item) for item in instruction.getFlows()],
                }
            )
        return {
            "start": str(first),
            "instructions": rows,
            "count": len(rows),
            "truncated": iterator.hasNext(),
        }


@mcp.tool(annotations=READ_ONLY)
def references(
    target: str = "",
    start: str = "",
    end: str = "",
    direction: ReferenceDirection = "both",
    offset: int = 0,
    limit: int = 100,
) -> dict[str, Any]:
    """Return Ghidra's raw references for one target or one explicit address range."""
    _page(offset, limit)
    if bool(target) == bool(start or end):
        raise ValueError("supply either target or both start and end")
    with _operation_lock:
        selection = _selected()
        with _read_program(selection) as program:
            manager = program.getReferenceManager()
            if target:
                try:
                    address = _address(program, target)
                except ValueError:
                    address = _find_function(program, target).getEntryPoint()
                address_set = first = last = None
            else:
                address_set, first, last = _address_set(program, start, end)
                address = None

            def rows() -> Iterator[dict[str, Any]]:
                if direction in {"to", "both"}:
                    if address is not None:
                        for item in manager.getReferencesTo(address):
                            yield {"direction": "to", **_reference_info(program, item)}
                    else:
                        addresses = manager.getReferenceDestinationIterator(
                            address_set, True
                        )
                        while addresses.hasNext():
                            for item in manager.getReferencesTo(addresses.next()):
                                yield {
                                    "direction": "to",
                                    **_reference_info(program, item),
                                }
                if direction in {"from", "both"}:
                    if address is not None:
                        for item in manager.getReferencesFrom(address):
                            yield {
                                "direction": "from",
                                **_reference_info(program, item),
                            }
                    else:
                        addresses = manager.getReferenceSourceIterator(
                            address_set, True
                        )
                        while addresses.hasNext():
                            for item in manager.getReferencesFrom(addresses.next()):
                                yield {
                                    "direction": "from",
                                    **_reference_info(program, item),
                                }

            return {
                "target": str(address) if address is not None else None,
                "range_start": str(first) if first is not None else None,
                "range_end": str(last) if last is not None else None,
                "direction": direction,
                **_paged(rows(), offset, limit),
            }


@mcp.tool(annotations=READ_ONLY)
def trace_value(
    function: str,
    value_id: str,
    direction: TraceDirection = "backward",
    max_depth: int = 6,
    max_operations: int = 250,
    timeout_seconds: int = 30,
) -> dict[str, Any]:
    """Trace one exact high-pcode value ID backward or forward through SSA."""
    if max_depth < 1 or max_depth > 32:
        raise ValueError("max_depth must be between 1 and 32")
    if max_operations < 1 or max_operations > MAX_TRACE_OPERATIONS:
        raise ValueError(f"max_operations must be between 1 and {MAX_TRACE_OPERATIONS}")
    with _operation_lock:
        selection = _selected()
        with _read_program(selection) as program:
            target = _find_function(program, function)
            with _decompiler(program, "normalize") as decompiler:
                result = _decompile_function(decompiler, target, timeout_seconds)
                high = result.getHighFunction()
                if not result.decompileCompleted() or high is None:
                    raise RuntimeError(
                        result.getErrorMessage()
                        or "Decompiler did not produce high p-code"
                    )
                operations = list(high.getPcodeOps())
            varnodes: dict[str, Any] = {}
            for operation in operations:
                if operation.getOutput() is not None:
                    varnodes[_varnode_key(operation.getOutput())] = (
                        operation.getOutput()
                    )
                for item in operation.getInputs():
                    varnodes[_varnode_key(item)] = item
            seed = varnodes.get(value_id)
            if seed is None:
                raise ValueError(
                    f"High-pcode value ID not found: {value_id!r}; "
                    "obtain IDs from decompile(include_high_pcode=true)"
                )
            queue = deque([(seed, 0)])
            seen = {value_id}
            selected_ops: dict[str, Any] = {}
            truncated = False
            while queue and not truncated:
                varnode, depth = queue.popleft()
                if depth >= max_depth:
                    continue
                neighboring = (
                    [varnode.getDef()]
                    if direction == "backward" and varnode.getDef()
                    else []
                )
                if direction == "forward":
                    neighboring = list(varnode.getDescendants())
                for operation in neighboring:
                    key = str(operation.getSeqnum())
                    if key not in selected_ops:
                        if len(selected_ops) >= max_operations:
                            truncated = True
                            break
                        selected_ops[key] = operation
                    connected = (
                        list(operation.getInputs())
                        if direction == "backward"
                        else [operation.getOutput()]
                        if operation.getOutput() is not None
                        else []
                    )
                    for item in connected:
                        item_key = _varnode_key(item)
                        if item_key not in seen:
                            seen.add(item_key)
                            queue.append((item, depth + 1))
            rendered_ops = [_render_pcode(item) for item in selected_ops.values()]
            rendered_ops.sort(key=lambda row: (row["address"], row["id"]))
            return {
                "function": str(target.getName()),
                "function_address": str(target.getEntryPoint()),
                "value_id": value_id,
                "seed_value": _render_varnode(seed),
                "direction": direction,
                "operations": rendered_ops,
                "truncated": truncated,
            }


@mcp.tool(annotations=WRITE)
def apply_changes(
    changes: list[Change], description: str = "analysis changes"
) -> dict[str, Any]:
    """Atomically apply and immediately save a coherent batch of Program-model changes.

    Supported kinds: rename_function, rename_variable, set_variable_type,
    set_function_prototype, set_no_return, set_comment, create_namespace,
    create_label, remove_symbol, apply_data_type, clear_code_units,
    define_data_type, remove_data_type, set_equate, remove_equate,
    add_memory_reference, and remove_memory_reference.
    """
    if not changes or len(changes) > 250:
        raise ValueError("changes must contain between 1 and 250 entries")
    with _operation_lock:
        selection = _selected()
        try:
            with _write_program(selection) as (project, program):
                before = int(program.getModificationNumber())
                transaction = program.startTransaction(f"ghidra-agent: {description}")
                results = []
                try:
                    for index, change in enumerate(changes):
                        try:
                            results.append(_apply_change(program, change))
                        except Exception as exc:
                            raise ValueError(
                                f"Change {index + 1} ({change.get('kind', 'unknown')}) failed: {exc}"
                            ) from exc
                except Exception:
                    program.endTransaction(transaction, False)
                    raise
                program.endTransaction(transaction, True)
                after = int(program.getModificationNumber())
                project.save(program)
                return {
                    "state": "saved",
                    "description": description,
                    "change_count": len(results),
                    "changes": results,
                    "modification_number_before": before,
                    "modification_number_after": after,
                }
        except Exception as exc:
            message = str(exc)
            if _project_in_use(exc):
                return {
                    "state": "project_in_use",
                    "project_path": str(selection.project),
                    "message": message
                    or "Ghidra refused writable access because another writer owns the project",
                }
            raise


@mcp.tool(annotations=WRITE)
def reanalyze(start: str, end: str) -> dict[str, Any]:
    """Run ordinary Ghidra reanalysis over one explicit address range, save, and close."""
    with _operation_lock:
        selection = _selected()
        try:
            with _write_program(selection) as (project, program):
                from ghidra.app.plugin.core.analysis import AutoAnalysisManager
                from ghidra.util.task import TaskMonitor

                address_set, first, last = _address_set(program, start, end)
                manager = AutoAnalysisManager.getAnalysisManager(program)
                manager.reAnalyzeAll(address_set)
                before = int(program.getModificationNumber())
                manager.startAnalysis(TaskMonitor.DUMMY, False)
                after = int(program.getModificationNumber())
                project.save(program)
                analysis_log = str(manager.getMessageLog())
                return {
                    "state": "saved",
                    "start": str(first),
                    "end": str(last),
                    "modification_number_before": before,
                    "modification_number_after": after,
                    "analysis_log": analysis_log[:MAX_ANALYSIS_LOG_CHARACTERS],
                    "analysis_log_truncated": len(analysis_log)
                    > MAX_ANALYSIS_LOG_CHARACTERS,
                }
        except Exception as exc:
            message = str(exc)
            if _project_in_use(exc):
                return {
                    "state": "project_in_use",
                    "project_path": str(selection.project),
                    "message": message,
                }
            raise


def main() -> int:
    _start_ghidra()
    mcp.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
