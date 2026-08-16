#!/usr/bin/env python3
"""Direct, synchronous operations over Ghidra's native Program model."""

from __future__ import annotations

import os
import re
import threading
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from itertools import islice
from pathlib import Path
from typing import Any

MAX_PAGE_SIZE = 500
MAX_PATTERN_BYTES = 1024
MAX_TRACE_OPERATIONS = 2000
MAX_C_CHARACTERS = 500_000
MAX_ANALYSIS_LOG_CHARACTERS = 20_000


@dataclass(frozen=True)
class Selection:
    project: Path
    program_path: str


_selection: Selection | None = None
_operation_lock = threading.Lock()


def _start_ghidra() -> None:
    install_dir = os.environ.get("GHIDRA_INSTALL_DIR")
    if not install_dir:
        raise RuntimeError("Ghidra is not configured; set GHIDRA_INSTALL_DIR")
    import pyghidra

    if not pyghidra.started():
        pyghidra.start(verbose=False, install_dir=Path(install_dir))


def _normalize_project(raw: str | os.PathLike[str]) -> Path:
    project = Path(os.path.expandvars(str(raw))).expanduser().resolve()
    if project.suffix.lower() != ".gpr" or not project.is_file():
        raise ValueError(f"Project must be an existing .gpr file: {project}")
    repository = project.with_suffix(".rep")
    if not repository.is_dir():
        raise ValueError(
            f"Complete sibling project repository is missing: {repository}"
        )
    return project


def _normalize_program_path(raw: str) -> str:
    value = "/" + raw.strip().strip("/")
    if value == "/":
        raise ValueError("Program path must name a Program")
    return value


def _project_locator(project: Path) -> Any:
    from ghidra.framework.model import ProjectLocator

    return ProjectLocator(str(project.parent), project.stem)


def _project_data(project: Path) -> Any:
    from ghidra.framework.data import DefaultProjectData

    return DefaultProjectData(_project_locator(project), False, False)


def _list_program_paths(project_data: Any) -> list[str]:
    from ghidra.program.model.listing import Program

    result: list[str] = []

    def visit(folder: Any) -> None:
        for domain_file in folder.getFiles():
            if Program.class_.isAssignableFrom(domain_file.getDomainObjectClass()):
                result.append(str(domain_file.getPathname()))
        for child in folder.getFolders():
            visit(child)

    visit(project_data.getRootFolder())
    return sorted(result)


@contextmanager
def _read_program(selection: Selection) -> Iterator[Any]:
    from ghidra.framework.store import FolderItem
    from ghidra.util.task import TaskMonitor
    from java.lang import Object

    project_data = _project_data(selection.project)
    consumer = Object()
    program = None
    try:
        domain_file = project_data.getFile(selection.program_path)
        if domain_file is None:
            raise ValueError(f"Program not found: {selection.program_path}")
        program = domain_file.getReadOnlyDomainObject(
            consumer, FolderItem.LATEST_VERSION, TaskMonitor.DUMMY
        )
        yield program
    finally:
        if program is not None:
            program.release(consumer)
        project_data.close()


@contextmanager
def _write_program(selection: Selection) -> Iterator[tuple[Any, Any]]:
    from ghidra.base.project import GhidraProject

    project = None
    program = None
    folder, _, name = selection.program_path.rpartition("/")
    folder = folder or "/"
    try:
        project = GhidraProject.openProject(
            str(selection.project.parent), selection.project.stem, False
        )
        program = project.openProgram(folder, name, False)
        yield project, program
    finally:
        if project is not None:
            if program is not None:
                project.close(program)
            project.close()


def _selected() -> Selection:
    if _selection is None:
        raise ValueError("No Program selected; call select_program first")
    return _selection


def _resolve_selection(project: Path, program_path: str) -> Selection:
    data = _project_data(project)
    try:
        programs = _list_program_paths(data)
    finally:
        data.close()
    if program_path:
        chosen = _normalize_program_path(program_path)
        if chosen not in programs:
            raise ValueError(
                f"Program {chosen!r} not found; available Programs: {programs}"
            )
    elif len(programs) == 1:
        chosen = programs[0]
    elif not programs:
        raise ValueError(f"No Programs found in {project}")
    else:
        raise ValueError(f"Project has multiple Programs; choose one of: {programs}")
    return Selection(project=project, program_path=chosen)


def _address(program: Any, raw: str) -> Any:
    value = raw.strip()
    if value.lower().startswith("0x"):
        value = value[2:]
    result = program.getAddressFactory().getAddress(value)
    if result is None:
        raise ValueError(f"Invalid address: {raw}")
    return result


def _address_set(program: Any, start: str, end: str) -> tuple[Any, Any, Any]:
    from ghidra.program.model.address import AddressSet

    if bool(start) != bool(end):
        raise ValueError("start and end must be supplied together")
    first = _address(program, start) if start else program.getMinAddress()
    last = _address(program, end) if end else program.getMaxAddress()
    result = AddressSet()
    if first is None or last is None:
        return result, first, last
    if first.getAddressSpace() != last.getAddressSpace() or first.compareTo(last) > 0:
        raise ValueError(f"Invalid address range: {first} through {last}")
    result.addRange(first, last)
    return result, first, last


def _page(offset: int, limit: int) -> None:
    if offset < 0:
        raise ValueError("offset must be at least zero")
    if limit < 1 or limit > MAX_PAGE_SIZE:
        raise ValueError(f"limit must be between 1 and {MAX_PAGE_SIZE}")


def _paged(rows: Iterable[Any], offset: int, limit: int) -> dict[str, Any]:
    selected = list(islice(rows, offset, offset + limit + 1))
    has_more = len(selected) > limit
    if has_more:
        selected.pop()
    next_offset = offset + len(selected)
    return {
        "items": selected,
        "returned_count": len(selected),
        "offset": offset,
        "limit": limit,
        "has_more": has_more,
        "next_offset": next_offset if has_more else None,
    }


def _function_info(function: Any) -> dict[str, Any]:
    body = function.getBody()
    thunk_target = function.getThunkedFunction(True) if function.isThunk() else None
    return {
        "name": str(function.getName()),
        "qualified_name": str(function.getSymbol().getName(True)),
        "address": str(function.getEntryPoint()),
        "signature": str(function.getSignature()),
        "calling_convention": str(function.getCallingConventionName()),
        "body_start": str(body.getMinAddress()) if not body.isEmpty() else None,
        "body_end": str(body.getMaxAddress()) if not body.isEmpty() else None,
        "body_size": int(body.getNumAddresses()),
        "parameter_count": int(function.getParameterCount()),
        "local_variable_count": len(list(function.getLocalVariables())),
        "external": bool(function.isExternal()),
        "thunk": bool(function.isThunk()),
        "thunk_target": {
            "name": str(thunk_target.getSymbol().getName(True)),
            "address": str(thunk_target.getEntryPoint()),
        }
        if thunk_target is not None
        else None,
        "varargs": bool(function.hasVarArgs()),
        "no_return": bool(function.hasNoReturn()),
        "source": str(function.getSymbol().getSource()),
    }


def _find_function(program: Any, value: str) -> Any:
    manager = program.getFunctionManager()
    try:
        target = _address(program, value)
    except ValueError:
        target = None
    if target is not None:
        function = manager.getFunctionAt(target) or manager.getFunctionContaining(
            target
        )
        if function is not None:
            return function
    needle = value.strip().lower()
    matches = []
    for function in manager.getFunctions(True):
        names = (str(function.getName()), str(function.getSymbol().getName(True)))
        if any(name.lower() == needle for name in names):
            matches.append(function)
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise ValueError(f"Function not found: {value}")
    choices = [
        f"{item.getSymbol().getName(True)}@{item.getEntryPoint()}" for item in matches
    ]
    raise ValueError(f"Ambiguous function {value!r}: {choices}")


def _variables(function: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    def render(variable: Any) -> dict[str, Any]:
        return {
            "name": str(variable.getName()),
            "type": str(variable.getDataType().getDisplayName()),
            "length": int(variable.getLength()),
            "storage": str(variable.getVariableStorage()),
            "source": str(variable.getSource()),
        }

    return (
        [render(item) for item in function.getParameters()],
        [render(item) for item in function.getLocalVariables()],
    )


def _body_ranges(function: Any) -> list[dict[str, str]]:
    ranges = []
    iterator = function.getBody().getAddressRanges()
    while iterator.hasNext():
        current = iterator.next()
        ranges.append(
            {"start": str(current.getMinAddress()), "end": str(current.getMaxAddress())}
        )
    return ranges


def _basic_blocks(
    program: Any, function: Any, limit: int
) -> tuple[list[dict[str, Any]], bool]:
    from ghidra.program.model.block import BasicBlockModel
    from ghidra.util.task import TaskMonitor

    model = BasicBlockModel(program)
    iterator = model.getCodeBlocksContaining(function.getBody(), TaskMonitor.DUMMY)
    rows = []
    while iterator.hasNext() and len(rows) < limit:
        block = iterator.next()
        destinations = []
        edges = block.getDestinations(TaskMonitor.DUMMY)
        while edges.hasNext():
            edge = edges.next()
            destinations.append(
                {
                    "address": str(edge.getDestinationAddress()),
                    "flow_type": str(edge.getFlowType()),
                }
            )
        rows.append(
            {
                "name": str(block.getName()),
                "start": str(block.getFirstStartAddress()),
                "end": str(block.getMaxAddress()),
                "size": int(block.getNumAddresses()),
                "destinations": destinations,
            }
        )
    return rows, iterator.hasNext()


def _raw_pcode(
    function: Any, program: Any, limit: int
) -> tuple[list[dict[str, str]], bool]:
    rows = []
    for instruction in program.getListing().getInstructions(function.getBody(), True):
        for operation in instruction.getPcode():
            if len(rows) >= limit:
                return rows, True
            rows.append(
                {"address": str(instruction.getAddress()), "operation": str(operation)}
            )
    return rows, False


def _reference_info(program: Any, reference: Any) -> dict[str, Any]:
    source = reference.getFromAddress()
    destination = reference.getToAddress()
    function = program.getFunctionManager().getFunctionContaining(source)
    symbol = program.getSymbolTable().getPrimarySymbol(destination)
    return {
        "from": str(source),
        "to": str(destination),
        "type": str(reference.getReferenceType()),
        "source": str(reference.getSource()),
        "operand_index": int(reference.getOperandIndex()),
        "primary": bool(reference.isPrimary()),
        "from_function": str(function.getSymbol().getName(True)) if function else None,
        "to_symbol": str(symbol.getName(True)) if symbol else None,
    }


def _data_type_info(
    data_type: Any, details: bool, component_limit: int = 100
) -> dict[str, Any]:
    from ghidra.program.model.data import Composite, Structure, Union
    from ghidra.program.model.data import Enum as GhidraEnum

    kind = (
        "structure"
        if isinstance(data_type, Structure)
        else "union"
        if isinstance(data_type, Union)
        else "enum"
        if isinstance(data_type, GhidraEnum)
        else str(data_type.getClass().getSimpleName())
    )
    row: dict[str, Any] = {
        "name": str(data_type.getDisplayName()),
        "path": str(data_type.getPathName()),
        "category": str(data_type.getCategoryPath()),
        "kind": kind,
        "length": int(data_type.getLength()),
        "description": str(data_type.getDescription()),
    }
    if not details:
        return row
    if isinstance(data_type, Composite):
        components = list(data_type.getDefinedComponents())
        row["components"] = [
            {
                "offset": int(item.getOffset()),
                "length": int(item.getLength()),
                "name": str(item.getFieldName()) if item.getFieldName() else None,
                "type": str(item.getDataType().getDisplayName()),
                "comment": str(item.getComment()) if item.getComment() else None,
            }
            for item in components[:component_limit]
        ]
        row["components_total"] = len(components)
    elif isinstance(data_type, GhidraEnum):
        names = list(data_type.getNames())
        row["members"] = [
            {
                "name": str(name),
                "value": int(data_type.getValue(name)),
                "comment": str(data_type.getComment(name))
                if data_type.getComment(name)
                else None,
            }
            for name in names[:component_limit]
        ]
        row["members_total"] = len(names)
    return row


def _program_summary(selection: Selection, program: Any) -> dict[str, Any]:
    blocks = []
    memory = program.getMemory()
    for block in memory.getBlocks():
        source = memory.getAddressSourceInfo(block.getStart())
        blocks.append(
            {
                "name": str(block.getName()),
                "start": str(block.getStart()),
                "end": str(block.getEnd()),
                "size": int(block.getSize()),
                "read": bool(block.isRead()),
                "write": bool(block.isWrite()),
                "execute": bool(block.isExecute()),
                "initialized": bool(block.isInitialized()),
                "volatile": bool(block.isVolatile()),
                "source": str(block.getSourceName()),
                "file_name": str(source.getFileName()) if source else None,
                "file_offset": int(source.getFileOffset())
                if source and int(source.getFileOffset()) >= 0
                else None,
            }
        )
    return {
        "project_path": str(selection.project),
        "program_path": selection.program_path,
        "program_name": str(program.getName()),
        "read_only": True,
        "can_save": bool(program.canSave()),
        "changed": bool(program.isChanged()),
        "language_id": str(program.getLanguageID()),
        "compiler_spec_id": str(program.getCompilerSpec().getCompilerSpecID()),
        "executable_format": str(program.getExecutableFormat()),
        "executable_path": str(program.getExecutablePath()),
        "md5": str(program.getExecutableMD5()),
        "sha256": str(program.getExecutableSHA256()),
        "image_base": str(program.getImageBase()),
        "min_address": str(program.getMinAddress()),
        "max_address": str(program.getMaxAddress()),
        "function_count": int(program.getFunctionManager().getFunctionCount()),
        "modification_number": int(program.getModificationNumber()),
        "memory_blocks": blocks,
    }


def _parse_pattern(raw: str) -> tuple[list[int], list[int]]:
    compact = re.sub(r"[\s_,]", "", raw)
    if not compact or len(compact) % 2:
        raise ValueError("byte pattern must contain complete hexadecimal bytes")
    if len(compact) // 2 > MAX_PATTERN_BYTES:
        raise ValueError(f"byte pattern may contain at most {MAX_PATTERN_BYTES} bytes")
    values: list[int] = []
    masks: list[int] = []
    for index in range(0, len(compact), 2):
        token = compact[index : index + 2]
        value = 0
        mask = 0
        for nibble, character in enumerate(token):
            shift = 4 if nibble == 0 else 0
            if character == "?":
                continue
            if character not in "0123456789abcdefABCDEF":
                raise ValueError(f"Invalid pattern byte: {token}")
            value |= int(character, 16) << shift
            mask |= 0xF << shift
        values.append(value)
        masks.append(mask)
    return values, masks


def _java_bytes(values: list[int]) -> Any:
    from jpype import JArray, JByte

    return JArray(JByte)([value if value < 128 else value - 256 for value in values])


def _search_bytes(
    program: Any, pattern: str, start: str, end: str, alignment: int
) -> Iterator[dict[str, Any]]:
    from ghidra.util.task import TaskMonitor

    if alignment < 1 or alignment > 65536:
        raise ValueError("alignment must be between 1 and 65536")
    values, masks = _parse_pattern(pattern)
    memory = program.getMemory()
    ranges = []
    if start or end:
        _, first, last = _address_set(program, start, end)
        ranges.append((first, last))
    else:
        ranges.extend(
            (block.getStart(), block.getEnd())
            for block in memory.getBlocks()
            if block.isInitialized()
        )
    for first, last in ranges:
        cursor = first
        while cursor.compareTo(last) <= 0:
            found = memory.findBytes(
                cursor,
                last,
                _java_bytes(values),
                _java_bytes(masks),
                True,
                TaskMonitor.DUMMY,
            )
            if found is None:
                break
            if int(found.getOffset()) % alignment == 0:
                block = memory.getBlock(found)
                source = memory.getAddressSourceInfo(found)
                yield {
                    "address": str(found),
                    "block": str(block.getName()) if block else None,
                    "bytes": bytes(
                        memory.getByte(found.add(index)) & 0xFF
                        for index in range(len(values))
                    ).hex(),
                    "file_name": str(source.getFileName()) if source else None,
                    "file_offset": int(source.getFileOffset())
                    if source and int(source.getFileOffset()) >= 0
                    else None,
                }
            if found == last:
                break
            cursor = found.add(1)


@contextmanager
def _decompiler(program: Any, style: str) -> Iterator[Any]:
    from ghidra.app.decompiler import DecompInterface

    decompiler = DecompInterface()
    try:
        decompiler.setSimplificationStyle(style)
        decompiler.toggleCCode(True)
        decompiler.toggleSyntaxTree(True)
        if not decompiler.openProgram(program):
            raise RuntimeError(
                f"Could not open decompiler: {decompiler.getLastMessage()}"
            )
        yield decompiler
    finally:
        decompiler.dispose()


def _decompile_function(decompiler: Any, function: Any, timeout: int) -> Any:
    from ghidra.util.task import TaskMonitor

    return decompiler.decompileFunction(function, timeout, TaskMonitor.DUMMY)


def _varnode_key(varnode: Any) -> str:
    unique = getattr(varnode, "getUniqueId", lambda: -1)()
    return f"{varnode.getAddress()}:{int(varnode.getSize())}:{int(unique)}"


def _render_varnode(varnode: Any) -> dict[str, Any]:
    high = varnode.getHigh()
    return {
        "id": _varnode_key(varnode),
        "text": str(varnode),
        "address": str(varnode.getAddress()),
        "size": int(varnode.getSize()),
        "kind": "constant"
        if varnode.isConstant()
        else "register"
        if varnode.isRegister()
        else "unique"
        if varnode.isUnique()
        else "memory"
        if varnode.isAddress()
        else "other",
        "value": int(varnode.getOffset()) if varnode.isConstant() else None,
        "high_name": str(high.getName()) if high is not None else None,
        "data_type": str(high.getDataType().getDisplayName())
        if high is not None
        else None,
        "input": bool(varnode.isInput()),
    }


def _render_pcode(operation: Any) -> dict[str, Any]:
    sequence = operation.getSeqnum()
    output = operation.getOutput()
    return {
        "id": str(sequence),
        "address": str(sequence.getTarget()),
        "mnemonic": str(operation.getMnemonic()),
        "text": str(operation),
        "output": _render_varnode(output) if output is not None else None,
        "inputs": [_render_varnode(item) for item in operation.getInputs()],
    }


def _parse_data_type(program: Any, raw: str) -> Any:
    from ghidra.util.data import DataTypeParser
    from ghidra.util.data.DataTypeParser import AllowedDataTypes

    manager = program.getDataTypeManager()
    parser = DataTypeParser(manager, manager, None, AllowedDataTypes.DYNAMIC)
    return parser.parse(raw)


def _find_variable(function: Any, name: str) -> tuple[str, Any]:
    matches = [
        ("parameter", item)
        for item in function.getParameters()
        if str(item.getName()) == name
    ]
    matches.extend(
        ("local", item)
        for item in function.getLocalVariables()
        if str(item.getName()) == name
    )
    if len(matches) != 1:
        raise ValueError(f"Expected one variable named {name!r}; found {len(matches)}")
    return matches[0]


def _namespace(program: Any, raw: str, create: bool) -> Any:
    from ghidra.program.model.symbol import SourceType

    current = program.getGlobalNamespace()
    for part in [item.strip() for item in re.split(r"::|/", raw) if item.strip()]:
        child = program.getSymbolTable().getNamespace(part, current)
        if child is None and create:
            child = program.getSymbolTable().createNameSpace(
                current, part, SourceType.USER_DEFINED
            )
        if child is None:
            raise ValueError(f"Namespace not found: {raw}")
        current = child
    return current


def _comment_type(raw: str) -> Any:
    from ghidra.program.model.listing import CommentType

    choices = {
        "plate": CommentType.PLATE,
        "pre": CommentType.PRE,
        "eol": CommentType.EOL,
        "post": CommentType.POST,
        "repeatable": CommentType.REPEATABLE,
    }
    try:
        return choices[raw.lower()]
    except KeyError as exc:
        raise ValueError(f"comment_type must be one of {sorted(choices)}") from exc


def _reference_type(raw: str) -> Any:
    from ghidra.program.model.symbol import RefType

    choices = {
        "data": RefType.DATA,
        "read": RefType.READ,
        "write": RefType.WRITE,
        "read_write": RefType.READ_WRITE,
        "call": RefType.UNCONDITIONAL_CALL,
        "jump": RefType.UNCONDITIONAL_JUMP,
    }
    try:
        return choices[raw.lower()]
    except KeyError as exc:
        raise ValueError(f"reference_type must be one of {sorted(choices)}") from exc


def _new_composite(program: Any, change: dict[str, Any]) -> Any:
    from ghidra.program.model.data import (
        CategoryPath,
        EnumDataType,
        StructureDataType,
        UnionDataType,
    )

    name = str(change.get("name", "")).strip()
    if not name:
        raise ValueError("data type name must not be empty")
    category = str(change["category"]).strip()
    if not category:
        raise ValueError("data type category must not be empty")
    category = category if category.startswith("/") else "/" + category
    category_path = CategoryPath(category)
    kind = str(change.get("data_type_kind", "")).lower()
    manager = program.getDataTypeManager()
    if kind == "enum":
        result = EnumDataType(
            category_path, name, int(change.get("length", 4)), manager
        )
        for member in change.get("members", []):
            result.add(
                str(member["name"]),
                int(member["value"]),
                str(member.get("comment", "")),
            )
        return result
    if kind == "structure":
        result = StructureDataType(category_path, name, 0, manager)
    elif kind == "union":
        result = UnionDataType(category_path, name, manager)
    else:
        raise ValueError("data_type_kind must be structure, union, or enum")
    for component in change.get("components", []):
        data_type = _parse_data_type(program, str(component["type"]))
        length = int(component.get("length", data_type.getLength()))
        field_name = str(component.get("name", "")).strip() or None
        comment = str(component.get("comment", "")) or None
        if kind == "structure" and component.get("offset") is not None:
            offset = int(component["offset"])
            required = offset + length
            if int(result.getLength()) < required:
                result.growStructure(required - int(result.getLength()))
            result.insertAtOffset(offset, data_type, length, field_name, comment)
        else:
            result.add(data_type, length, field_name, comment)
    if change.get("packing"):
        result.setPackingEnabled(True)
    return result


def _apply_change(program: Any, change: dict[str, Any]) -> dict[str, Any]:
    from ghidra.app.cmd.function import ApplyFunctionSignatureCmd
    from ghidra.app.util.parser import FunctionSignatureParser
    from ghidra.program.model.data import DataTypeConflictHandler, DataUtilities
    from ghidra.program.model.data.DataUtilities import ClearDataMode
    from ghidra.program.model.symbol import SourceType
    from ghidra.util.task import TaskMonitor

    kind = str(change.get("kind", "")).strip().lower()
    if kind == "rename_function":
        function = _find_function(program, str(change.get("function", "")))
        before = str(function.getName())
        after = str(change.get("new_name", "")).strip()
        if not after:
            raise ValueError("new_name must not be empty")
        function.setName(after, SourceType.USER_DEFINED)
        return {
            "kind": kind,
            "address": str(function.getEntryPoint()),
            "before": before,
            "after": after,
        }
    if kind in {"rename_variable", "set_variable_type"}:
        function = _find_function(program, str(change.get("function", "")))
        variable_kind, variable = _find_variable(
            function, str(change.get("variable", ""))
        )
        before = str(
            variable.getName() if kind == "rename_variable" else variable.getDataType()
        )
        if kind == "rename_variable":
            after = str(change.get("new_name", "")).strip()
            if not after:
                raise ValueError("new_name must not be empty")
            variable.setName(after, SourceType.USER_DEFINED)
        else:
            variable.setDataType(
                _parse_data_type(program, str(change.get("type", ""))),
                SourceType.USER_DEFINED,
            )
            after = str(variable.getDataType().getDisplayName())
        return {
            "kind": kind,
            "function": str(function.getName()),
            "function_address": str(function.getEntryPoint()),
            "variable_kind": variable_kind,
            "before": before,
            "after": after,
        }
    if kind == "set_function_prototype":
        function = _find_function(program, str(change.get("function", "")))
        prototype = str(change.get("prototype", "")).strip()
        if not prototype:
            raise ValueError("prototype must not be empty")
        before = str(function.getSignature())
        parsed = FunctionSignatureParser(program.getDataTypeManager(), None).parse(
            function.getSignature(False), prototype
        )
        command = ApplyFunctionSignatureCmd(
            function.getEntryPoint(), parsed, SourceType.USER_DEFINED
        )
        if not command.applyTo(program, TaskMonitor.DUMMY):
            raise ValueError(command.getStatusMsg() or f"Could not apply {prototype}")
        return {
            "kind": kind,
            "address": str(function.getEntryPoint()),
            "before": before,
            "after": str(function.getSignature()),
        }
    if kind == "set_no_return":
        function = _find_function(program, str(change.get("function", "")))
        before = bool(function.hasNoReturn())
        function.setNoReturn(bool(change.get("value", True)))
        return {
            "kind": kind,
            "address": str(function.getEntryPoint()),
            "before": before,
            "after": bool(function.hasNoReturn()),
        }
    if kind == "set_comment":
        target = str(change.get("target", ""))
        comment_kind = str(change["comment_type"])
        comment = str(change.get("comment", ""))
        if comment_kind == "decompiler":
            function = _find_function(program, target)
            address = function.getEntryPoint()
            before = function.getComment()
            function.setComment(comment or None)
        else:
            address = _address(program, target)
            code = _comment_type(comment_kind)
            before = program.getListing().getComment(code, address)
            program.getListing().setComment(address, code, comment or None)
        return {
            "kind": kind,
            "address": str(address),
            "before": str(before) if before else None,
            "after": comment or None,
        }
    if kind == "create_namespace":
        path = str(change.get("path", "")).strip()
        if not path:
            raise ValueError("namespace path must not be empty")
        namespace = _namespace(program, path, True)
        return {"kind": kind, "path": str(namespace.getName(True))}
    if kind == "create_label":
        target = _address(program, str(change.get("address", "")))
        namespace = _namespace(program, str(change.get("namespace", "")), True)
        name = str(change.get("name", "")).strip()
        if not name:
            raise ValueError("label name must not be empty")
        symbol = program.getSymbolTable().createLabel(
            target, name, namespace, SourceType.USER_DEFINED
        )
        if bool(change.get("make_primary", True)):
            symbol.setPrimary()
        return {
            "kind": kind,
            "address": str(target),
            "name": str(symbol.getName(True)),
            "primary": bool(symbol.isPrimary()),
        }
    if kind == "remove_symbol":
        target = _address(program, str(change.get("address", "")))
        symbol = program.getSymbolTable().getSymbol(
            str(change.get("name", "")),
            target,
            _namespace(program, str(change.get("namespace", "")), False),
        )
        if symbol is None or not symbol.delete():
            raise ValueError("Ghidra refused to remove the requested symbol")
        return {
            "kind": kind,
            "address": str(target),
            "removed": str(change.get("name", "")),
        }
    if kind == "apply_data_type":
        target = _address(program, str(change.get("address", "")))
        replace = bool(change.get("replace_conflicting_data", False))
        mode = (
            ClearDataMode.CLEAR_ALL_CONFLICT_DATA
            if replace
            else ClearDataMode.CHECK_FOR_SPACE
        )
        data = DataUtilities.createData(
            program,
            target,
            _parse_data_type(program, str(change.get("type", ""))),
            -1,
            mode,
        )
        return {
            "kind": kind,
            "address": str(data.getAddress()),
            "type": str(data.getDataType()),
            "length": int(data.getLength()),
        }
    if kind == "clear_code_units":
        first = _address(program, str(change.get("start", "")))
        last = _address(program, str(change.get("end", change.get("start", ""))))
        program.getListing().clearCodeUnits(
            first, last, bool(change.get("clear_context", False))
        )
        return {"kind": kind, "start": str(first), "end": str(last)}
    if kind == "define_data_type":
        candidate = _new_composite(program, change)
        manager = program.getDataTypeManager()
        existing = manager.getDataType(candidate.getPathName())
        replace = bool(change.get("replace_existing", False))
        if existing is not None and not replace:
            raise ValueError(
                f"Data type already exists: {candidate.getPathName()}; "
                "set replace_existing to replace it"
            )
        resolved = manager.addDataType(
            candidate, DataTypeConflictHandler.REPLACE_HANDLER
        )
        return {
            "kind": kind,
            "path": str(resolved.getPathName()),
            "length": int(resolved.getLength()),
            "replaced_existing": existing is not None,
        }
    if kind == "remove_data_type":
        path = str(change.get("path", ""))
        data_type = program.getDataTypeManager().getDataType(path)
        if data_type is None or not program.getDataTypeManager().remove(data_type):
            raise ValueError(f"Data type not found or could not be removed: {path}")
        return {"kind": kind, "removed": path}
    if kind == "set_equate":
        target = _address(program, str(change.get("address", "")))
        name = str(change.get("name", "")).strip()
        if not name:
            raise ValueError("equate name must not be empty")
        value = int(change["value"])
        equate = program.getEquateTable().getEquate(
            name
        ) or program.getEquateTable().createEquate(name, value)
        if int(equate.getValue()) != value:
            raise ValueError(f"Equate {name} already has another value")
        equate.addReference(target, int(change.get("operand_index", 0)))
        return {"kind": kind, "address": str(target), "name": name, "value": value}
    if kind == "remove_equate":
        name = str(change.get("name", "")).strip()
        if not program.getEquateTable().removeEquate(name):
            raise ValueError(f"Equate not found: {name}")
        return {"kind": kind, "removed": name}
    if kind in {"add_memory_reference", "remove_memory_reference"}:
        first = _address(program, str(change.get("from_address", "")))
        last = _address(program, str(change.get("to_address", "")))
        operand = int(change.get("operand_index", -1))
        manager = program.getReferenceManager()
        if kind == "add_memory_reference":
            reference = manager.addMemoryReference(
                first,
                last,
                _reference_type(str(change["reference_type"])),
                SourceType.USER_DEFINED,
                operand,
            )
            if bool(change.get("make_primary", False)):
                manager.setPrimary(reference, True)
            return {
                "kind": kind,
                "from": str(first),
                "to": str(last),
                "type": str(reference.getReferenceType()),
            }
        reference = manager.getReference(first, last, operand)
        if reference is None:
            raise ValueError(f"Reference not found: {first} -> {last}")
        manager.delete(reference)
        return {"kind": kind, "from": str(first), "to": str(last), "removed": True}
    raise ValueError(f"Unsupported change kind: {kind}")


def _project_in_use(exc: Exception) -> bool:
    class_name = str(getattr(exc, "__javaclass__", exc.__class__.__name__))
    return class_name.rsplit(".", 1)[-1] == "LockException"


def _set_selection(selection: Selection) -> None:
    global _selection
    _selection = selection
