"""Public MCP argument contracts for the Ghidra adapter."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field
from typing_extensions import NotRequired, TypedDict

SearchKind = Literal[
    "functions", "symbols", "strings", "data", "types", "instructions", "bytes"
]
DecompileStyle = Literal["decompile", "normalize", "register", "firstpass"]
ReferenceDirection = Literal["to", "from", "both"]
TraceDirection = Literal["backward", "forward"]
CommentKind = Literal["plate", "pre", "eol", "post", "repeatable", "decompiler"]
ReferenceKind = Literal["data", "read", "write", "read_write", "call", "jump"]
CompositeKind = Literal["structure", "union", "enum"]


class RenameFunction(TypedDict):
    kind: Literal["rename_function"]
    function: str
    new_name: str


class RenameVariable(TypedDict):
    kind: Literal["rename_variable"]
    function: str
    variable: str
    new_name: str


class SetVariableType(TypedDict):
    kind: Literal["set_variable_type"]
    function: str
    variable: str
    type: str


class SetFunctionPrototype(TypedDict):
    kind: Literal["set_function_prototype"]
    function: str
    prototype: str


class SetNoReturn(TypedDict):
    kind: Literal["set_no_return"]
    function: str
    value: NotRequired[bool]


class SetComment(TypedDict):
    kind: Literal["set_comment"]
    target: str
    comment_type: CommentKind
    comment: str


class CreateNamespace(TypedDict):
    kind: Literal["create_namespace"]
    path: str


class CreateLabel(TypedDict):
    kind: Literal["create_label"]
    address: str
    name: str
    namespace: NotRequired[str]
    make_primary: NotRequired[bool]


class RemoveSymbol(TypedDict):
    kind: Literal["remove_symbol"]
    address: str
    name: str
    namespace: NotRequired[str]


class ApplyDataType(TypedDict):
    kind: Literal["apply_data_type"]
    address: str
    type: str
    replace_conflicting_data: NotRequired[bool]


class ClearCodeUnits(TypedDict):
    kind: Literal["clear_code_units"]
    start: str
    end: NotRequired[str]
    clear_context: NotRequired[bool]


class CompositeMember(TypedDict):
    name: str
    type: str
    offset: NotRequired[int]
    length: NotRequired[int]
    comment: NotRequired[str]


class EnumMember(TypedDict):
    name: str
    value: int
    comment: NotRequired[str]


class DefineDataType(TypedDict):
    kind: Literal["define_data_type"]
    data_type_kind: CompositeKind
    name: str
    category: str
    length: NotRequired[int]
    packing: NotRequired[bool]
    replace_existing: NotRequired[bool]
    components: NotRequired[list[CompositeMember]]
    members: NotRequired[list[EnumMember]]


class RemoveDataType(TypedDict):
    kind: Literal["remove_data_type"]
    path: str


class SetEquate(TypedDict):
    kind: Literal["set_equate"]
    address: str
    name: str
    value: int
    operand_index: NotRequired[int]


class RemoveEquate(TypedDict):
    kind: Literal["remove_equate"]
    name: str


class AddMemoryReference(TypedDict):
    kind: Literal["add_memory_reference"]
    from_address: str
    to_address: str
    reference_type: ReferenceKind
    operand_index: NotRequired[int]
    make_primary: NotRequired[bool]


class RemoveMemoryReference(TypedDict):
    kind: Literal["remove_memory_reference"]
    from_address: str
    to_address: str
    operand_index: NotRequired[int]


Change = Annotated[
    RenameFunction
    | RenameVariable
    | SetVariableType
    | SetFunctionPrototype
    | SetNoReturn
    | SetComment
    | CreateNamespace
    | CreateLabel
    | RemoveSymbol
    | ApplyDataType
    | ClearCodeUnits
    | DefineDataType
    | RemoveDataType
    | SetEquate
    | RemoveEquate
    | AddMemoryReference
    | RemoveMemoryReference,
    Field(discriminator="kind"),
]
