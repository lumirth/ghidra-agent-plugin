# Ghidra tool surface

## Read operations

- `select_program`: select one `.gpr` and Program; return architecture, hashes, memory blocks, and summary metadata.
- `search_program`: search `functions`, `symbols`, `strings`, `data`, `types`, `instructions`, or wildcard hexadecimal `bytes`.
- `inspect_function`: return signature, variables, body ranges, callers, callees, CFG, and optional raw p-code.
- `inspect_address`: return the instruction, data, symbol, comments, function, file mapping, and xrefs at an address.
- `decompile`: batch decompile with `decompile`, `normalize`, `register`, or `firstpass` simplification style.
- `read_listing`: return bounded disassembly and exact bytes.
- `references`: return Ghidra's raw incoming, outgoing, or both references for one target or explicit address range.
- `trace_value`: trace one exact value ID from `decompile(include_high_pcode=true)` backward through definitions or forward through uses.

Read operations use Ghidra's native read-only local-project path. They do not take the project's writer lock or retain an open Program after the call.

## Write operations

`apply_changes` applies the whole list in one Program transaction, saves once, and closes. Supported change kinds:

| `kind` | Fields after `kind` |
| --- | --- |
| `rename_function` | `function`, `new_name` |
| `rename_variable` | `function`, `variable`, `new_name` |
| `set_variable_type` | `function`, `variable`, `type` |
| `set_function_prototype` | `function`, `prototype` |
| `set_no_return` | `function`, `value` (defaults true) |
| `set_comment` | `target`, `comment`, `comment_type` (`plate`, `pre`, `eol`, `post`, `repeatable`, or `decompiler`) |
| `create_namespace` | `path` |
| `create_label` | `address`, `name`; optional `namespace`, `make_primary` |
| `remove_symbol` | `address`, `name`; optional `namespace` |
| `apply_data_type` | `address`, `type`; optional `replace_conflicting_data` |
| `clear_code_units` | `start`; optional `end`, `clear_context` |
| `define_data_type` | `data_type_kind`, `category`, `name`, `components` or `members`; optional `length`, `packing`, `replace_existing` |
| `remove_data_type` | `path` |
| `set_equate` | `address`, `name`, `value`; optional `operand_index` |
| `remove_equate` | `name` |
| `add_memory_reference` | `from_address`, `to_address`, `reference_type`; optional `operand_index`, `make_primary` |
| `remove_memory_reference` | `from_address`, `to_address`; optional `operand_index` |

Function selectors accept an entry address or a unique name. Type strings use Ghidra's data-type parser. Structure and union `components` use `type`, optional `name`, `length`, `comment`, and—for structures—`offset`. Enum `members` use `name`, `value`, and optional `comment`.

Search and reference pages return `has_more` and `next_offset`; they deliberately do not scan the whole Program merely to report an exact total. Function address ranges filter entry points.

`reanalyze(start, end)` runs Ghidra's ordinary analysis synchronously over one explicit address range, saves, and closes. Analyzer-specific orchestration belongs in a repository-owned Ghidra script where analyzer selection and ordering can be reviewed.

Both write tools ask Ghidra for writable access. A busy project returns `project_in_use`; the MCP process remains available for reads and later retries.
