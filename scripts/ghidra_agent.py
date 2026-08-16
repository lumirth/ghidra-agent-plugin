#!/usr/bin/env python3
# The bootstrap runs under host Python 3.9 before uv starts the newer runtime.
# ruff: noqa: UP007, UP045
"""Launch the locked Ghidra MCP runtime without owning plugin installation."""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional, Union

PLUGIN_VERSION = "1.0.5"
PYGHIDRA_VERSION = "3.1.0"
MCP_VERSION = "1.29.0"


class SetupError(RuntimeError):
    pass


def plugin_root() -> Path:
    return Path(__file__).resolve().parent.parent


def data_dir() -> Path:
    for name in ("GHIDRA_AGENT_DATA_DIR", "PLUGIN_DATA"):
        raw = os.environ.get(name)
        if raw:
            return Path(raw).expanduser().resolve()
    if platform.system() == "Darwin":
        return Path.home() / "Library" / "Application Support" / "Ghidra Agent Plugin"
    if platform.system() == "Windows":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        return base / "Ghidra Agent Plugin"
    base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "ghidra-agent-plugin"


def find_uv() -> Path:
    override = os.environ.get("UV_PATH")
    if override:
        candidate = Path(override).expanduser().absolute()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
        raise SetupError(f"UV_PATH is not executable: {candidate}")
    found = shutil.which("uv")
    if found:
        # Preserve shims: resolving a mise/asdf symlink changes argv[0] and
        # launches the version manager itself instead of its `uv` command.
        return Path(found).absolute()
    candidates = [
        Path.home() / ".local" / "bin" / "uv",
        Path.home() / ".local" / "share" / "mise" / "shims" / "uv",
        Path.home() / ".cargo" / "bin" / "uv",
        Path("/opt/homebrew/bin/uv"),
        Path("/usr/local/bin/uv"),
    ]
    if platform.system() == "Windows":
        candidates = [candidate.with_suffix(".exe") for candidate in candidates]
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate.absolute()
    raise SetupError("uv was not found; install it from https://docs.astral.sh/uv/")


def _expand(raw: Union[str, os.PathLike[str]]) -> Path:
    return Path(os.path.expandvars(str(raw))).expanduser().resolve()


def is_ghidra_root(path: Path) -> bool:
    return (
        path.is_dir()
        and (path / "Ghidra" / "application.properties").is_file()
        and (
            (path / "support" / "analyzeHeadless").is_file()
            or (path / "support" / "analyzeHeadless.bat").is_file()
        )
    )


def normalize_ghidra_root(raw: Union[str, os.PathLike[str]]) -> Optional[Path]:
    candidate = _expand(raw)
    for variant in (
        candidate,
        candidate / "libexec",
        candidate / "Contents" / "Resources",
        candidate / "Contents" / "Resources" / "libexec",
    ):
        if is_ghidra_root(variant):
            return variant.resolve()
    return None


def discover_ghidra() -> Optional[Path]:
    candidates: list[Path] = []
    executable = shutil.which("ghidraRun")
    if executable:
        candidates.append(Path(executable).resolve().parent)
    candidates.extend(
        [
            Path("/opt/homebrew/opt/ghidra/libexec"),
            Path("/usr/local/opt/ghidra/libexec"),
            Path("/usr/share/ghidra"),
            Path("/opt/ghidra"),
        ]
    )
    for base in (
        Path("/Applications"),
        Path("/opt"),
        Path("/usr/local"),
        Path.home() / "Applications",
        Path.home() / "Downloads",
    ):
        if base.is_dir():
            candidates.extend(sorted(base.glob("ghidra*"), reverse=True))
    for candidate in candidates:
        root = normalize_ghidra_root(candidate)
        if root:
            return root
    return None


def resolve_ghidra() -> Path:
    configured = os.environ.get("GHIDRA_INSTALL_DIR")
    if configured:
        root = normalize_ghidra_root(configured)
        if root:
            return root
        raise SetupError(
            f"GHIDRA_INSTALL_DIR is not a Ghidra installation root: {configured}"
        )
    discovered = discover_ghidra()
    if discovered:
        return discovered
    raise SetupError("Ghidra was not found; install it or set GHIDRA_INSTALL_DIR")


def runtime_environment() -> dict[str, str]:
    environment = os.environ.copy()
    environment.update(
        {
            "GHIDRA_INSTALL_DIR": str(resolve_ghidra()),
            "PYTHONUNBUFFERED": "1",
            "UV_PROJECT_ENVIRONMENT": str(data_dir() / "runtime"),
        }
    )
    return environment


def runtime_command(*python_args: str) -> list[str]:
    return [
        str(find_uv()),
        "run",
        "--frozen",
        "--no-dev",
        "--project",
        str(plugin_root() / "runtime"),
        "python",
        *python_args,
    ]


def server_command() -> tuple[list[str], dict[str, str], dict[str, str]]:
    environment = runtime_environment()
    command = runtime_command(str(plugin_root() / "scripts" / "native_server.py"))
    return (
        command,
        environment,
        {
            "ghidra": environment["GHIDRA_INSTALL_DIR"],
            "runtime": environment["UV_PROJECT_ENVIRONMENT"],
        },
    )


def serve(_args: argparse.Namespace) -> int:
    command, environment, _details = server_command()
    os.execvpe(command[0], command, environment)
    return 127


def runtime_versions(environment: dict[str, str]) -> dict[str, str]:
    probe = (
        "import importlib.metadata as m; "
        "print(m.version('pyghidra')); print(m.version('mcp'))"
    )
    completed = subprocess.run(
        runtime_command("-c", probe),
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )
    versions = completed.stdout.splitlines()
    if completed.returncode != 0 or versions != [PYGHIDRA_VERSION, MCP_VERSION]:
        detail = completed.stderr.strip() or versions or f"exit {completed.returncode}"
        raise SetupError(f"Locked runtime probe failed: {detail}")
    return {"pyghidra": versions[0], "mcp": versions[1]}


def doctor(args: argparse.Namespace) -> int:
    checks: list[dict[str, Any]] = []
    environment: Optional[dict[str, str]] = None
    try:
        checks.append({"status": "ok", "name": "uv", "detail": str(find_uv())})
    except SetupError as exc:
        checks.append({"status": "error", "name": "uv", "detail": str(exc)})
    try:
        environment = runtime_environment()
        checks.append(
            {
                "status": "ok",
                "name": "ghidra",
                "detail": environment["GHIDRA_INSTALL_DIR"],
            }
        )
    except SetupError as exc:
        checks.append({"status": "error", "name": "ghidra", "detail": str(exc)})
    if environment is not None and not any(
        check["name"] == "uv" and check["status"] == "error" for check in checks
    ):
        try:
            checks.append(
                {
                    "status": "ok",
                    "name": "runtime",
                    "detail": runtime_versions(environment),
                }
            )
        except SetupError as exc:
            checks.append({"status": "error", "name": "runtime", "detail": str(exc)})
    payload = {"plugin_version": PLUGIN_VERSION, "checks": checks}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Ghidra Agent Plugin {PLUGIN_VERSION}")
        for check in checks:
            print(f"[{check['status'].upper():5}] {check['name']}: {check['detail']}")
    return 1 if any(check["status"] == "error" for check in checks) else 0


def print_command(_args: argparse.Namespace) -> int:
    command, _environment, details = server_command()
    print(json.dumps({"command": command, **details}, indent=2))
    return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        description="Local Ghidra MCP adapter for coding agents"
    )
    root.add_argument("--version", action="version", version=PLUGIN_VERSION)
    commands = root.add_subparsers(dest="command", required=True)
    commands.add_parser("serve").set_defaults(func=serve)
    doctor_parser = commands.add_parser("doctor")
    doctor_parser.add_argument("--json", action="store_true")
    doctor_parser.set_defaults(func=doctor)
    commands.add_parser("command").set_defaults(func=print_command)
    return root


def main() -> int:
    args = parser().parse_args()
    try:
        return int(args.func(args))
    except SetupError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
