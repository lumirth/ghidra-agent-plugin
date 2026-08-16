from __future__ import annotations

import importlib.util
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


launcher = load_module("ghidra_agent_test", SCRIPTS / "ghidra_agent.py")


class BundleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.ghidra = self.root / "ghidra_12.1.2_PUBLIC"
        (self.ghidra / "Ghidra").mkdir(parents=True)
        (self.ghidra / "Ghidra" / "application.properties").write_text(
            "application.version=12.1.2\n", encoding="utf-8"
        )
        (self.ghidra / "support").mkdir()
        headless = self.ghidra / "support" / "analyzeHeadless"
        headless.write_text("#!/bin/sh\n", encoding="utf-8")
        headless.chmod(headless.stat().st_mode | stat.S_IXUSR)

        self.uv = self.root / "bin" / "uv"
        self.uv.parent.mkdir()
        self.uv.write_text("#!/bin/sh\n", encoding="utf-8")
        self.uv.chmod(self.uv.stat().st_mode | stat.S_IXUSR)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def environment(self) -> dict[str, str]:
        return {
            "GHIDRA_INSTALL_DIR": str(self.ghidra),
            "PLUGIN_DATA": str(self.root / "plugin-data"),
            "UV_PATH": str(self.uv),
        }

    def test_server_command_uses_host_data_and_locked_uv_runtime(self) -> None:
        with mock.patch.dict(os.environ, self.environment(), clear=True):
            command, environment, _details = launcher.server_command()
        self.assertEqual(command[0], str(self.uv.absolute()))
        self.assertEqual(
            command[1:6],
            ["run", "--frozen", "--no-dev", "--project", str(ROOT / "runtime")],
        )
        self.assertEqual(command[-1], str(SCRIPTS / "native_server.py"))
        self.assertEqual(environment["GHIDRA_INSTALL_DIR"], str(self.ghidra.resolve()))
        self.assertEqual(
            environment["UV_PROJECT_ENVIRONMENT"],
            str((self.root / "plugin-data" / "runtime").resolve()),
        )
        self.assertNotIn("GHIDRA_AGENT_PROJECT", environment)

    def test_uv_path_shim_is_not_resolved_to_its_manager(self) -> None:
        shim = self.root / "shims" / "uv"
        shim.parent.mkdir()
        shim.symlink_to(self.uv)
        environment = self.environment()
        environment.pop("UV_PATH")
        with (
            mock.patch.dict(os.environ, environment, clear=True),
            mock.patch.object(launcher.shutil, "which", return_value=str(shim)),
        ):
            self.assertEqual(launcher.find_uv(), shim.absolute())

    def test_source_has_no_installer_or_host_specific_runtime(self) -> None:
        self.assertEqual(
            {path.name for path in SCRIPTS.glob("*.py")},
            {"contracts.py", "ghidra_api.py", "ghidra_agent.py", "native_server.py"},
        )
        for obsolete in ("install.py", "install.sh", "install.ps1", "uninstall.py"):
            self.assertFalse((ROOT / obsolete).exists())
        source = "\n".join(
            path.read_text(encoding="utf-8") for path in SCRIPTS.glob("*.py")
        )
        for obsolete in (
            "pyghidra_mcp",
            "chromadb",
            "onnxruntime",
            "mutation journal",
            "review_session_changes",
            "refresh_search_index",
            "WRITE_LEASE",
            "project_channel_lock_path",
            "unresolved_indirect_call",
            "ClassSearcher.getInstances",
        ):
            self.assertNotIn(obsolete, source)

    def test_runtime_has_only_direct_dependencies(self) -> None:
        runtime = (ROOT / "runtime" / "pyproject.toml").read_text(encoding="utf-8")
        for dependency in (
            '"mcp==1.29.0"',
            '"pydantic==2.13.4"',
            '"pyghidra==3.1.0"',
            '"typing-extensions==4.15.0"',
        ):
            self.assertIn(dependency, runtime)
        for removed in ("pyghidra-mcp", "chromadb", "onnxruntime", "numpy"):
            self.assertNotIn(removed, runtime.lower())

    def test_codex_and_portable_manifests_share_identity(self) -> None:
        codex = json.loads((ROOT / ".codex-plugin" / "plugin.json").read_text())
        cursor = json.loads((ROOT / ".cursor-plugin" / "plugin.json").read_text())
        marketplace = json.loads(
            (ROOT / ".cursor-plugin" / "marketplace.json").read_text()
        )
        portable = json.loads((ROOT / "plugin.json").read_text())
        self.assertEqual(codex["name"], "ghidra-agent-plugin")
        self.assertEqual(portable["name"], codex["name"])
        self.assertEqual(portable["version"], codex["version"])
        self.assertEqual(cursor["name"], codex["name"])
        self.assertEqual(cursor["version"], codex["version"])
        self.assertEqual(cursor["skills"], "skills/")
        self.assertNotIn("mcpServers", cursor)
        self.assertEqual(marketplace["plugins"][0]["name"], codex["name"])
        self.assertEqual(marketplace["plugins"][0]["source"], ".")
        self.assertEqual(
            codex["interface"]["capabilities"], ["Interactive", "Read", "Write"]
        )

        codex_mcp = json.loads((ROOT / ".mcp.json").read_text())["mcpServers"]["ghidra"]
        portable_mcp = json.loads((ROOT / "mcp.json").read_text())["mcpServers"][
            "ghidra"
        ]
        self.assertTrue(codex_mcp["required"])
        self.assertEqual(portable_mcp["type"], "stdio")
        self.assertEqual(portable_mcp["command"], "python3")
        self.assertEqual(portable_mcp["args"][0], "-c")
        self.assertIn("${CURSOR_PLUGIN_ROOT}", portable_mcp["args"][1])
        self.assertIn("${PLUGIN_ROOT}", portable_mcp["args"][1])
        self.assertIn("scripts/ghidra_agent.py", portable_mcp["args"][1])
        self.assertEqual(portable_mcp["args"][2], "serve")
        self.assertNotIn("cwd", portable_mcp)
        self.assertTrue(os.access(SCRIPTS / "ghidra_agent.py", os.X_OK))

    def test_uv_is_found_in_mise_shims_without_path_support(self) -> None:
        shim = self.root / ".local" / "share" / "mise" / "shims" / "uv"
        shim.parent.mkdir(parents=True)
        shim.write_text("#!/bin/sh\n", encoding="utf-8")
        shim.chmod(shim.stat().st_mode | stat.S_IXUSR)
        environment = self.environment()
        environment.pop("UV_PATH")
        with (
            mock.patch.dict(os.environ, environment, clear=True),
            mock.patch.object(launcher.shutil, "which", return_value=None),
            mock.patch.object(launcher.Path, "home", return_value=self.root),
        ):
            self.assertEqual(launcher.find_uv(), shim.absolute())

    def test_skill_and_docs_describe_direct_saved_writes(self) -> None:
        skill = (ROOT / "skills" / "ghidra-re" / "SKILL.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        combined = (skill + readme).lower()
        for expected in ("apply_changes", "native read-only", "project_in_use", "save"):
            self.assertIn(expected, combined)
        for obsolete in (
            "clear-cache",
            "review_session_changes",
            "refresh_search_index",
        ):
            self.assertNotIn(obsolete, combined)

    def test_real_mcp_contract_is_warning_clean(self) -> None:
        uv = shutil.which("uv")
        if not uv:
            self.skipTest("uv unavailable")
        environment = os.environ.copy()
        environment["UV_PROJECT_ENVIRONMENT"] = str(self.root / "contract-runtime")
        environment["PYTHONWARNINGS"] = "error"
        completed = subprocess.run(
            [
                uv,
                "run",
                "--frozen",
                "--no-dev",
                "--project",
                str(ROOT / "runtime"),
                "python",
                str(ROOT / "tests" / "mcp_contract_probe.py"),
            ],
            cwd=ROOT,
            env=environment,
            check=True,
            capture_output=True,
            text=True,
        )
        payload = json.loads(completed.stdout.strip())
        self.assertEqual(payload["registered_count"], 10)
        self.assertEqual(payload["write_tools"], ["apply_changes", "reanalyze"])

    def test_plugin_interface_assets_exist(self) -> None:
        manifest = json.loads((ROOT / ".codex-plugin" / "plugin.json").read_text())
        for field in ("composerIcon", "logo"):
            self.assertTrue(
                (ROOT / manifest["interface"][field].removeprefix("./")).is_file()
            )


if __name__ == "__main__":
    unittest.main()
