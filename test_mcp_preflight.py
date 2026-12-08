import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).parent / "mcp_preflight.py"
EXAMPLES = Path(__file__).parent / "examples"


class McpPreflightTests(unittest.TestCase):
    def run_cli(self, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            env=env,
        )

    def test_risky_example_catches_all_rules(self) -> None:
        res = self.run_cli(str(EXAMPLES / "risky.mcp.json"), "--json")
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        rules = {f["rule"] for f in data["findings"]}
        self.assertEqual(
            rules,
            {"SECRET_LITERAL", "UNSET_ENV_VAR", "MISSING_COMMAND", "UNPINNED_PACKAGE", "RISKY_FLAG"},
        )
        # Ensure secret value is redacted in output
        self.assertNotIn("ghp_9xK2mP7vQ4rT8nW1zL6cB3yF5hJ0dS4aE7mQ1", res.stdout)

    def test_clean_example_passes(self) -> None:
        res = subprocess.run(
            [sys.executable, str(SCRIPT), "examples/clean.mcp.json", "--color", "never"],
            cwd=str(SCRIPT.parent),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("OK: 0 errors, 0 warnings", res.stdout)

    def test_env_file_and_vscode_jsonc_and_ignore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            cfg = tdir / "mcp.json"
            cfg.write_text(
                '{\n  // VS Code servers format with trailing comma\n  "servers": {\n'
                '    "api": {\n      "url": "https://mcp.example.com",\n'
                '      "headers": {"Authorization": "Bearer ${env:MY_API_KEY}"},\n'
                '      "_preflightIgnore": ["RISKY_FLAG"],\n    },\n  }\n}\n',
                encoding="utf-8",
            )
            # Without MY_API_KEY -> fails with UNSET_ENV_VAR
            r1 = self.run_cli(str(cfg), "--json")
            self.assertEqual(r1.returncode, 1)
            self.assertEqual([f["rule"] for f in json.loads(r1.stdout)["findings"]], ["UNSET_ENV_VAR"])

            # With --env-file -> passes
            env_f = tdir / ".env"
            env_f.write_text("MY_API_KEY=dummy\n", encoding="utf-8")
            r2 = self.run_cli(str(cfg), "--env-file", str(env_f), "--json")
            self.assertEqual(r2.returncode, 0)

    def test_strict_mode_and_ansi_color(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / ".mcp.json"
            cfg.write_text(
                json.dumps({"mcpServers": {"web": {"url": "http://api.example.com/mcp"}}}),
                encoding="utf-8",
            )
            r_warn = self.run_cli(str(cfg), "--color", "always")
            self.assertEqual(r_warn.returncode, 0)
            self.assertIn("\x1b[1;33mWARN ", r_warn.stdout)

            r_strict = self.run_cli(str(cfg), "--strict", "--color", "never")
            self.assertEqual(r_strict.returncode, 1)
            self.assertIn("FAIL: 0 error(s), 1 warning(s)", r_strict.stdout)

    def test_missing_path_returns_exit_2(self) -> None:
        res = self.run_cli("does-not-exist.json")
        self.assertEqual(res.returncode, 2)


if __name__ == "__main__":
    unittest.main()
