import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

from mcp_lint.cli import main

HERE = os.path.dirname(__file__)
SAMPLE = os.path.join(HERE, "fixtures", "sample_tools.json")
DEMO_SERVER = os.path.join(HERE, "fixtures", "demo_server.py")
DEMO_FIXTURES = os.path.join(HERE, "fixtures", "demo_fixtures.json")


def run_cli(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(list(argv))
    return code, out.getvalue()


class CheckCommandTests(unittest.TestCase):
    def test_reports_findings_and_fails_on_error(self):
        code, out = run_cli("check", SAMPLE)
        self.assertEqual(code, 1)  # delete_thing has no description
        self.assertIn("delete_thing", out)
        self.assertIn("S2 [user]", out)
        self.assertIn("1/3 tools clean", out)
        self.assertIn("(server)", out)  # S5: no shared prefix
        self.assertIn("tokens (estimated)", out)

    def test_properties_that_is_not_an_object_is_a_usage_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "tools.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump([{"name": "t", "inputSchema": {"type": "object", "properties": ["a"]}}], fh)
            for argv in (["check", path],
                         ["init-fixtures", os.path.join(tmp, "f.json"), "--from", path]):
                err = io.StringIO()
                with self.subTest(argv[0]), contextlib.redirect_stderr(err):
                    code, _ = run_cli(*argv)
                    self.assertEqual(code, 2)
                    self.assertIn("cannot read tools file", err.getvalue())

    def test_fail_on_never(self):
        code, _ = run_cli("check", SAMPLE, "--fail-on", "never")
        self.assertEqual(code, 0)

    def test_unwritable_json_path_is_a_usage_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "missing", "report.json")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code, out = run_cli("check", SAMPLE, "--json", path)
        self.assertEqual(code, 2)
        self.assertIn(f"cannot write {path}", err.getvalue())
        self.assertNotIn("JSON report written", out)

    def test_json_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.json")
            run_cli("check", SAMPLE, "--json", path)
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        self.assertEqual(data["tool_count"], 3)
        self.assertEqual(data["summary"]["error"], 1)
        by_name = {t["name"]: t["findings"] for t in data["tools"]}
        self.assertEqual(by_name["search_contacts"], [])
        self.assertEqual([f["rule"] for f in data["server_findings"]], ["S5", "S9"])
        self.assertGreater(data["definition_tokens"]["total"], 0)
        self.assertIn("estimate", data["definition_tokens"]["method"])


class RunCommandTests(unittest.TestCase):
    """End-to-end: start a real MCP server over stdio."""

    def test_lints_live_server(self):
        code, out = run_cli("run", "--fail-on", "warning", "--", sys.executable, DEMO_SERVER)
        self.assertIn("demo-server", out)
        self.assertIn("2 tools checked", out)
        self.assertIn("S2 [id]", out)
        self.assertNotIn("search_contacts\n", out.split("Score:")[0])  # clean tool has no findings section
        self.assertIn("100 A  search_contacts", out)
        self.assertIn("static checks only", out)
        self.assertEqual(code, 1)

    def test_probe_live_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.json")
            code, out = run_cli("run", "--probe", DEMO_FIXTURES, "--json", path,
                                "--", sys.executable, DEMO_SERVER)
            with open(path, encoding="utf-8") as fh:
                probes = {p["label"] or p["tool"]: p for p in json.load(fh)["probes"]}
        self.assertIn("3 ran, 3 blocked, 1 skipped", out)
        self.assertEqual(probes["basic"]["status"], "ok")
        self.assertEqual(probes["empty query"]["status"], "tool_error")
        self.assertEqual(probes["missing query"]["status"], "blocked")
        self.assertEqual(probes["skipped"]["status"], "skipped")
        self.assertIn("allow_destructive", probes["not read-only"]["reason"])
        self.assertEqual(probes["allowed"]["status"], "ok")
        self.assertEqual(probes["no_such_tool"]["status"], "blocked")
        self.assertEqual(code, 0)  # probes don't affect exit code yet; only findings do

    def test_probe_rules_on_live_server(self):
        # `get` echoes its id, so a 120k-char id gives a ~30k-token response.
        with tempfile.TemporaryDirectory() as tmp:
            fixtures = os.path.join(tmp, "big.json")
            with open(fixtures, "w", encoding="utf-8") as fh:
                json.dump({"probes": [{"tool": "get", "label": "huge", "args": {"id": "x" * 120_000},
                                       "allow_destructive": True}]}, fh)
            code, out = run_cli("run", "--probe", fixtures, "--", sys.executable, DEMO_SERVER)
        self.assertIn("x P1 Probe 'get (huge)' returned ~30,000 tokens", out)
        self.assertIn("! P5", out)
        self.assertEqual(code, 1)  # P1 error trips the default --fail-on error

    def test_error_probes_on_live_server(self):
        # Generated probes only, no fixtures: only the read-only tool is probed.
        code, out = run_cli("run", "--error-probes", "--", sys.executable, DEMO_SERVER)
        self.assertIn("search_contacts (auto: missing query)", out)
        self.assertIn("search_contacts (auto: unknown query)", out)
        self.assertNotIn("get (auto:", out)  # `get` isn't marked read-only
        self.assertIn("3 ran, 0 blocked, 0 skipped", out)
        self.assertNotIn(" P4 ", out)  # SDK validation errors name the bad argument

        # The fixture's empty query hits the SDK's hidden-error path.
        _, out = run_cli("run", "--error-probes", "--probe", DEMO_FIXTURES, "--", sys.executable, DEMO_SERVER)
        self.assertIn("! P4 1 of 4 error probes said only that the call failed", out)

    def test_server_env_is_minimal_unless_passed(self):
        env_server = os.path.join(HERE, "fixtures", "env_server.py")
        os.environ["MCP_LINT_TEST_SECRET"] = "hunter2"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                fixtures = os.path.join(tmp, "f.json")
                with open(fixtures, "w", encoding="utf-8") as fh:
                    json.dump({"probes": [{"tool": "show_secret"}]}, fh)
                report = os.path.join(tmp, "r.json")

                def secret(*extra):
                    run_cli("run", "--probe", fixtures, "--json", report, *extra,
                            "--", sys.executable, env_server)
                    with open(report, encoding="utf-8") as fh:
                        return json.load(fh)["probes"][0]["preview"]

                self.assertEqual(secret(), "secret=<unset>")
                self.assertEqual(secret("--pass-env", "MCP_LINT_TEST_SECRET"), "secret=hunter2")
        finally:
            del os.environ["MCP_LINT_TEST_SECRET"]

    def test_init_fixtures_from_live_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "fixtures.json")
            code, out = run_cli("init-fixtures", path, "--", sys.executable, DEMO_SERVER)
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            # Refuses to overwrite without --force.
            with contextlib.redirect_stderr(io.StringIO()):
                again, _ = run_cli("init-fixtures", path, "--from", SAMPLE)
        self.assertEqual((code, again), (0, 2))
        self.assertEqual([p["tool"] for p in data["probes"]], ["search_contacts", "get"])
        self.assertIn("1 tools are not marked read-only", out)

    def test_missing_command(self):
        with contextlib.redirect_stderr(io.StringIO()):
            code, _ = run_cli("run")
        self.assertEqual(code, 2)


class RunJsonSecretTests(unittest.TestCase):
    """The --json report stores a hash of the launch command, never the command itself."""

    def test_run_json_hashes_command_and_hides_secret(self):
        from unittest import mock

        from mcp_lint.client import ServerInfo
        from mcp_lint.lock import command_hash

        cmd = [sys.executable, "server.py", "--token", "tok-SECRET-123"]

        async def fake_fetch_tools(command, args, pass_env=None):
            return ServerInfo(name="demo", version="1", tools=[])

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.json")
            with mock.patch("mcp_lint.client.fetch_tools", fake_fetch_tools):
                code, out = run_cli("run", "--json", path, "--", *cmd)
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
        data = json.loads(text)
        self.assertEqual(code, 0)
        self.assertNotIn("tok-SECRET-123", text)
        self.assertNotIn("tok-SECRET-123", out)
        self.assertEqual(data["server"]["command_sha256"], command_hash(cmd))
        self.assertNotIn("command", data["server"])


if __name__ == "__main__":
    unittest.main()
