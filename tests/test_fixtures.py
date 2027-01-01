import json
import os
import tempfile
import unittest
from types import SimpleNamespace

from mcp_lint.fixtures import FixtureError, Probe, _type_ok, check_probe, error_probes, load_fixtures, template
from mcp_lint.models import ToolDef
from mcp_lint.probe import capture


def write_tmp(data):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(data if isinstance(data, str) else json.dumps(data))
    return path


READ_ONLY = {"readOnlyHint": True}
SEARCH = ToolDef(
    name="search",
    input_schema={
        "type": "object",
        "properties": {"query": {"type": "string"}, "limit": {"type": "integer"},
                       "mode": {"type": "string", "enum": ["fast", "full"]}},
        "required": ["query"],
    },
    annotations=READ_ONLY,
)
WRITE = ToolDef(name="write", input_schema={"type": "object", "properties": {"path": {"type": "string"}}})
TOOLS = {"search": SEARCH, "write": WRITE}


class ReadOnlyTests(unittest.TestCase):
    def test_only_explicit_read_only_counts(self):
        self.assertTrue(ToolDef("t", annotations={"readOnlyHint": True}).read_only)
        self.assertFalse(ToolDef("t").read_only)  # no hints: assume it may change data
        self.assertFalse(ToolDef("t", annotations={"readOnlyHint": False}).read_only)

    def test_additive_tools_are_not_read_only(self):
        # git_commit's real annotations: changes state, but never deletes.
        commit = ToolDef("git_commit", annotations={"readOnlyHint": False, "destructiveHint": False})
        self.assertFalse(commit.read_only)
        self.assertFalse(ToolDef("t", annotations={"destructiveHint": False}).read_only)
        [msg] = check_probe(Probe("git_commit"), {"git_commit": commit})
        self.assertIn("allow_destructive", msg)


class LoadTests(unittest.TestCase):
    def test_loads_and_expands(self):
        os.environ["MCP_LINT_TEST_VAR"] = "hello"
        path = write_tmp({"version": 1, "probes": [
            {"tool": "search", "args": {"query": "${MCP_LINT_TEST_VAR}", "dirs": ["${FIXTURES_DIR}/x"]},
             "label": "l", "expect_error": True},
        ]})
        try:
            [p] = load_fixtures(path)
        finally:
            os.remove(path)
        self.assertEqual(p.args["query"], "hello")
        folder = os.path.dirname(os.path.abspath(path)).replace("\\", "/")
        self.assertEqual(p.args["dirs"], [folder + "/x"])
        self.assertTrue(p.expect_error)
        self.assertFalse(p.skip)

    def test_unknown_variable_left_alone(self):
        path = write_tmp({"probes": [{"tool": "t", "args": {"a": "${NOPE_NOT_SET_123}"}}]})
        try:
            [p] = load_fixtures(path)
        finally:
            os.remove(path)
        self.assertEqual(p.args["a"], "${NOPE_NOT_SET_123}")

    def test_malformed_files_raise(self):
        for bad in ("not json", {"probes": "x"}, {"probes": [{"args": {}}]},
                    {"probes": [{"tool": "t", "args": []}]}, {"version": 2, "probes": []}):
            path = write_tmp(bad)
            try:
                with self.assertRaises(FixtureError, msg=bad):
                    load_fixtures(path)
            finally:
                os.remove(path)

    def test_non_utf8_file_raises_fixture_error(self):
        path = write_tmp({})
        try:
            with open(path, "wb") as fh:
                fh.write(b'{"probes": [{"tool": "caf\xe9"}]}')
            with self.assertRaises(FixtureError) as ctx:
                load_fixtures(path)
        finally:
            os.remove(path)
        self.assertIn(path, str(ctx.exception))
        self.assertIn("UTF-8", str(ctx.exception))


class CheckProbeTests(unittest.TestCase):
    def test_valid_probe_runs(self):
        self.assertEqual(check_probe(Probe("search", {"query": "a", "limit": 3, "mode": "fast"}), TOOLS), [])

    def test_unknown_tool(self):
        [msg] = check_probe(Probe("nope"), TOOLS)
        self.assertIn("no tool named", msg)

    def test_missing_required_and_wrong_type(self):
        problems = check_probe(Probe("search", {"limit": "3"}), TOOLS)
        self.assertTrue(any("missing required args: query" in p for p in problems))
        self.assertTrue(any("'limit' should be integer" in p for p in problems))

    def test_bool_is_not_integer(self):
        self.assertTrue(check_probe(Probe("search", {"query": "a", "limit": True}), TOOLS))

    def test_destructive_needs_opt_in(self):
        [msg] = check_probe(Probe("write", {"path": "x"}), TOOLS)
        self.assertIn("allow_destructive", msg)
        self.assertEqual(check_probe(Probe("write", {"path": "x"}, allow_destructive=True), TOOLS), [])

    def test_expect_error_skips_arg_checks_but_not_safety(self):
        self.assertEqual(check_probe(Probe("search", {"limit": "bad"}, expect_error=True), TOOLS), [])
        self.assertTrue(check_probe(Probe("write", {}, expect_error=True), TOOLS))


class WrongTypeProbeTests(unittest.TestCase):
    def wrong_values(self, types):
        tool = ToolDef("get", input_schema={"type": "object", "properties": {"ref": {"type": types}},
                                            "required": ["ref"]},
                       annotations={"readOnlyHint": True})
        return [p.args["ref"] for p in error_probes([tool]) if "wrong type" in p.label]

    def test_union_gets_a_value_no_listed_type_allows(self):
        for types in (["string", "integer"], ["integer", "string"], ["string", "number", "boolean"]):
            [value] = self.wrong_values(types)
            self.assertFalse(_type_ok(value, {"type": types}), msg=(types, value))

    def test_union_of_every_type_but_null_gets_null(self):
        every = ["string", "integer", "number", "boolean", "array", "object"]
        self.assertEqual(self.wrong_values(every), [None])

    def test_union_of_every_type_is_skipped(self):
        every = ["string", "integer", "number", "boolean", "array", "object", "null"]
        self.assertEqual(self.wrong_values(every), [])


class TemplateTests(unittest.TestCase):
    def test_template_is_skipped_and_stubs_required(self):
        data = template([SEARCH, WRITE])
        s, w = data["probes"]
        self.assertEqual(s["args"], {"query": "TODO"})
        self.assertTrue(s["skip"] and w["skip"])
        self.assertNotIn("_warning", s)
        self.assertIn("_warning", w)

    def test_placeholder_fits_an_anyof_or_oneof_branch(self):
        branches = [{"type": "null"}, {"type": "integer"}]
        for key in ("anyOf", "oneOf"):
            with self.subTest(key):
                tool = ToolDef("get", input_schema={
                    "type": "object", "properties": {"count": {key: branches}}, "required": ["count"],
                })
                self.assertEqual(template([tool])["probes"][0]["args"], {"count": 1})

    def test_placeholder_tries_a_later_branch_when_the_first_does_not_fit(self):
        for first in ({"type": "integer", "minimum": 5}, {"type": "integer", "exclusiveMinimum": 1},
                      {"type": "array", "minItems": 1}):
            with self.subTest(first=first):
                tool = ToolDef("get", input_schema={
                    "type": "object", "properties": {"count": {"anyOf": [first, {"type": "string"}]}},
                    "required": ["count"],
                })
                self.assertEqual(template([tool])["probes"][0]["args"], {"count": "TODO"})

    def test_placeholder_survives_a_malformed_anyof_branch(self):
        for branch in ({"type": "integer", "minimum": None}, {"type": "string", "maxLength": None},
                       {"type": "integer", "maximum": "10"}, {"type": {"a": 1}},
                       {"type": [{"a": 1}]}, {"enum": 5}, {"anyOf": 5}):
            with self.subTest(branch=branch):
                tool = ToolDef("get", input_schema={
                    "type": "object", "properties": {"count": {"anyOf": [branch, {"type": "null"}]}},
                    "required": ["count"],
                })
                self.assertIn(template([tool])["probes"][0]["args"]["count"], (1, "TODO"))

    def test_placeholder_respects_multiple_of_parent_type_and_null_only(self):
        def stub(spec):
            tool = ToolDef("get", input_schema={"type": "object", "properties": {"count": spec},
                                                "required": ["count"]})
            return template([tool])["probes"][0]["args"]["count"]

        even = {"type": "integer", "multipleOf": 2}
        self.assertEqual(stub({"anyOf": [even, {"type": "string"}]}), "TODO")
        self.assertEqual(stub({"type": "integer", "anyOf": [{"minimum": 10}, {"maximum": 0}]}), 10)
        self.assertEqual(stub({"type": "integer", "oneOf": [{"minimum": 10}, {"maximum": 5}]}), 1)
        self.assertIsNone(stub({"anyOf": [{"type": "null"}]}))

    def test_template_round_trips_through_loader(self):
        path = write_tmp(template([SEARCH]))
        try:
            [p] = load_fixtures(path)
        finally:
            os.remove(path)
        self.assertTrue(p.skip)


class CaptureTests(unittest.TestCase):
    def test_counts_text_and_content_types(self):
        result = SimpleNamespace(
            content=[SimpleNamespace(type="text", text="abcd" * 10), SimpleNamespace(type="image")],
            structured_content=None,
            is_error=False,
        )
        r = capture(Probe("search", {"query": "a"}), result, 12)
        self.assertEqual((r.status, r.chars, r.tokens, r.latency_ms), ("ok", 40, 10, 12))
        self.assertEqual(r.content_types, {"text": 1, "image": 1})

    def test_structured_only_result_is_counted(self):
        result = SimpleNamespace(content=[], structured_content={"a": 1}, is_error=True)
        r = capture(Probe("search"), result, 1)
        self.assertEqual(r.status, "tool_error")
        self.assertGreater(r.chars, 0)


if __name__ == "__main__":
    unittest.main()
