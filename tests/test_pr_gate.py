"""The contribution rules check (.github/scripts/pr_gate.py)."""

import importlib.util
import json
import os
import re
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "pr_gate", os.path.join(ROOT, ".github", "scripts", "pr_gate.py"))
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

GOOD = """Fixes #5

## Before and after
Ran the-tool check x.json. Before: a traceback. After: exit 2 with a message.

## Test output
```
Ran 1107 tests in 150.2s

OK
```

## Confirmation
- [x] I ran this change on my own machine.
"""


class PrGateTests(unittest.TestCase):
    def setUp(self):
        # Fixed here, so these tests hold whatever a project's own test output looks like.
        patch = mock.patch.object(gate, "test_output_regex", return_value=r"\bRan [1-9]\d* tests? in \d")
        patch.start()
        self.addCleanup(patch.stop)

    def run_gate(self, body=GOOD, assignees=("dev",), issue_state="open", association="NONE", comments=()):
        pr = {"state": "open", "user": {"login": "Dev"}, "author_association": association, "body": body,
              "base": {"repo": {"html_url": "u", "default_branch": "main"}}}
        issue = {"state": issue_state, "assignees": [{"login": a} for a in assignees]}
        self.writes = []

        def api(method, path, data=None):
            if method != "GET":
                self.writes.append((method, path, data))
                return None
            return pr if path.startswith("pulls/") else list(comments) if "comments" in path else issue

        with mock.patch.object(gate, "api", api), mock.patch("builtins.print"):
            return gate.main(9)

    def closed(self):
        return ("PATCH", "pulls/9", {"state": "closed"}) in self.writes

    def test_assigned_with_proof_passes_silently(self):
        self.assertEqual(self.run_gate(), 0)
        self.assertEqual(self.writes, [])

    def test_not_assigned_is_closed(self):
        for case in ({"assignees": ()}, {"assignees": ("someone-else",)}, {"issue_state": "closed"},
                     {"body": GOOD.replace("Fixes #5", "")}, {"body": GOOD.replace("Fixes #5", "<!-- Fixes #5 -->")}):
            with self.subTest(case):
                self.assertEqual(self.run_gate(**case), 1)
                self.assertTrue(self.closed())

    def test_missing_proof_fails_but_stays_open(self):
        for cut in ("Ran 1107 tests in 150.2s", "[x]", "Ran the-tool check x.json. Before: a traceback. After: exit 2"):
            with self.subTest(cut):
                self.assertEqual(self.run_gate(body=GOOD.replace(cut, "")), 1)
                self.assertFalse(self.closed())
                self.assertEqual(len(self.writes), 1)

    def test_the_empty_template_has_no_proof(self):
        with open(os.path.join(ROOT, ".github", "pull_request_template.md"), encoding="utf-8") as fh:
            template = fh.read()
        self.assertEqual(gate.linked_issues(template), [])
        self.assertEqual(len(gate.missing_proof(template)), 3)

    def test_a_screenshot_counts_and_windows_line_endings_work(self):
        body = GOOD.replace("Ran the-tool check x.json. Before: a traceback. After: exit 2 with a message.",
                            "![after](https://github.com/user-attachments/assets/1)")
        self.assertEqual(gate.missing_proof(body.replace("\n", "\r\n")), [])

    def test_maintainers_are_exempt(self):
        self.assertEqual(self.run_gate(body="", association="OWNER"), 0)
        self.assertEqual(self.writes, [])

    def test_an_edit_updates_the_same_comment(self):
        old = {"id": 3, "user": {"login": "github-actions[bot]"}, "body": gate.MARK + "\nold"}
        self.assertEqual(self.run_gate(body=GOOD.replace("[x]", "[ ]"), comments=[old]), 1)
        self.assertEqual([w[:2] for w in self.writes], [("PATCH", "issues/comments/3")])

    def test_this_projects_own_setting_is_a_working_pattern(self):
        with open(gate.CONFIG, encoding="utf-8") as fh:
            re.compile(json.load(fh)["test_output_regex"])

    def test_a_sweep_checks_every_pull_request_even_if_one_breaks(self):
        with mock.patch.object(gate, "api", return_value=[{"number": 1}, {"number": 2}]), \
                mock.patch.object(gate, "main", side_effect=[RuntimeError("x"), 1]) as main, \
                mock.patch("builtins.print"):
            self.assertEqual(gate.sweep(), 1)
        self.assertEqual([c.args[0] for c in main.call_args_list], [1, 2])


if __name__ == "__main__":
    unittest.main()
