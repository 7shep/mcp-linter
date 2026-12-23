"""The note study's tasks and conditions (eval/hint). No model calls."""

import asyncio
import json
import re
import sys
import unittest
from collections import Counter
from pathlib import Path

HINT = Path(__file__).resolve().parents[1] / "eval" / "hint"
sys.path.insert(0, str(HINT))

import workspace  # noqa: E402
from mcp_lint.eval import CONDITIONS, mcp_config  # noqa: E402
from mcp_lint.evaltasks import check_answer  # noqa: E402
from mcp_lint.proxy import page_text  # noqa: E402

NOTES = ("none", "flag", "range", "full")


def solve(prompt, lines):
    """Answer a task from the raw lines alone, without the generator's records."""
    rows = [[c.strip() for c in l.split("|")] for l in lines]
    if "code of" in prompt:
        wanted = re.search(r"([A-Z]+-\d{5})\?", prompt).group(1)
        return next((r[3].split()[1] for r in rows if r[0] == wanted), None)
    if "how many" in prompt:
        status = re.search(r'"(\w+)"', prompt).group(1)
        return str(sum(r[2] == status for r in rows))
    if "highest" in prompt:
        return max(rows, key=lambda r: float(r[4].split()[1]))[0]
    return rows[-1][0]


def text_for(docs, task):
    list_id = re.search(r"[A-Z]{2}-\d{4}\b", task.prompt).group(0)
    return next(t for (_, i), t in docs.items() if i == list_id)


class TaskTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs, cls.tasks = workspace.build()
        cls.pdocs, cls.practice = workspace.build_practice()

    def test_committed_files_match_generator(self):
        for folder, tasks, seed in (("tasks", self.tasks, workspace.SEED),
                                    ("practice", self.practice, workspace.PRACTICE_SEED)):
            self.assertEqual((HINT / folder / "records.json").read_text(encoding="utf-8"),
                             workspace.dump(tasks, seed))

    def test_design_and_no_shared_lists(self):
        self.assertEqual(Counter(t.kind for t in self.tasks), {
            "lookup/first": 18, "lookup/second": 18, "lookup/deep": 18,
            **{f"{q}/{d}": 6 for q in ("count", "max", "last") for d in ("second", "deep")}})
        self.assertEqual(len(self.docs), 90)
        self.assertEqual(len(self.practice), 12)
        self.assertFalse(self.docs.keys() & self.pdocs.keys())

    def test_answers_need_exactly_the_pages_the_design_says(self):
        for task in self.tasks:
            with self.subTest(task.id, kind=task.kind):
                pages = workspace.pages(text_for(self.docs, task))
                upto = [check_answer(task, solve(task.prompt, sum(pages[:n], [])))
                        for n in range(1, len(pages) + 1)]
                self.assertTrue(upto[-1], "reading everything must give the answer")
                first, depth = upto.index(True) + 1, task.kind.split("/")[1]
                if depth == "first":
                    self.assertEqual(first, 1)
                elif depth == "second":
                    self.assertEqual((first, len(pages)), (2, 2))
                else:
                    self.assertGreaterEqual(first, 3)
                self.assertGreater(len(pages), 1)
                if task.kind.startswith("count"):  # stopping early gives a believable count, not 0
                    self.assertGreaterEqual(int(solve(task.prompt, pages[0])), 2)

    def test_prompts_do_not_hint_at_length(self):
        for t in self.tasks + self.practice:
            self.assertNotRegex(t.prompt.lower(), r"page|offset|truncat|line|entire|whole|\ball\b")


class NoteTests(unittest.TestCase):
    def test_only_the_note_differs(self):
        text = "\n".join(f"row {i} " + "x" * 60 for i in range(300))
        got = {n: page_text(text, page_note=n)[0] for n in NOTES}
        body = got["none"]
        self.assertTrue(body.startswith("row 0"))
        end = len(body.split("\n"))
        self.assertEqual(got["flag"], "[truncated]\n" + body)
        self.assertEqual(got["range"], f"[showing lines 1-{end} of 300]\n" + body)
        self.assertEqual(got["full"], f"[showing lines 1-{end} of 300; pass offset={end} for more]\n" + body)
        self.assertEqual(page_text(text)[0], got["full"], "default behaviour is unchanged")

    def test_last_page_is_not_called_truncated(self):
        text = "\n".join("x" * 70 for _ in range(300))
        self.assertNotIn("truncated", page_text(text, 250, page_note="flag")[0])

    def test_real_server_through_real_proxy(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        docs, tasks = workspace.build()
        task = next(t for t in tasks if t.kind == "lookup/second")
        (tool, list_id), text = next((k, v) for k, v in docs.items() if k[1] in task.prompt)

        async def visit(condition):
            srv = mcp_config("records", condition, {})["mcpServers"]["srv"]
            async with stdio_client(StdioServerParameters(command=srv["command"], args=srv["args"])) as (r, w):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    listed = await s.list_tools()
                    one = await s.call_tool(tool, {"list_id": list_id})
                    n = len(workspace.pages(text)[0])
                    two = await s.call_tool(tool, {"list_id": list_id, "offset": n})
                    bad = await s.call_tool(tool, {"list_id": "nope"})
                    self.assertTrue(bad.is_error)
                    return [t.model_dump(mode="json") for t in listed.tools], one.content[0].text, two.content[0].text

        seen = {}
        for n in NOTES:  # one at a time
            self.assertIn("--plain-paging-docs", CONDITIONS[f"note_{n}"])
            seen[n] = asyncio.run(visit(f"note_{n}"))
        tools = seen["none"][0]
        self.assertEqual(len(tools), 6)
        self.assertNotRegex(json.dumps(tools).lower(), r"truncat|\bcut\b|page|\bmore\b|long")
        for n in NOTES:
            self.assertEqual(seen[n][0], tools, "tool definitions must be identical")
            for part, page in ((1, 0), (2, 1)):
                body = seen[n][part].split("\n")
                if body[0].startswith("["):
                    body = body[1:]
                self.assertEqual(body, workspace.pages(text)[page])
        self.assertFalse(seen["none"][1].startswith("["))


if __name__ == "__main__":
    unittest.main()
