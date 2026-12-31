"""Tests for the night-shift rules. Run: python .night/test_night.py"""

import itertools
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import night as N  # noqa: E402

CFG = {**N.load_config(), "trusted": ["owner"]}


class FakeGitHub:
    """Comments only, with increasing IDs like the real thing."""

    def __init__(self):
        self.ids, self.threads, self.lock = itertools.count(9001), {}, threading.Lock()

    def comments(self, n):
        with self.lock:
            return [dict(c) for c in self.threads.get(n, [])]

    def comment(self, n, body, user="owner"):
        with self.lock:
            c = {"id": next(self.ids), "body": body, "user": {"login": user}}
            self.threads.setdefault(n, []).append(c)
            return dict(c)

    def edit_comment(self, cid, body):
        with self.lock:
            for t in self.threads.values():
                for c in t:
                    if c["id"] == cid:
                        c["body"] = body


def agent(gh, name, night="2026-12-31"):
    a = N.Night(CFG, gh, state_path=os.path.join(tempfile.mkdtemp(), "s.json"))
    a.run, a.night, a.settle = name, night, 0
    return a


class ClaimTests(unittest.TestCase):
    def test_exactly_one_of_many_racing_agents_wins(self):
        for _ in range(30):
            gh, start, won = FakeGitHub(), threading.Barrier(6), []

            def race(a):
                start.wait()
                if a.claim(42, "issue"):
                    won.append(a)

            ts = [threading.Thread(target=race, args=(agent(gh, f"r{i}"),)) for i in range(6)]
            [t.start() for t in ts]
            [t.join() for t in ts]
            self.assertEqual(len(won), 1)
            won[0].hold()

    def test_stranger_claims_are_ignored(self):
        gh = FakeGitHub()
        gh.comment(42, N.event_body({"event": "claim", "run": "evil", "night": "2026-12-31"}, "mine"), "stranger")
        self.assertTrue(agent(gh, "a").claim(42, "issue"))

    def test_quoted_event_inside_a_comment_is_ignored(self):
        gh = FakeGitHub()
        gh.comment(42, "look: " + N.event_body({"event": "claim", "run": "x", "night": "2026-12-31"}, ""))
        self.assertTrue(agent(gh, "a").claim(42, "issue"))

    def test_handoff_frees_the_issue_but_a_live_claim_does_not(self):
        gh = FakeGitHub()
        a, b = agent(gh, "a"), agent(gh, "b")
        self.assertTrue(a.claim(42, "issue"))
        self.assertFalse(b.claim(42, "issue"))
        a.post(42, "handoff", "note")
        self.assertTrue(b.claim(42, "issue"))
        with self.assertRaises(N.Stop):
            a.hold()

    def test_crashed_claim_expires_when_the_next_night_starts(self):
        gh = FakeGitHub()
        old = agent(gh, "a", "2026-12-30")
        self.assertTrue(old.claim(42, "issue"))
        self.assertTrue(agent(gh, "b").claim(42, "issue"))

    def test_second_failed_run_goes_to_the_owner(self):
        gh = FakeGitHub()
        gh.set_label = mock.Mock()
        for name, label in (("a", N.READY), ("b", N.HUMAN)):
            x = agent(gh, name)
            x.post(42, "handoff", "note")
            x.escalate(42)
            self.assertEqual(gh.set_label.call_args.args[1], label)


class ReproTests(unittest.TestCase):
    def test_only_exit_42_twice_counts(self):
        self.assertEqual(N.run_repro("import sys; sys.exit(42)")[0], "bug")
        self.assertEqual(N.run_repro("pass")[0], "fixed")
        self.assertEqual(N.run_repro("raise ValueError('x')")[0], "invalid")

    def test_flaky_repro_is_invalid(self):
        flag = os.path.join(tempfile.mkdtemp(), "f").replace("\\", "/")
        code = f"import os,sys\nif os.path.exists('{flag}'): sys.exit(0)\nopen('{flag}','w').close(); sys.exit(42)"
        self.assertEqual(N.run_repro(code)[0], "invalid")

    def test_tokens_and_home_never_reach_a_comment(self):
        text = N.scrub(f"{os.path.expanduser('~')}/x ghp_{'a' * 30}")
        self.assertNotIn(os.path.expanduser("~"), text)
        self.assertNotIn("ghp_", text)


class TryTests(unittest.TestCase):
    def test_a_fourth_try_is_refused(self):
        gh = FakeGitHub()
        gh.call = mock.Mock(return_value={"body": ""})
        a = agent(gh, "a")
        a.claim(42, "issue")
        a.state["kind"] = "build"
        a.show_alerts = lambda: None
        a.verify = lambda *x: ["still broken"]
        with mock.patch.object(N, "git", return_value="abc"), mock.patch.object(N, "need_clean"), \
                mock.patch("builtins.print"):
            for _ in range(CFG["max_tries"]):
                a.attempt("n")
            with self.assertRaisesRegex(N.Stop, "tries are used"):
                a.attempt("n")
        self.assertEqual(a.hold(), 42)  # editing the claim comment keeps its ID


if __name__ == "__main__":
    unittest.main()
