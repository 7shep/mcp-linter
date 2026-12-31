"""Tests for the night-shift rules. Run: python .night/test_night.py"""

import itertools
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import night as N  # noqa: E402

CFG = {**N.load_config(), "trusted": ["owner"], "repro_must_mention": "your_project",
       "review_bots": ["chatgpt-codex-connector[bot]"]}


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
        gh.call = mock.Mock(return_value={"body": "", "labels": []})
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


RED = "import unittest\nclass T(unittest.TestCase):\n    def test_a(self): self.assertTrue({})\n"


class CheckTestTests(unittest.TestCase):
    def test_must_really_fail_on_old_code_and_really_pass_on_new(self):
        self.assertTrue(N.run_check_test(RED.format("False"), want_fail=True)[0])
        self.assertFalse(N.run_check_test(RED.format("True"), want_fail=True)[0])
        self.assertTrue(N.run_check_test(RED.format("True"), want_fail=False)[0])
        self.assertFalse(N.run_check_test(RED.format("False"), want_fail=False)[0])

    def test_a_broken_import_or_an_empty_file_is_not_a_failing_test(self):
        for code in ("import no_such_module_x", "x = 1"):
            for want_fail in (True, False):
                self.assertFalse(N.run_check_test(code, want_fail)[0], code)


class OldCodeTests(unittest.TestCase):
    """A branch's tests have to fail once its code change is taken away."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        patch = mock.patch.object(N, "ROOT", self.dir)
        patch.start()
        self.addCleanup(patch.stop)
        N.git("init", "-q", "-b", "nightly")
        N.git("config", "user.name", "t")
        N.git("config", "user.email", "t@localhost")
        self.commit({".gitignore": "__pycache__/\n", "code.py": "x = 1\n", "tests/test_a.py": self.checks("code.x > 0")})
        N.git("branch", "base")

    def checks(self, what):
        return ("import os, sys, unittest\nsys.path.insert(0, os.getcwd())\nimport code_ as code\n"
                f"class T(unittest.TestCase):\n    def test_a(self): self.assertTrue({what})\n")

    def commit(self, files):
        for name, text in files.items():
            path = os.path.join(self.dir, name.replace("code.py", "code_.py"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
        N.git("add", ".")
        N.git("commit", "-q", "-m", "c")
        return N.git("rev-parse", "HEAD")

    def problems(self, files):
        head = self.commit(files)
        a = agent(FakeGitHub(), "a")
        a.nightly = "base"
        got = a.verify(head, [])
        self.assertEqual(N.git("rev-parse", "HEAD"), head)
        self.assertEqual(N.git("status", "--porcelain", "--", "code_.py", "new.py", "tests/*.py"), "")
        return got

    def test_a_test_that_needs_the_fix_passes(self):
        self.assertEqual(self.problems({"code.py": "x = 2\n", "new.py": "", "tests/test_b.py":
                                        self.checks("code.x == 2")}), [])

    def test_a_test_that_passes_without_the_fix_is_refused(self):
        got = self.problems({"code.py": "x = 2\n", "tests/test_b.py": self.checks("code.x")})
        self.assertIn("also pass on the old code", got[0])


class StableCopyTests(unittest.TestCase):
    def test_the_copy_in_git_finds_the_repo_and_survives_a_checkout_without_night(self):
        root = os.path.realpath(tempfile.mkdtemp())
        with mock.patch.object(N, "ROOT", root), mock.patch("builtins.print"):
            N.git("init", "-q")
            with mock.patch.object(N, "git", side_effect=lambda *a: open(
                    os.path.join(N.HERE, a[1].split("/")[-1]), encoding="utf-8").read()):
                agent(FakeGitHub(), "a").install()
        out = subprocess.run([sys.executable, "-c", "import night; print(night.ROOT); night.load_config()"],
                             cwd=os.path.join(root, ".git", "night"), capture_output=True, text=True)
        self.assertEqual(out.stdout.strip(), root, out.stderr)


class OutsideTests(unittest.TestCase):
    def setUp(self):
        self.gh = FakeGitHub()
        self.pr = {"number": 7, "draft": False, "state": "open", "labels": [], "title": "t", "body": "Fixes #5",
                   "user": {"login": "stranger"}, "base": {"ref": "main"}, "head": {"sha": "s1"}}
        self.gh.pages = lambda path: [self.pr]
        self.assigned = [{"login": "stranger"}]
        self.gh.call = lambda m, path, *a: self.pr if path.startswith("pulls") else {
            "state": "open", "assignees": self.assigned}

    def pick(self, name="a", begun=()):
        a = agent(self.gh, name)
        a.alert_events, a.start_outside = list(begun), mock.Mock()
        return a, a.next_outside(set())

    def test_one_agent_reviews_a_strangers_pr(self):
        self.assertTrue(self.pick("a")[1])
        b, got = self.pick("b")
        self.assertFalse(got)
        self.assertEqual(b.covered, {5})  # nobody also builds the issue it fixes

    def test_a_pr_for_a_closed_issue_gets_a_label_not_an_agent(self):
        self.gh.call = lambda *a: {"state": "closed"}
        self.gh.set_label = mock.Mock()
        self.assertFalse(self.pick()[1])
        self.gh.set_label.assert_called_once_with(7, N.LATE)
        self.assertEqual(self.gh.comments(7), [])

    def test_no_review_unless_the_author_was_assigned_the_issue(self):
        self.assigned = [{"login": "someone-else"}]
        self.assertFalse(self.pick()[1])
        self.assigned, self.pr["body"] = [{"login": "stranger"}], "no issue"
        self.assertFalse(self.pick()[1])

    def test_reviewed_once_per_commit(self):
        a, _ = self.pick("a")
        a.post(7, "verdict", "", sha="s1", ok=False)
        a.post(7, "done", "")
        b, got = self.pick("b")
        self.assertFalse(got)
        self.assertEqual(b.covered, set())  # a rejected one does not block the issue
        self.pr["head"] = {"sha": "s2"}
        self.assertTrue(self.pick("c")[1])

    def test_a_stranger_cannot_forge_a_verdict(self):
        self.gh.comment(7, N.event_body({"event": "verdict", "sha": "s1", "ok": True, "run": "x"}, ""), "stranger")
        self.assertTrue(self.pick()[1])

    def test_the_owners_prs_are_left_alone_and_limits_hold(self):
        many = [{"event": "outside", "night": "2026-12-31", "pr": 100 + i} for i in range(8)]
        self.assertFalse(self.pick(begun=many)[1])
        self.pr["user"] = {"login": "owner"}
        self.assertFalse(self.pick()[1])

    def test_no_ok_without_a_passing_check(self):
        a, _ = self.pick()
        a.state.update(kind="outside", pr_head="s1", base="b")
        a.show_alerts = lambda: None
        with mock.patch.object(N, "git", return_value="src/x.py"), self.assertRaisesRegex(N.Stop, "proof"):
            a.verdict(True, "fine")
        a.state["check_ok"] = True
        with mock.patch.object(N, "git", return_value=".github/x.yml"), self.assertRaisesRegex(N.Stop, "protected"):
            a.verdict(True, "fine")


class QueueTests(unittest.TestCase):
    """Work while there is work. Scout only when asked to, and only on an empty queue."""

    def setUp(self):
        self.gh, self.issues, self.claims = FakeGitHub(), [], 0
        self.gh.pages = self.pages
        self.gh.call = lambda m, path, *a: [] if path.startswith("pulls") else self.issues[0]
        self.out = []
        for p in (mock.patch.object(N, "git", return_value=""), mock.patch.object(N, "need_clean"),
                  mock.patch("builtins.print", lambda *a, **k: self.out.append(" ".join(map(str, a))))):
            p.start()
            self.addCleanup(p.stop)

    def pages(self, path):
        if path.startswith("issues/comments"):
            return [{"id": i, "user": {"login": "owner"}, "body": N.event_body(
                {"event": "claim", "run": "x", "night": "2026-12-31"}, "")} for i in range(self.claims)]
        return self.issues if path.startswith("issues?") else []

    def add_issue(self):
        self.issues.append({"number": 5, "title": "t", "body": "", "state": "open", "assignees": [],
                            "user": {"login": "owner"}, "labels": [{"name": N.READY}]})

    def worker(self, name="a"):
        a = agent(self.gh, name)
        a.alerts_number, a.alert_events, a.show_alerts, a.install = 16, [], lambda: None, lambda: None
        a.confirm = lambda issue: True
        return a

    def said(self, text):
        return any(text in line for line in self.out)

    def test_a_worker_ends_on_an_empty_queue_and_a_scout_scouts_once(self):
        self.worker().next()
        self.assertTrue(self.said("NOTHING TO DO"))
        self.assertFalse(self.said("SCOUT"))
        scout = self.worker("s")
        scout.next(scout=True)
        self.assertTrue(self.said("SCOUT"))
        self.out.clear()
        scout.next()
        self.assertTrue(self.said("NOTHING TO DO"))

    def test_a_scout_works_first_and_never_scouts_while_an_issue_waits(self):
        self.add_issue()
        self.worker("a").next(scout=True)
        self.assertTrue(self.said("BUILD #5"))
        self.worker("b").next(scout=True)  # claimed by a, so still in the queue
        self.assertFalse(self.said("SCOUT"))

    def ask(self, *labels, body="Make it blue"):
        self.add_issue()
        self.issues[-1]["labels"] += [{"name": x} for x in (N.REQUEST, *labels)]
        self.issues[-1]["body"] = body

    def real_worker(self):
        a = self.worker()
        del a.confirm
        return a

    def test_a_feature_request_is_built_without_a_repro(self):
        self.ask("enhancement")
        self.real_worker().next()
        self.assertTrue(self.said("BUILD #5"))
        self.assertTrue(self.said("Done when"))
        self.assertFalse(self.said("prove"))

    def test_a_reported_bug_has_to_be_proven_before_a_try(self):
        self.ask("bug")
        a = self.real_worker()
        a.next()
        self.assertTrue(self.said("prove --repro"))
        with self.assertRaisesRegex(N.Stop, "Prove the bug first"):
            a.attempt("n")
        path = os.path.join(tempfile.mkdtemp(), "r.py")
        for code, ok in (("pass", False), ("import sys; sys.exit(42)", True)):
            with open(path, "w") as fh:
                fh.write("# your_project\n" + code)
            with mock.patch.object(N, "checked_out"):
                if ok:
                    a.prove(path)
                else:
                    with self.assertRaisesRegex(N.Stop, "NOT REPRODUCED"):
                        a.prove(path)
        self.assertIn("sys.exit(42)", a.proof(5))

    def test_a_reported_bug_nobody_can_reproduce_is_closed(self):
        self.ask("bug")
        a = self.real_worker()
        a.next()
        with mock.patch.object(a, "close_unproven") as close:
            a.not_a_bug("tried x")
        close.assert_called_once_with(5, "tried x")

    def test_a_blocked_request_waits(self):
        self.ask(body="x\nBlocked by: #3")
        self.real_worker().next()
        self.assertTrue(self.said("NOTHING TO DO"))  # the fake answers every issue as open

    def test_peek_claims_nothing(self):
        self.worker().peek()
        self.assertTrue(self.said("NOTHING TO DO"))
        self.add_issue()
        self.worker().peek()
        self.assertTrue(self.said("WORK WAITING (#5)"))
        self.assertEqual(self.gh.comments(5), [])

    def test_the_nightly_limit_stops_new_tasks(self):
        self.add_issue()
        self.claims = CFG["max_tasks_per_night"]
        with self.assertRaisesRegex(N.Stop, "limit is reached"):
            self.worker().next()


class FindingTests(unittest.TestCase):
    BOT = "chatgpt-codex-connector[bot]"

    def setUp(self):
        self.gh = FakeGitHub()
        self.thread = [{"id": 1, "user": {"login": self.BOT}, "body": "x is wrong", "path": "a.py", "line": 3,
                        "html_url": "u"}]
        self.gh.pages = lambda path: list(self.thread)
        self.gh.call = self.call
        self.a = agent(self.gh, "a")
        self.a.claim(7, "review")
        self.a.state.update(kind="review", pr_head="s1", head_ref="b", for_issue=5)
        self.a.show_alerts = lambda: None
        for p in (mock.patch.object(N, "git", return_value="s1"), mock.patch.object(N, "need_clean"),
                  mock.patch.object(N, "checked_out"), mock.patch("builtins.print")):
            p.start()
            self.addCleanup(p.stop)

    def call(self, method, path, data=None):
        if path.endswith("/replies"):
            self.thread.append({"id": 2, "user": {"login": "owner"}, "body": data["body"], "in_reply_to_id": 1})
        return {"body": "", "number": 7, "labels": []}

    def settle(self, code):
        path = os.path.join(tempfile.mkdtemp(), "r.py")
        with open(path, "w") as fh:
            fh.write("# your_project\n" + code)
        self.a.finding(1, path, "why")

    def test_the_script_decides_and_a_real_one_must_be_fixed(self):
        self.settle("import sys; sys.exit(42)")
        self.assertEqual(self.a.findings(7)[0], [])
        self.assertEqual(len([r for r in self.a.pr_repros(7, 5) if r]), 1)
        with self.assertRaisesRegex(N.Stop, "fix it first"):
            self.a.approve("ok")

    def test_one_that_does_not_reproduce_is_ignored(self):
        self.settle("pass")
        self.assertEqual([r for r in self.a.pr_repros(7, 5) if r], [])
        with self.assertRaisesRegex(N.Stop, "nothing to fix"):
            self.a.fix_pr("n", "s")

    NOTE = "The parser dropped the last line, so I kept it."
    NEXT = "Check read_all() in src/a.py with an empty file."

    def last(self):
        return self.gh.comments(7)[-1]["body"]

    def use_git(self, head="s2"):
        N.git.side_effect = lambda *a, **k: {"ls-files": "src/a.py\nREADME.md", "merge-base": "s1"}.get(
            a[0], "base" if a[-1] == self.a.nightly else head)

    def test_a_fix_explains_itself_when_it_is_passed_on(self):
        self.settle("import sys; sys.exit(42)")
        self.use_git()
        self.a.verify = mock.Mock(side_effect=[["new test failures: test_x\nValueError: boom"], []])
        self.a.fix_pr("I tried trimming the input before parsing it.", self.NEXT)
        self.a.fix_pr(self.NOTE, self.NEXT)
        for text in ("Try 1: failed", "trimming the input", "ValueError: boom", self.NOTE, self.NEXT):
            self.assertIn(text, self.last())
        self.assertEqual(N.live_claims(self.a.events(7), self.a.night), [])

    def test_a_vague_note_is_refused_and_the_claim_kept(self):
        self.use_git()
        for why, step in (("It failed.", self.NEXT), (self.NOTE, "Look at the parser more closely next time.")):
            with self.assertRaises(N.Stop):
                self.a.reject(why, step)
        self.assertEqual(self.a.hold(), 7)

    def test_a_stuck_reviewer_can_hand_off_with_its_work(self):
        self.settle("import sys; sys.exit(42)")
        self.use_git()
        self.gh.set_label = mock.Mock()
        self.a.handoff(mock.Mock(did=self.NOTE, worked="Nothing", failed=self.NOTE, next_step=self.NEXT))
        self.assertIn("claude/night-7-a", self.last())
        self.assertIn(self.NEXT, self.last())
        self.assertTrue(self.a.events(7)[-1]["real"])
        self.assertEqual(N.live_claims(self.a.events(7), self.a.night), [])
        self.gh.set_label.assert_not_called()  # one agent giving up doesn't call the owner yet
        with mock.patch("builtins.print") as said:
            agent(self.gh, "b").print_notes(7)
        self.assertIn(self.NEXT, str(said.call_args_list))

    def test_triage_leaves_findings_on_protected_files_to_the_owner(self):
        self.assertEqual(len(self.a.triage_findings(7)), 1)
        self.thread[0]["path"] = ".night/night.py"
        self.assertEqual(self.a.triage_findings(7), [])

    def test_a_crashing_script_settles_nothing_and_blocks_approval(self):
        with self.assertRaisesRegex(N.Stop, "settles nothing"):
            self.settle("raise ValueError")
        with self.assertRaisesRegex(N.Stop, "Cannot approve"):
            self.a.approve("ok")

    def test_waits_for_the_bot_but_not_forever(self):
        now = N.dt.datetime.now(N.dt.timezone.utc)
        new = {"number": 9, "created_at": now.isoformat()}
        old = {"number": 9, "created_at": (now - N.dt.timedelta(hours=1)).isoformat()}
        self.assertTrue(self.a.bot_busy(new))
        self.assertFalse(self.a.bot_busy(old))
        state = '<!-- codex-review-state:v1 {"code_review":{"status":"completed"}} -->'
        self.gh.comment(9, state, "stranger")
        self.assertTrue(self.a.bot_busy(new))
        self.gh.comment(9, state, self.BOT)
        self.assertFalse(self.a.bot_busy(new))


if __name__ == "__main__":
    unittest.main()
