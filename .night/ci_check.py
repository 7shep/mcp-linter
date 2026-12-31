"""Runs inside the Night check workflow, on the code checked out in the current folder.

  ci_check.py test old|new   the reviewer's test: must fail on old code, pass on new
  ci_check.py repro          the issue's repro must report the bug as fixed
  ci_check.py suite          write the names of failing tests to $GITHUB_OUTPUT
  ci_check.py compare        fail if $NEW has failures that $OLD does not
"""

import json
import os
import sys
import types

import night as N

HERE = os.path.dirname(os.path.abspath(__file__))


def fail(title: str, text: str) -> int:
    text = text[-3000:].replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::error::{title}%0A{text}")
    return 1


def read(name: str) -> str:
    with open(os.path.join(HERE, "check", name), encoding="utf-8") as fh:
        return fh.read()


def main(cmd: str, which: str = "") -> int:
    N.ROOT = os.getcwd()
    if cmd == "test":
        good, out = N.run_check_test(read("test_night_check.py"), want_fail=which == "old")
        print(out)
        return 0 if good else fail(f"The review's test did not {'fail' if which == 'old' else 'pass'} "
                                   f"on the {which} code.", out)
    if cmd == "repro":
        code = read("repro.py")
        if not code.strip():
            print("The issue has no repro.")
            return 0
        verdict, out = N.run_repro(code)
        print(out)
        return 0 if verdict == "fixed" else fail(f"The issue's repro says: {verdict}.", out)
    if cmd == "suite":
        failing, out = N.Night.tests(types.SimpleNamespace(cfg=N.load_config()))
        print(out)
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
            fh.write(f"failing={json.dumps(sorted(failing))}\n")
        return 0
    if cmd == "compare":
        if not os.environ["OLD"] or not os.environ["NEW"]:
            return fail("The full suite did not finish.", "")
        new = set(json.loads(os.environ["NEW"])) - set(json.loads(os.environ["OLD"]))
        return fail("Tests that only fail with this change:", "\n".join(sorted(new))) if new else 0
    return 2


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
