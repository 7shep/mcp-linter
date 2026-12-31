"""Check a pull request against CONTRIBUTING.md: assigned issue first, then proof it was run.

Runs on a timer from the default branch in pr-gate.yml, over every open pull request. It only reads the pull request's text through
the API and never checks out its code. Standard library plus the `gh` command.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

MARK = "<!-- pr-gate -->"
INSIDERS = {"OWNER", "MEMBER", "COLLABORATOR"}
CONFIG = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                      ".night", "config.json")
_FIXES = re.compile(r"\b(?:fix(?:e[sd])?|close[sd]?|resolve[sd]?):?\s+#(\d+)\b", re.I)


def visible(body: str | None) -> str:
    """The description without HTML comments, so the template's own hints never count."""
    return re.sub(r"<!--.*?(?:-->|\Z)", "", (body or "").replace("\r\n", "\n"), flags=re.S)


def linked_issues(body: str | None) -> list[int]:
    return list(dict.fromkeys(int(n) for n in _FIXES.findall(visible(body))))


def section(text: str, title: str) -> str:
    m = re.search(rf"^##[ \t]+{re.escape(title)}[ \t]*\n(.*?)(?=^##[ \t]|\Z)", text, re.M | re.S | re.I)
    return m.group(1).strip() if m else ""


def test_output_regex() -> str:
    """What the end of a real test run looks like in this project."""
    with open(CONFIG, encoding="utf-8") as fh:
        return json.load(fh)["test_output_regex"]


def missing_proof(body: str | None) -> list[str]:
    text, missing = visible(body), []
    shown = section(text, "Before and after")
    if len(shown) < 40 and not re.search(r"!\[[^\]]*\]\(\S+\)|<img\s", shown):
        missing.append("**Before and after**: what you ran and what it printed, or a screenshot.")
    if not re.search(test_output_regex(), section(text, "Test output"), re.M):
        missing.append("**Test output**: the end of the full test run, including the line that says how many tests ran.")
    if not re.search(r"^\s*[-*] \[x\]", section(text, "Confirmation"), re.M | re.I):
        missing.append("**Confirmation**: tick the box once it is true.")
    return missing


def is_assigned(author: str, issues: list[dict]) -> bool:
    """True if one of the linked issues is open and assigned to the author."""
    return any("pull_request" not in i and i["state"] == "open"
               and author.lower() in {a["login"].lower() for a in i["assignees"]} for i in issues)


def api(method: str, path: str, data: dict | None = None):
    cmd = ["gh", "api", "-X", method, f"repos/{os.environ['GITHUB_REPOSITORY']}/{path}"]
    r = subprocess.run(cmd + (["--input", "-"] if data else []), input=json.dumps(data) if data else None,
                       capture_output=True, text=True)
    if r.returncode:
        if method == "GET" and "HTTP 404" in r.stderr:
            return None
        raise RuntimeError(f"{method} {path}: {r.stderr.strip()}")
    return json.loads(r.stdout) if r.stdout.strip() else None


def say(n: int, text: str) -> None:
    """Keep one comment up to date instead of adding a new one on every edit."""
    body = f"{MARK}\n{text}"
    for c in api("GET", f"issues/{n}/comments?per_page=100"):
        if c["user"]["login"] == "github-actions[bot]" and c["body"].startswith(MARK):
            if c["body"] != body:
                api("PATCH", f"issues/comments/{c['id']}", {"body": body})
            return
    api("POST", f"issues/{n}/comments", {"body": body})


def main(n: int) -> int:
    pr = api("GET", f"pulls/{n}")  # read it now: the event may be out of date
    author = pr["user"]["login"]
    if pr["state"] != "open" or pr["author_association"] in INSIDERS or author == "dependabot[bot]":
        print("Nothing to check.")
        return 0
    guide = f"[CONTRIBUTING.md]({pr['base']['repo']['html_url']}/blob/{pr['base']['repo']['default_branch']}/CONTRIBUTING.md)"
    issues = [i for i in (api("GET", f"issues/{k}") for k in linked_issues(pr["body"])[:5]) if i]
    if not is_assigned(author, issues):
        say(n, f"Thanks for the interest. This was closed automatically, because pull requests are only accepted "
               f"from people who were assigned the issue first.\n\nTo work on something, comment on the issue and "
               f"ask to be assigned. Once you are, open a new pull request with `Fixes #` and the issue's number "
               f"in the description. See {guide}.")
        api("PATCH", f"pulls/{n}", {"state": "closed"})
        print("::error::Closed: the author is not assigned to a linked open issue.")
        return 1
    missing = missing_proof(pr["body"])
    if missing:
        say(n, "Thanks. Before this can be reviewed, please add to the description:\n\n"
               + "\n".join(f"- {m}" for m in missing)
               + f"\n\nEdit the description, and it is checked again within about 15 minutes. See {guide}.")
        print("::error::The description is missing proof that this was run.")
        return 1
    if any(c["body"].startswith(MARK) for c in api("GET", f"issues/{n}/comments?per_page=100")):
        say(n, "Everything needed is here. A maintainer will take a look.")
    print("Assigned, with proof.")
    return 0


def sweep() -> int:
    """Check every open pull request. One that can't be checked doesn't stop the rest."""
    broken = 0
    for pr in api("GET", "pulls?state=open&per_page=100"):
        print(f"#{pr['number']}")
        try:
            main(pr["number"])
        except RuntimeError as exc:
            print(f"::error::{exc}")
            broken = 1
    return broken


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1])) if len(sys.argv) > 1 else sweep())
