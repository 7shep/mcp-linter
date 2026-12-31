# Contributing

Bug reports and fixes are welcome. Two rules apply to every pull request, and a GitHub Action checks both.

## 1. Get assigned first

Pull requests are only accepted from people who were assigned the issue **before** opening one.

1. Find an open issue, or open one that shows the problem and how to reproduce it.
2. Comment on it: say you'd like to work on it and how you plan to fix it.
3. Wait until a maintainer assigns you. Then open your pull request, with `Fixes #123` in the description.

A pull request without an assigned issue is closed automatically. That isn't a judgement of your code. Get assigned, then open a new one.

## 2. Show that you ran it

Fill in the pull request template with real output from your own machine:

- **Before and after:** what you ran, what it printed without your change, and what it prints with it. A screenshot is fine.
- **Test output:** the end of the full test run, including the `Ran ... tests` line.
- **Confirmation:** tick the box yourself, once it is true.

If something is missing, the check fails and a comment says what to add. Edit the description and it runs again.

AI tools are fine. You are still responsible for the change: run it, understand it, and answer questions about it. Pull requests opened in bulk without that are closed.

## Setup

You need Python 3.10 or newer.

```bash
python -m venv .venv
.venv/bin/pip install -e .                # Windows: .venv\Scripts\pip install -e .
.venv/bin/python -m unittest discover -s tests
```

## What a good pull request looks like

- It fixes one issue, with the smallest change that does it.
- It adds a test that fails without your fix and passes with it.
- It leaves unrelated code, `benchmark/`, `eval/`, `survey/` and `RESULTS.md` alone.

`CLAUDE.md` describes the architecture.
