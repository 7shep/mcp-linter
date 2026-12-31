"""Every analysis listed in PLAN.md, from the raw runs. No model calls.

    python eval/hint/analyze.py eval/hint/results/study.jsonl
"""

import json
import statistics
import sys

from mcp_lint.eval import load_results, paired_diff, valid_rows
from pathlib import Path

NOTES = {"note_none": "A none", "note_flag": "B flag", "note_range": "C range", "note_full": "D full"}


def went_on(row: dict) -> bool:
    """Did the run ask for lines past the first page? A larger explicit limit also reaches them."""
    for call in row["tool_calls"]:
        try:
            args = json.loads(call["args"])
        except ValueError:
            raise SystemExit(f"cut-off arguments in {row['task']}: {call['args']}")
        if int(args.get("offset") or 0) > 0 or int(args.get("limit") or 0) > 112:
            return True
    return False


def diff(rows: list, a: str, b: str, metric: str = "success") -> str:
    d = paired_diff(rows, metric, a, b)
    return f"{100 * d['mean']:+.1f} points (95% CI {100 * d['ci_low']:+.1f} to {100 * d['ci_high']:+.1f}, {d['tasks']} tasks)"


def table(rows: list, title: str) -> None:
    print(f"\n{title}\n\n| Note | Correct | Read past page 1 | Mean tokens | Mean turns |\n|---|---|---|---|---|")
    for cond, name in NOTES.items():
        g = [r for r in rows if r["condition"] == cond]
        ok, on = sum(r["success"] for r in g), sum(r["went_on"] for r in g)
        print(f"| {name} | {ok}/{len(g)} ({ok / len(g):.0%}) | {on}/{len(g)} ({on / len(g):.0%}) | "
              f"{statistics.fmean(r['total_tokens'] for r in g):,.0f} | {statistics.fmean(r['turns'] for r in g):.1f} |")


def main(path: str) -> None:
    rows = valid_rows(load_results(Path(path)))
    if len(rows) != 720:
        raise SystemExit(f"expected 720 runs, found {len(rows)}")
    for r in rows:
        r["went_on"] = went_on(r)
    late = [r for r in rows if not r["kind"].endswith("/first")]
    lookups = [r for r in late if r["kind"].startswith("lookup")]
    others = [r for r in late if not r["kind"].startswith("lookup")]
    table(late, "Late tasks (72)")
    print("\nMAIN TEST, B minus A on late tasks:", diff(late, "note_none", "note_flag"))
    print("C minus B:", diff(late, "note_flag", "note_range"))
    print("D minus C:", diff(late, "note_range", "note_full"))
    table(lookups, "Late lookups (36)")
    print("\nB minus A:", diff(lookups, "note_none", "note_flag"))
    table(others, "Count, highest and last (36)")
    print("\nB minus A:", diff(others, "note_none", "note_flag"))
    table([r for r in rows if r["kind"].endswith("/first")], "Controls: answer on page 1 (18)")


if __name__ == "__main__":
    main(sys.argv[1])
