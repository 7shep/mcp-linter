# Note study: results

Run on 2026-12-31. The question, tasks, test and analysis were fixed in [PLAN.md](PLAN.md) before the first run. All 720 runs finished, and none were dropped or repeated.

**Agents keep reading when you tell them there's more, and one word is enough.** With no note on a cut-off result, Claude Haiku 5.5 got 60% of the late tasks right. With `[truncated]`, it got 99%.

## Main test

On the 72 tasks whose answer isn't on page 1, B minus A is **+38.9 points (95% CI +29.2 to +47.9)**. The whole interval is above zero, so the claim holds.

| | First line of a cut result | Correct | Read past page 1 | Mean tokens | Mean turns |
|---|---|---|---|---|---|
| A | *(no note)* | 86/144 (60%) | 96/144 (67%) | 45,832 | 3.9 |
| B | `[truncated]` | 142/144 (99%) | 144/144 | 73,684 | 6.6 |
| C | `[showing lines 1-112 of 600]` | 144/144 (100%) | 144/144 | 33,505 | 3.8 |
| D | same, plus `pass offset=112 for more` | 144/144 (100%) | 144/144 | 33,149 | 4.2 |

## Planned secondary results

- **C minus B:** +1.4 points (95% CI +0.0 to +3.5). **D minus C:** 0.0 points. C and D got everything right, so these tasks were too easy to separate them. This doesn't show that they are equal.
- **The note matters most when page 1 looks complete.**

  | Late tasks | A correct | B correct | B minus A |
  |---|---|---|---|
  | Count, highest, last: page 1 gives a believable wrong answer | 21/72 (29%) | 70/72 (97%) | +68.1 points (95% CI +55.6 to +79.2) |
  | Lookups: the record is visibly missing | 65/72 (90%) | 72/72 (100%) | +9.7 points (95% CI +2.8 to +18.1) |

- **Controls (answer on page 1):** every version got 36/36. Agents read on without needing to in 0 (A), 1 (B), 11 (C) and 7 (D) of 36 runs, so the more detailed notes cost some extra reading.

## Noticed afterwards

These were not planned tests.

- **The line count saved tokens.** On late tasks, B used about 40,000 more tokens per run than C (95% CI +30,000 to +51,000). Agents that knew the length made about half as many calls (2.8 against 5.6 per run), and when they set a page size it was larger (median 170 lines against 50).
- **Most failures without a note never looked further.** 48 of A's 58 wrong runs made a single call. Some then said they had the full list. One wrote: "The list returned no truncation notice, so this should be the final line of the list."

## Predictions

Alex guessed a large jump from A to B (around 30 points), then 3 to 5 points from B to C. It was 39 and 1.4.

## Limits

One small model. Made-up lists from a purpose-built server with no search or filter. Short questions with exact answers, and no other tools for the agent to use. Real agents with a shell may behave differently, and that follow-up isn't built.

Every version offered `offset` and `limit` and described them in the tool definition. A server without them can't expect the same result.

## Reproduce

[`results/study.jsonl`](results/study.jsonl) has every run, and `results/study-version.txt` the Claude Code version and commit. To recompute every number under "Main test" and "Planned secondary results":

    python eval/hint/analyze.py eval/hint/results/study.jsonl
