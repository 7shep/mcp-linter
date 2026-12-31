# Note study: plan

Written 2026-12-22, before any runs. **Draft until the first study run**; after that, changes go
in a dated "Changes" section at the bottom, never over the text above it. Pilot runs use separate
practice tasks and are not study data.

## Question and claim

When a tool result is cut short, what does the agent need to be told to keep reading?

**Claim:** agents keep reading when you tell them there's more.

## Versions

Every version cuts results at the same line, offers the same `offset`/`limit` parameters, and
serves identical tool definitions, which never mention cutting. Only the note differs.

| | Condition | First line of a cut result |
|---|---|---|
| A | `note_none` | *(no note)* |
| B | `note_flag` | `[truncated]` |
| C | `note_range` | `[showing lines 1-112 of 600]` |
| D | `note_full` | `[showing lines 1-112 of 600; pass offset=112 for more]` |

On the last page A and B have no note, C gives the range, and D gives the range plus
"end of response". So D differs from C there too, by that phrase.

## Tasks

90 new tasks (`tasks/records.json`), 15 for each of six kinds of record. Each has its own list,
so no data is shared. The old 45 tasks are not used.

| Question | Answer on page 1 | Needs page 2 | Needs page 3 or later |
|---|---|---|---|
| Lookup: a field of a named record | 18 | 18 | 18 |
| Count records with a rare status | | 6 | 6 |
| Record with the highest number | | 6 | 6 |
| Last record listed | | 6 | 6 |

- **72 late tasks** can't be answered correctly from page 1. **18 controls** can, and show whether
  a note makes agents read on for nothing.
- In a late **lookup**, the record is visibly missing from page 1, which is itself a clue. In
  **count, highest and last** questions, page 1 gives a believable wrong answer.
- No task asks for a line number, which an agent could jump to without any note.
- `tests/test_hint_study.py` checks all of this with a script that reads the text page by page.

## Runs

Claude Haiku 5.5 (`claude-haiku-5-5`), only the MCP server's tools, 25 turns at most.
90 tasks x 4 versions x 2 repeats = **720 runs**, all on one machine and one Claude Code version.

Runs go through `claude-study.sh`, which turns off `CLAUDE.md` and memory files. Added 2026-12-31,
before the first study run: a check on practice tasks showed that the agent could read the
owner's personal instructions, about 470 extra tokens per step. The pilot (2026-12-22) ran without
this, on Claude Code 2.1.355, and carried more fixed text than study runs do. That text was the
same for all four versions, and the pilot is not study data.

## Analysis

**Main test:** share of correct answers on the 72 late tasks, B minus A, with a bootstrap 95%
interval over tasks (`paired_diff` in `src/mcp_lint/eval.py`). The claim holds if the whole
interval is above zero, and fails if it isn't.

**Secondary, reported whatever they show:**
1. C minus B and D minus C, same measure.
2. Share of late runs that asked for lines beyond the first page.
3. B minus A for lookups, and for count/highest/last questions, separately.
4. Controls: correct answers, and how often the agent read past page 1.
5. Tokens and turns per run.

**What this can't show:** that B, C and D are *equal*. In a rough simulation with 72 tasks and
2 repeats, a true 5-point gap (80% to 85%) was detected about 18% of the time, 10 points about
51%, and 15 points about 86%. No detected gap gets reported with its interval, not as "the same".

**Failures:** timeouts and running out of turns count as wrong. Runs stopped by a usage limit, or
where the proxy never started, are rerun (the runner does this). No other run is dropped. No
runs are added after looking at the results.

## Predictions

- **Alex:** A to B, a large jump (first guess: around 30%). B to C, small, "maybe 3-5%". C to D,
  "slightly more".
- **Claude (assistant):** A to B, big. C to D, small.

## Publishing

The write-up goes on GitHub if the main test holds, and then reports every result above,
including any C/D tie. If A and B tie, it isn't written up as a paper.

## Limits known now

One small model. Synthetic lists from a purpose-built server, which has no search or filter.
Short questions with exact answers. Results say nothing about agents that have other tools: a
smaller follow-up with all tools on (about 120 runs) is planned but **not built**. It needs the
data and this repository, which holds the answers, kept out of the agent's reach.

## Commands

    # pilot: 12 practice tasks x 4 versions = 48 runs
    mcp-lint eval --run --tasks eval/hint/practice --servers records --split dev --runs 1 \
      --conditions note_none,note_flag,note_range,note_full --model claude-haiku-5-5 \
      --results eval/hint/results/pilot.jsonl

    # study: 720 runs; run the same command again to resume after a usage limit
    mcp-lint eval --run --tasks eval/hint/tasks --servers records --split test --runs 2 \
      --conditions note_none,note_flag,note_range,note_full --model claude-haiku-5-5 \
      --workers 3 --claude eval/hint/claude-study.sh --results eval/hint/results/study.jsonl
