# Setup facts

Settings that are not computed by `facts.py`, and where each one is recorded.

| Fact | Source |
|---|---|
| Claude Code 2.1.318, headless, `--max-turns 25`, no built-in tools, one MCP server per run, read-only tools allowed | `eval/REPORT.md`, Setup |
| Model reported by every run: claude-haiku-5-5 (Haiku 5.5) | `eval/results/results.jsonl` |
| Servers: markitdown-mcp 0.0.1a7, server-filesystem 2.1.0, mcp-server-git 2026.10.28 | `eval/REPORT.md`, `src/mcp_lint/eval.py` |
| Page size about 2,000 tokens, estimated at 4 characters per token; an explicit limit is capped at 5 pages | `src/mcp_lint/proxy.py` |
| Hint text: `[showing lines 1-112 of 8000; pass offset=112 for more]` | `eval/REPORT.md`, `src/mcp_lint/proxy.py` |
| Replaced descriptions: 1 tool in server-filesystem, 1 in markitdown-mcp, 11 in mcp-server-git (each was under 15 words) | `eval/REPORT.md`, `eval/fixes/` |
| Data: log of 8,000 lines (about 142,000 tokens), CSV of 3,000 rows, HTML of 400 sections, folder of 300 files, git repo of 900 commits | `eval/REPORT.md`, Tasks |
| 45 tasks, 15 per server; seeded split into 10 development and 5 held-out per server | `eval/REPORT.md`, Tasks |
| 3 runs per task for baseline and fixed, 1 for descriptions only | `eval/results/results.jsonl` |
| 19 excluded runs were duplicates and 5 hit a syntax error from a live edit; up to 6 more were never recorded | `eval/REPORT.md`, Runs |
| The error-flagging fix never fired | `eval/REPORT.md`; `proxy.error_flagged` in the raw runs |
| git-06, run 3: asked for max_count 500 of 900 commits, paged to "end of response", then answered that the ticket was not there | `eval/results/results.jsonl` |
