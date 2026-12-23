# What the cited sources say

- **petrova2026agents** (arXiv 2608.26130), full text read. "we observed no agent-initiated calls requesting a second chunk with an explicit cursor" (Section 2). Scope, Appendix J: "the pagination-zero finding of Section 2 is observed only on our middleware and is not verified externally". Production logs from coding agents.
- **hasan2026model** (arXiv 2602.14878), abstract and results read. 856 tools, 103 servers. Augmented descriptions raise success by a median of 5.85 percentage points, raise execution steps by 67.46%, and regress 16.67% of cases.
- **yang2024swe** (arXiv 2405.15793), interface and ablation sections read. File viewer shows at most 100 lines and says how many lines are omitted before and after. Resolved 18.0% with the 100-line viewer, 12.7% with the full file, 14.3% with 30 lines (SWE-bench Lite, GPT-4 Turbo).
- **xu2026mcp** (arXiv 2609.35381), abstract only. Agents "did what the step said" in tool error messages; naming a server tool in the step raised recovery on expired credentials to 84%.
- **iannillo2026tool** (arXiv 2610.32555), abstract only. Fault injection on the MCP tool-call path; severe quality loss under faults.
- **anthropic2025tools**, https://www.anthropic.com/engineering/writing-tools-for-agents, Sep 11, 2025. "For Claude Code, we restrict tool responses to 25,000 tokens by default." Suggests pagination, range selection, filtering and/or truncation, and to "steer agents with helpful instructions" when truncating.
- **mcp2025pagination**, MCP specification 2025-06-18, Pagination. Operations that support pagination: resources/list, resources/templates/list, prompts/list, tools/list. Tool calls are not listed (4 operations).
