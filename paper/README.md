# Paper: Telling Agents There Is More

[main.pdf](main.pdf). A technical report on the paging eval in [`eval/`](../eval/).

- `facts.py` recomputes every result from `eval/results/results.jsonl` into `experimental_log.md`.
- `setup.md` and `sources.md` say where the settings and the cited claims come from.
- `claims.md` lists what the evidence supports; `review.md` lists the strongest objections.

Build with `python3 paper/facts.py && tectonic paper/main.tex` from the repo root.
