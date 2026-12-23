# Review: reasons to reject this

1. **The tasks were built for paging to win.** They need facts deep in long results, and the agent had no search tool. *Handled by writing:* stated in the abstract and Limitations. *Needs an experiment:* repeat with a shell available and with ordinary tasks.
2. **It can't say what made the agent continue.** The hint and the `offset` parameter always came together, and there was no paging-only condition. *Needs an experiment:* vary hint wording and the parameter separately.
3. **15 tasks, one small model.** Only markitdown-mcp shows a clear gain alone. *Handled by writing:* sample sizes sit next to the results, and it is called a small study. *Needs an experiment:* more tasks and a second model. The 30 development tasks are unused apart from the pilot, but they are no longer unseen.

Smaller: "continued" was defined after reading the logs. The stricter count (31, not 33) is reported beside it.
