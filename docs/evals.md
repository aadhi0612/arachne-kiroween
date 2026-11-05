# Evaluation

`make eval` -> `remediation-framework/evals/report.md` (plain bump vs resolver vs resolver+agent, with/without pack, per gate). The LLM there is the **MockLLM**,
so agent/pack rows demonstrate plumbing and the effect of pack *facts*, not real-model quality. See the report for the current numbers; they are for a 5-repo toy set.

Generated report: [`remediation-framework/evals/report.md`](../remediation-framework/evals/report.md).
