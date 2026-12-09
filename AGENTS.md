# Agent notes

Follow the rebuild rules in [`../AGENTS.md`](../AGENTS.md).

- `internal/judge` is pure: no files, network, interrogative prompts or clock
  reads. The evaluation time is an argument. Keep it that way.
- Every case in `docs/evidence-to-verdict-cases.md` is a test in
  `internal/judge/judge_test.go`. Add a case to both, with a stable ID, and run
  `scripts/check.sh`.
- Judging uses `chainkit/record` component kinds. Do not import `inventory`
  internals or guess an unfinished evidence interface.
- Never commit real inventories, scans, evidence, tokens or client data.
  Fixtures must be hand-written and use documentation addresses and invented
  products.
- `scripts/check.sh` is what CI runs.
