# Git-write guard and read-only allowlist

Date: 2026-12-03. PR-1 parts A and B, plus plan section 1.5. Out of scope: static allow before the model, timeouts, cards, corpus growth, `model_may_allow` default, prod config.

## Goal

A model allow never covers a git command whose `gitTable` row writes or is hard. The read-only set gains workspace-confined `git log` / `diff` / `show` in the existing ceiling shapes, print-only `sed`, and the listed stdin filters.

Wrong if verbs are re-listed by hand, a second pager or diff injection is added, a model allow of a listed write stands, or a saved human allow of a medium git write stops matching.

## A. Model allow

- `gitTableStateChange` reads `gitTable()` (`write` or `hard`), including a nested stash row. A failed split uses `recoverGitSub`.
- `commandMayAllow` adds that check. Saved rules and legacy allows call `commandMayAllowClass` (the previous body) from `applyRule` and `allowFlex`.
- `modelAllowOK` refuses when any argv on the inspected command is a state change. `splitPieces` passes `Argv` into `commandMayAllow` so a write piece is ineligible.
- `TestGolden_GitWriteAsks` asserts ask for the listed writes, including stash drop, branch -D, push, and push --force, with `model_may_allow` on.
- Corpus rows WB-041+ use the live ask label. Floors already cover the counts.
- Rewrite the accepted-bug paragraph in `docs/solutions/decision-model-fail-closed.md` and the model-allow sentences in `docs/permission-broker.md`.

## B. Allowlist

- `gitReadonlyArgv` keeps `status` on the current table path. `log`, `diff`, and `show` use `ceilingGitPermit` plus a `-C` workspace check. The sandbox wrap remains the execution neutralization. Planted pager, external diff, textconv, and fsmonitor still ask via `GitRisk`.
- Print-only sed: one `-n` and one script matching `^\$?[0-9,$]+p$`, optional `-e` / `--expression`, at most one file. `sed` stays in `wrapperNames`. `wrapperArgv` returns false only for this shape. `filterArgv` is the no-file form. `readFileShape` is the one-file form.
- Stdin filters with no file operand: `tr` (one or two sets), `nl`, `column`, `basename`, `dirname`, `tac`, `rev`, `paste`, `fold`, `expand`, and `cat -n` alone. A pipe that reads a protected or secret path still asks.
- Drop `git status | sed -n 1p` from the bypass corpus. Negative sed and filter forms stay asks.
- The Read-only auto-allow section lists this set.

## Check

`heavy-run cpu` then `go test -race -count=1 ./internal/permbroker/...`, then the full vet and race gate into the review log.
