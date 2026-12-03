# Decision-model follow-up

Fail closed on every error. `model_may_allow` stays default-off and managed-only. Do not edit the three `decision_followup_test.go` files. Do not touch `policy.toml`.

## Decisions

- Local `timeout` clamps to 2s. Managed `timeout` clamps to 60s and replaces a local value. `timeout_cap` still takes the minimum. Broker `NewDecisionModel` uses the same 60s ceiling; zero stays 2s.
- `load_timeout` is managed-only. Default 30s, ceiling 120s. Bad values are `ErrDecisionConfig`. A local value warns and is ignored.
- `/api/ps` runs only for `/api/chat` when `LoadTimeout` is longer than the call timeout. A listed model, or any probe error, keeps the short timeout. Otherwise that one chat call uses `LoadTimeout`.
- `explain` is a bool from either file; managed wins. It adds an optional `reason` (200 runes) and raises default `num_predict` to 96 (cap 128). The text is audit-only (`model_reason_untrusted`).
- `need_info` is one extra call. Paths must be argv tokens, outside the secret denylist, and opened with `openat2` `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS` from the workspace. 32 KiB per file, 64 KiB total. A second `need_info`, any error, or a closed reply asks. Audit stores path, sha256, and size, never content.
- A path-overlap reload error clears the live decider.

## Files

- `internal/permbroker/decision_model.go`, `decision_needinfo*.go`, `engine.go`, `decision_split.go`, `audit.go`
- `internal/policy/policy.go`
- `internal/daemon/app.go`, `reload.go`, `coi.go`
- `docs/permission-broker.md`, `docs/solutions/decision-model-fail-closed.md`, commented lines in `policy.toml.sample`

## Tests

Targeted `Followup|ColdLoad|Explain|NeedInfo|ManagedTimeout|DecisionTimeoutTiers|DecisionLoadTimeout|PolicyOverlapClearsDecider|DecisionModel` plus `go build ./...` and vet on the three packages. The chat-schema enum expectation must include `need_info` because the new verdict is part of the first-round schema.
