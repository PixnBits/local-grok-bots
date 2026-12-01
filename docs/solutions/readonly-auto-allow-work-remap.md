# Read-only auto-allow and the /work remap

Two checks look redundant and both change who gets an allow.

## Remap /work before Clean

Jail path `/work` is the bot workspace (`Request.Workspace`, usually
`DATA_DIR/workspace/bots/<id>`). Match the prefix `/work` or `/work/`
on the spelled path, then join the remainder onto that workspace and
Clean. Clean first turns `/work/../../etc/passwd` into `/etc/passwd`
and the prefix test never sees `/work`. `/work2` is not a match.

Always remap, even when the host workspace itself starts with `/work`.
An empty workspace must not remap: joining onto `""` would treat
`/work` as the host root. A symlink is inside only after the resolved
path is inside. A dangling non-symlink final component stays inside
when its parent is. Card copy and the ceiling path walk use the same
remap, or a critical command that names `/work` is flagged as an
outside read.

`workspaceInside` is the check a no-op ("always inside") has to fail.
`resolvesInside` and the allow path both call it. `/etc/passwd` exists,
so a resolver-only test stays green when the inside check is gone.

## The classifier cannot allow

Compounds are floored to at least medium, so `cd /work/repo && git status`
is not low. Requiring `level == low` makes that command impossible.
Block a compound only above medium. Block a simple command above low.
The argv allowlist rejects `go test`; unclassified rank is 0, so a
rank check does not.

`ClassRan` is set only when a real classifier runs. `NopClassifier`
does not set it, and the fixed set may still allow. A timeout or a
garbled body sets `ClassRan` and leaves `AdvisoryChecked` clear. That
asks. A raise sets `ClassRaised` and asks. Do not treat a classifier
result as an allow.

Write the audit row before returning the allow. `finish` audits again,
so a successful `auditDecision` must not call it. A failed audit write
denies with actor `fail-closed`.

`neverAllow` runs only when a ceiling is on. The read-only predicate
has to refuse protected paths, `*.pem` / `*.key`, and `policy.toml`
on its own. Do not add `cat` to `readOnlyArgv`: that drops the
protected-write critical on `cat .env`.

Do not import `internal/permission` from `permbroker` (the import
cycle is permission → policy → permbroker). Copy the flag lists.
Do not require `--` before a file operand: `cat /work/x` and
`grep -n foo internal/a.go` have none. The deny-set golden compares
`policyDenySnap`, which omits new policy fields, so
`auto_allow_readonly` does not change that file.
