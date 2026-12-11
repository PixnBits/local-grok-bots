# Queued asks stay one card and run once

`cli.permission.ask_mode` is `block` (the default) or `queue`. Only managed policy may set it. A user or bot file is ignored and does not clear a managed value. An invalid value, managed or local, is a startup error (`errAskMode`). Empty means block. `EffectiveAskMode` treats anything other than `queue` as block.

Queue mode applies in the run loop only. `execTool` with no loop still returns `approvalWaitError`. `ollama.event_loop` is unchanged and still takes `execShellAsync` for `run_shell`. Do not start a second model loop while the first is live: `continueApproval` and `attachResumeRun` bump the loop generation, and a resume while status is `running` can start another loop. A live loop gets a user-role note. After the run is `waiting`, the owner may continue. `beginQueuedExec` increments inflight before `markConsumed`, so the run cannot finish between consume and delivery.

Approve-all skips a critical item and an item with `git_reason` before it buries anything, and before the older native-critical bind. The item stays pending (`ErrScope`). Leave that older bind, and the hook-critical skip, in place. Deleting only the new skip makes approve-all cover a native critical item.

A second ask that collapses to the same pending id must not write another checkpoint. `echo` cannot be an exact allow rule (`never_matches`). A test allow that must exit 0 uses `git status` or `git diff` after `git init` in the bot workspace, and the workspace directory has to exist first.

A queued checkpoint with sequence 0 is restored while its run is `waiting` or still `running` for the same bot. A restart that leaves the run row `running` keeps the card. It still does not execute until a person decides. A run that already ended is refused.
