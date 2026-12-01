# Read-only auto-allow and trial bugs

Goal: when `auto_allow_readonly` is on, allow a fixed read-only set inside the bot workspace with audit actor `auto_readonly`. Fix author names, phone approval actions, and cancel with an empty body. The change is wrong if anything outside that set is allowed, an escape counts as inside, a classifier can allow, the ceiling knob widens, or other POST routes drop their JSON check.

## Allow path

- New `[cli.permission] auto_allow_readonly`, default false, local file and managed file. Not the managed ceiling.
- Engine setter. Linux literal choke (`autoAllowOK`) still applies. Audit first; a failed audit write denies. Actor `auto_readonly`.
- Match after the ceiling, before the eligible split, so a leading `cd /work && …` compound can match. Compounds are floored to medium; block them only above that floor. Simple commands block above low.
- Peel one leading `cd /work` or `cd /work/<sub>` joined by `&&`. Every remaining part must be in the set. Pipes only when every part is in the set. `;`, `||`, a leftover `cd`, env prefixes, substitution, and redirects other than `>/dev/null` and `2>&1` ask.
- Set: `cat`, `ls`, `head`, `tail`, `wc`, `grep`, `rg`, `find` with file args and the copied tight flags, plus git `status`, `diff`, `log`, `show`. Not `gh`, git push, go, interpreters, or network.
- `/work` remaps to `Request.Workspace` before the inside check. Symlinks are resolved. A dangling symlink asks. Classifier timeout or raise asks. `NopClassifier` can still allow.

## Table and cards

- Table version `builtin-2026-11-30.1`. In-workspace file args for the set are low and not hard, so an existing task grant can cover them. Stdin-only filters stay as they are.
- Card copy uses the same remap. A real escape still says it reads outside the workspace.

## Trial bugs

- `cleanName` rejects names `ValidAuthorName` rejects, on HTTP create/patch and the tool path. The git deny stub says the bot name is not a valid git author.
- Phone sheet uses `100svh` and sticky approval actions. `100dvh` stays on the dock and slide.
- `compoundIntro` is already singular. Leave it.
- POST cancel with an empty body and no Content-Type is not 415. Other POSTs still require JSON.
