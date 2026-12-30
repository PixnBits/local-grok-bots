# Permission broker

The broker decides whether one tool call may run. The jail is still the
security boundary. The broker is the ask path. It fails closed: a down,
late, or ambiguous answer is a deny. A non-admin path cannot approve a
call or create a rule.

The flag is off unless policy sets it. An ask exists only when `broker`
is `hook`. With the broker off there is no permission policy: the daemon
does not classify the command, does not open a card, and does not suspend
the run.

```toml
[cli.permission]
broker = "hook"   # off (default) or hook
# broker_bots = ["bot-id"]   # optional; empty means every bot
# hook_path = "/usr/local/bin/lgb-permhook"  # optional absolute path

# Per-bot auto-approval ceiling. Put it in the managed policy file only.
# A copy in this file is a startup error. The bot id must be a UUID listed
# in broker_bots. Level names are lowercase: low, medium, high, critical.
# A critical level auto-approves only when the ceiling is exactly critical
# and that level or a critical path is the only reason. See the ceiling
# section below. A multi-line inline table is not valid TOML 1.0.
```

`hook` arms two paths: Claude Code, through `cmd/lgb-permhook`, and the
daemon's `run_shell` tool. Anything else keeps today's behaviour, including
Grok's permission card. If the broker is on for a bot and the hook binary
is missing or not safe to run, the socket cannot be created, or the hook
path is unknown, that Claude turn is refused before the CLI starts. The
run error names the reason. When the broker is off for the bot, the turn
stays on the locked-down settings (`disableAllHooks`). When `broker` is
`hook` and the hook binary is not safe to run, startup prints a warning
with the other policy warnings.

While `broker` is `hook`, the first policy load that finds a usable hook
records it: a content hash, device, inode, owner, mode, size, and mtime.
A later publish does not record a new pin. An unchanged path whose file
still matches the pin keeps it. A different `hook_path`, or a file that
no longer matches, keeps the old pin, audits `hook changed; re-pin required`,
and refuses later launches until an admin repin. Every armed launch
compares the file again. A difference refuses the turn and appends an
audit row. If the hook was missing or not usable when policy loaded, the
turn is refused even when the file is usable later. The refusal says the
hook was not pinned when the policy loaded. The
binary must be owned by the daemon user or root. Each directory from the
file up to `/` must not be group or world writable, including a sticky
directory. A symlink component is resolved and those directories are
checked the same way. The path must not sit inside a jail-writable root.

## Install the hook

Build both binaries from this repo. The script takes the repo and the
output directory from the environment or from its arguments. It does not
fetch, and it does not install.

```sh
LGB_REPO=. LGB_OUT_DIR=/var/tmp/lgb-build-placeholder bash deploy/build.sh
```

Install `lgb-permhook` as `root:root` mode `0755` at
`/usr/local/bin/lgb-permhook`. The directory and every parent up to `/`
must not be group or world writable. A mode `0775` directory fails that
check even when the file itself is `0755` and owned by root. The error
is `hook parent directory is group or world writable`. Set
`[cli.permission] hook_path` to that absolute path. An empty `hook_path`
uses `lgb-permhook` in the same directory as the daemon binary
(`os.Executable`). After the hook file is replaced, an admin calls
`POST /api/permbroker/hook/repin`. Publish does not record a new pin.

Each armed launch runs a copy of the pinned hook. The copy is mode 0500
in a mode 0700 directory under `DATA_DIR/permbroker/<bot-id>/launch/<run-id>/`.
Its sha256 is checked against the pin immediately after the copy. That
directory is on the critical set and the Claude deny list, with the
original hook path. Every evaluate, and every tool call seen on the CLI
stream, checks the pin and the copy again. A change denies that call,
ends the run with `hook changed`, and refuses further launches until the
admin repin.

A policy value other than `off` or `hook` is a startup error. A risk row
that lowers a shipped level, or names an unknown level, is a startup error.
Policy may raise a level or repeat it.

## Claude launch

Checked against the Claude Code docs on 2026-10-29:

- https://code.claude.com/docs/en/hooks
- https://code.claude.com/docs/en/hooks-guide
- https://code.claude.com/docs/en/settings
- https://code.claude.com/docs/en/managed-settings

When the hook is armed, the daemon writes `--settings` with one PreToolUse
command hook. The matcher is `*`. The command timeout is 30 seconds,
`onFailure` is `block`, and `continueOnBlock` is true. The file has no
allow rules. `disableAllHooks` is omitted. `--setting-sources=` is still
passed, so project `settings.json`, `settings.local.json`, and user
settings are not loaded. `allowManagedHooksOnly` in this file does not
lock hooks; that key applies only in managed settings. Installing
`/etc/claude-code/managed-settings.json` is out of scope.

The settings deny list also names the hook binary, that settings file and
its directory, and `DATA_DIR/permbroker`. A tool call that touches one of
those paths is critical: it always asks, and it is never a rule, a grant,
or a once-token. The Claude deny list is a second layer. Before that
check, each argv token and each redirect target is resolved: the working
directory after a leading `cd`, a short option glued to its value,
`--name=value`, and redirect targets. A relative path is joined to that
directory. Symlinks are resolved on the longest prefix that exists. `~`
and `$HOME` expand to the bot home and the user home. Other variables
expand from the bot's managed environment. A token whose base name is the
hook file, `permbroker`, or a settings file name is critical, and so is a
glob that can match one of those names. Writes under `.git/info/`, `.gitmodules`, and
`~/.config/git/` (the bot home and the user home) ask at high or above.

The launch refuses bypass flags, `acceptEdits`, `dontAsk`,
`bypassPermissions`, `--dangerously-skip-permissions`, and the
allowed-tools spellings `--allowedTools`, `--allowed-tools`, and
`--allowed_tools`, including the `=` forms. It also refuses `--add-dir`
and `--plugin-dir`. It requires this settings file and exactly one empty
`--setting-sources`. An MCP config is refused unless it is the daemon's
own file. `--disallowedTools` may stay. Headless asks, including
stream-json control, are denied and do not open a card.

The broker arms only when the Claude binary the launch will run prints at
least 2.1.295. That check resolves the name with the launch environment's
PATH and runs that file with `--version`. The launch executes that same
absolute path. It does not look the name up again. The first stdout line must be `N.N.N (Claude Code)`,
with trailing whitespace allowed. Stderr is ignored. A non-zero exit, any
other text, or an older release refuses the turn before the CLI starts.
The result is cached for that binary's path, size, and mtime. A hook
failure other than a normal allow or an exit-2 deny
blocks the tool because `onFailure` is `block`. Without that field, a
Read, Glob, or Grep would run and Bash would follow the locked-down
permission flow.

Claude is not inside the daemon's bubblewrap jail, so the hook command uses
the host socket path. The hook talks to a per-bot Unix socket under
`DATA_DIR/permbroker/<bot-id>/sock`. The directory is mode 0700 and the
socket is mode 0600. The peer's uid must be the daemon's uid. On Linux
the peer must also be the pinned hook binary: the device and inode of
`/proc/<pid>/exe` match the pinned file or a daemon-owned copy, and the
process is the CLI the daemon launched for that bot or a descendant of
it (parent walk, at most 64 steps). A
platform that cannot name the peer still denies. Any other peer is
denied with `permission broker unavailable`, audited, and does not use a
token or open a pending item. The socket
path has to fit in the platform's Unix address (108 bytes on Linux,
including the trailing NUL). A path that does not fit refuses the turn.

The hook is stdlib only. It waits at most 18 seconds, under the 30 second
settings timeout. The socket evaluate itself stops at 15 seconds. The
hook decision budget is 12 seconds. Shortest first: that budget, the
socket evaluate, the hook process deadline, then the 30 second settings
timeout. A result that is already stored is the reply. If the deadline
wins before that result is stored, a once-token taken for the call is
put back and the reply is an ask with a pending id. Exit 0 with a
verdict of exactly `allow` is the only allow. Every doubt exits 2 and
prints a PreToolUse deny. Exit 2 blocks the tool even if the JSON says
allow. The hook never waits for a person. If the hook gives up before a
pending id exists, the refusal says it timed out awaiting a decision
and the user can approve or retry.

On an ask, the daemon records a pending item and the hook denies with
`pending approval <id>; do not retry the identical command until told approved`.
The hook does not wait. Its audit row is decision `ask`, actor `policy`.
When the person decides, `notifyHook` posts `Notice: pending approval resolved`.

For a native `run_shell` ask, `cli.permission.ask_mode` chooses what the
run does. `block` (the default) leaves the run `waiting` until a person
approves or denies that card, and nothing runs meanwhile. `queue` (managed
policy only) returns a not-run tool result and lets later allows in that
run proceed; the run waits only when nothing is left but pending asks.
Approve runs the saved call once. Deny tells the model `denied by user`.
A new user message, Stop, or deleting the bot cancels a waiting run. A run
that cannot be resumed is failed and the bot returns to idle.

Paused calls are saved under `DATA/permbroker/checkpoints/`. They are
signed with a key at `DATA/permbroker/checkpoint.key` (mode 0600 in a
0700 directory). The key is kept with the daemon's other data and is not
mounted into the sandbox. Finished checkpoints and related markers are
removed after 7 days. Consumed decision records live beside those
checkpoints, signed with that key. A record is removed after 7 days
once its checkpoint file is gone.

A hook once-token is bound to the bot, session, tool, input hash, and cwd,
and it expires. The default lifetime is 15 minutes. A once-token kept
from a task, bot, or global approval stays held for that task. After the
task id changes, that token can still allow one call within the same
lifetime.
`[cli.permission] approval_ttl` sets it. The accepted range is 1 minute
to 24 hours inclusive. A value outside that range makes the policy fail
to load. The failure is fail closed: the jail stays on and CLI backends
are off. The value is not clamped into range. The cwd compared at use is the cleaned path, with symlinks
resolved when the directory exists. A trailing slash, a `.` or `..`
component, and a symlink to the same directory match. A different
directory does not. Claude Bash and `run_shell` share one shell name. A token for a
Read does not allow an Edit of the same bytes. A command that is critical
at retry time is not allowed by a token issued earlier; it asks again.
The same is true when the command's git config is a hard ask.

A deny does not stop the run, on any backend. The model keeps the reason
and the run stays `done`. Only an explicit stop stores `cancelled`.
A row stored earlier may still display "Stopped after denial." Nothing
new writes that status.

## Decisions

The engine evaluates in this order: a deny rule (including a deny on any
part of a compound), a one-time human token, then a critical level or a
command that is not one eligible argv. Those ask, unless a task grant
covers every part. Otherwise: per-bot rules, global rules when the level
is low or medium, a task grant, then ask. An ask beats an allow at the
same scope. Empty bot or session is a deny. The whole command is allowed
or it asks. A prefix is not allowed on its own.

A saved allow, a task grant, and a confirmed legacy allow are used only
on Linux, and only when the command and every compound part are literal
words. Anything else asks, including when a saved allow or a task grant
would otherwise match. A command that is not literal words can be
approved only once. Task, bot, and global are refused for that item. A
deny rule still denies. A human one-time approval is a separate path.

An exact argv rule matches one normalized literal simple command. The
key is the argv vector, shared by Claude Bash and `run_shell`. A
compound is not a rule. Critical commands cannot be saved as a rule.
Unclassified and high stop at per-bot. Global rules are only for low
and medium. One approval can be once, for the task, for the bot, or
global, within that ladder. The once token is bound to the bot, the
session, the tool name, the input hash, and the cwd, and it is consumed
on first use. A policy reload bumps the ruleset. That cancels pending
items, once-tokens, and task grants, and the cancel is audited.

Shipped tables set levels for git, gh, path classes, and non-Bash tool
kinds. They do not allow a call. Policy may raise a level or repeat it.
A task grant may cover a compound only when every part is granted and
each part still passes critical and deny at request time. The grant is
bound to the bot, the session, and the user-message id. It ends on the
next user message for that bot, when the session ends, or at the shorter
of 4 hours and `approval_ttl`. Grant cwd stays the raw string. A grant
made in one directory does not cover a subdirectory, the parent, or
another workspace. A trailing slash and a `.` segment are different
strings. The same session with a different task id does not use the
grant.

Daemon-run shells use a pinned PATH of root-owned directories and an
environment allowlist. A rule names a command only when argv0 resolves
to an allowlisted binary on that PATH. An assignment prefix is never
eligible. The jail git wrapper sets a narrow config for `run_shell`,
including an empty fsmonitor, no external diff, and a protocol list of
https and ssh. `log`, `diff`, and `show` also pin `gpg.program`, each
`gpg.<format>.program`, and `log.showSignature` off. http is added while the loopback credential proxy is in
use. A local repository positional unsets that list and sets `protocol.file.allow=user`
for the command; `file` is not exported. A file URL or path that is only an
option value is checked and does not set that bit. File protocol is armed only
for the remote the command uses. Other remotes are checked and do not arm.
`fetch --all` and `remote update` check every configured remote and may arm.
`git submodule add` exports `GIT_ALLOW_PROTOCOL=file` only when its URL
positional is a vetted file URL. `git submodule add` consumes the values of `--name`, `--ref-format`, `-b`,
`--branch`, `--reference`, `--reference-if-able`, `--depth`, `-j`, and `--jobs`,
including a `=` form, so those values are not the URL or the path. It refuses a
relative form (`.`, `..`, a word that starts with `./`, or a word that starts
with `../`) on the URL positional and on any positional before that URL has been
seen, in the plain arm, the `://` and `git@` arm, and the colon-shaped arm. Git
resolves that URL against the default remote, and that resolution cannot be
reproduced soundly for every remote URL shape. The path positional after the URL
may still be relative and is checked to stay inside the workspace. `submodule update`, `init`, `sync`, `foreach`,
and `status` do not export file, and keep `protocol.file.allow=never`. With no repository
positional, `fetch`, `pull`, and `ls-remote` arm the current branch remote, or
`origin` when the head is detached or that remote is unset. `push` checks the
branch remote and `pushRemote`, and checks `origin` when neither is set. That wrapper is not treated as proof
that every git invocation inside the jail has those keys forced off. Tests
that drive git with `-c core.*` or `-c protocol.*` skip when run inside the
jail, because the jail's git wrapper refuses those keys on purpose. Claude is
not rewritten.

The same wrapper refuses a global `--git-dir` or `--work-tree` except on a
read-only command, refuses an invoked alias and an `alias.` key on `-c`,
refuses `fetch --multiple` and `-m`, and refuses a repository
`url.*.insteadOf` or `pushInsteadOf`. It reads the effective repository
configuration (`git config --includes --name-only --list`, no scope flag, so
system, global, local, worktree, and included files are included) and refuses
any other key on every command except `git config`. The denial names the key.
A `--git-dir` or `--work-tree` on a read-only command is part of that read.
`git config` still skips that read so a refused key can be removed. It refuses
`--file`/`-f` and `--blob` in every form (the jail does not need them), plus
`--global`, `--system`, and `--edit`/`-e`. A long option is refused unless its
name is an exact known form, so an abbreviation of `--comment`, `--type`,
`--default`, `--value`, or `--url` is refused. A `git config` write is refused
unless the key is in the same allowed set. `--unset`, `--unset-all`,
`--remove-section`, `config unset`, and `config remove-section` still run, with
`--git-dir` and `--work-tree` set to the git directory, including when
`core.worktree` does not resolve. `git init` confines its target directory and
the `--separate-git-dir` and `--template` paths to the workspace, including a
unique-prefix spelling and a path after `--`. Each segment is walked
physically: `..` is the physical parent, and a directory reached through a
symlink is the physical target. A destination that stays inside the workspace
is allowed even when the spelling contains `..`. When parent directories do not
exist yet, the nearest existing ancestor is resolved physically and must stay
inside the workspace. A `..` in that missing suffix removes the previous missing
segment, because a missing segment is not a symlink. When the suffix is empty,
the walk continues physically from that ancestor, and `..` is the physical
parent. The sentence `local path is outside the workspace` is used only when the
destination resolves outside the workspace. A component that cannot be walked is
refused with the sentence `local path cannot be resolved inside the workspace`.
A path that resolves outside the workspace is refused. Allowed keys
are the init and clone probes
(`core.repositoryformatversion`, `core.filemode`,
`core.bare`, `core.logallrefupdates`, `core.ignorecase`,
`core.precomposeunicode`, `core.symlinks`), `core.worktree` when the value is
relative and, after a physical chdir from the git directory, stays inside the
workspace, upstream tracking
(`branch.*.remote`, `branch.*.merge`,
`branch.*.rebase`, `branch.*.description`, `branch.*.pushRemote`; the remote
and pushRemote values are `.` or the name of a configured remote), the remote
definition (`remote.*.url`, `remote.*.fetch`, plus `remote.*.tagopt` exactly
`--no-tags` or `--tags`, and
`remote.*.mirror` when clone wrote them). The name in those keys is the text
between the first `remote.` and the last `.`. It is allowed only when it
matches `[A-Za-z0-9._-]+`, is not `.` or `..`, does not start with `-`, and
does not contain `/`. A plain-path `remote.*.url` value is checked when it is
written and must stay inside the workspace. That check includes a trailing-slash
relative path and a slashless name that already exists beside the command. A
slashless name that does not exist is left unchanged. A word that starts with
`~` is refused on `remote add`, `remote set-url`, and `remote.*.url`, including
a slashless word. A URL-shaped value is not checked by that write rule. Stored values are not re-checked by that write rule on
read. Also allowed is `extensions.objectformat` from a
sha256 init, `user.name` and `user.email`, `submodule.*.url` (an allowlisted
https URL, a file URL or absolute path inside the workspace, or a relative
`./` or `../` path that stays inside the workspace after a physical check),
`submodule.*.active`, and `submodule.active`. Before `submodule update`,
`init`, or `sync`, the wrapper vets `.gitmodules` (a regular file, not a
symlink) and stored `submodule.*.url` values. A relative URL is resolved
against `remote.origin.url`. An outside path, an unlisted URL, or an empty
origin is refused before git writes the key. `git submodule add` consumes option values such as `--name` and `-b` and refuses
a relative form on the URL positional and on any positional before that URL has
been seen. The path positional after the URL may still be relative. Resolution
of a relative URL against the default remote cannot be reproduced soundly. Nested `.gitmodules` inside a
submodule is reachable only over an allowlisted https URL through the bridge.
Also allowed are sparse-checkout keys
(`extensions.worktreeConfig`, `core.sparseCheckout`, `core.sparseCheckoutCone`,
`index.sparse`) and inert display and default keys (`core.autocrlf`,
`core.eol`, `core.safecrlf`, `pull.rebase`, `pull.ff`, `init.defaultBranch`,
`push.default`, `color.*`, `advice.*`, and the rest of that set).
`tag.sort` may start with `-`. `help.autocorrect` is allowed only for `0`,
`never`, `false`, `no`, and `off`. `commit.gpgsign` is allowed only for
`false`, `no`, `off`, and `0`. `pack.threads` is allowed only for an integer
from 0 to 256 with at most three digits. `remote.*.promisor` and `remote.*.partialclonefilter`
are refused. For
`fetch`, `-u` takes no value, so the following word is checked as a remote.
`--attr-source` is refused. A slashless name that exists as a path beside the
command, including a symlink, is checked as a local path. A word that starts with `~` is refused on every positional of `clone`,
`fetch`, `pull`, `push`, `ls-remote`, `remote add`, `remote set-url`, and
`submodule add`, including a slashless word and a word after `--`. A word that
only contains `~` later in the word is unchanged. A configured remote
name is the stored URL, not a directory of the same name. A word that contains
`/`, is `.` or `..`, or starts with `-` is still checked as a path, and every
configured `remote.<that word>.url` value is checked too. For `git remote`,
every positional URL or path word is checked, including the URL of
`remote add` and `remote set-url`. A remote name on `add`, `prune`, `update`,
`show`, `set-url`, `get-url`, `rename`, `remove`, `rm`, `set-head`, and
`set-branches` uses the same `[A-Za-z0-9._-]+` rule (not `.` or `..`, no
leading `-`, no `/`). `prune`, `update`, and `show` check every positional
name. `rename` checks the first two, including a new name that is a lone `-` or another
word that starts with `-`. The others check the first. `remote add` accepts
only the options git accepts for that command. Short options are `f` (no
value) and `t` and `m` (a value, either attached or the next word), including
a cluster. Long options are `fetch`, `tags`, `track`, `master`, and `mirror`,
plus the `no-` forms git accepts. `track` and `master` take a value as the
next word or as `=value`. `mirror` takes only an optional `=value`. A unique
prefix is the same option. A flag does not accept `=value`. Any other short
cluster or long option is refused before a name is read. A unique prefix of
`fetch`, and a short cluster that includes `f`, counts as a fetch for the
bridge decision, the same as `--fetch` and `-f`. Some `remote set-head` and
`archive` option forms that contact a GitHub remote are treated as a fetch
for the grant/bridge decision, including unique prefixes. An `archive`
remote value, including a configured remote name, is checked without enabling
the file protocol; the archive `exec` option is refused; global options count
only before the `archive` word. After `--`,
`remote add` and `remote rename` treat every remaining word as a name,
including a word that starts with `-`. `remote remove` still checks that name. Other option-checked
commands, including `pull` and `remote update`, still refuse a word that
starts with `-` after `--`. `clone`, `fetch`, `pull`, `ls-remote`, and
`submodule add` and `submodule update` resolve a long option against that
command's options. An exact option name wins. A unique prefix of one option
is that option. An unknown or ambiguous spelling is refused. Those lists
include the negations and aliases the command accepts, including
`fetch --prune`, `pull --ff`, `pull --summary`, `ls-remote --heads`,
`clone --no-reference`, the `--no-*` forms of `submodule add` and
`submodule update`, and `submodule update --fetch`.
A resolved `config` option uses the same assignment check as `--config`.
`clone -o`, `--origin`, `--origin=`, and an attached `-o` value are checked
with the same name rule. A long option whose name is a prefix of `origin`,
other than the exact spelling `--origin`, is refused. `--no-origin` does not
take a name. A unique prefix of `push`'s `repo` option is checked for a
leading `~` the same way as `--repo` and `--repo=`. Later words of `set-head` and `set-branches` are branch names and may contain `/`.
`remote prune`, `remote update`, and
`remote show` also read and check the stored URL of every remote name they
list. A no-argument `fetch` or `pull` checks every other remote without arming
file protocol from it. A stored `alias.*` key refuses every command except
`git config`, even when that alias is not the invoked word. The wrapper unsets `GIT_COMMON_DIR`,
`GIT_NAMESPACE`, `GIT_OBJECT_DIRECTORY`, `GIT_INDEX_FILE`,
`GIT_CEILING_DIRECTORIES`, `GIT_EDITOR`, `VISUAL`, `EDITOR`, and
`GIT_SEQUENCE_EDITOR`, and exports `GIT_NO_LAZY_FETCH=1`. It exports `HOME` as the workspace root. Git honours that variable from version 2.44. Refusal of `remote.*.promisor`, `remote.*.partialclonefilter`, and `extensions.partialclone` is the primary control for a partial clone. Behavioral checks of the wrapper run on the host.
In the jail, the static script checks still run.

Inside-workspace checks and the git baseline use that bot's directory
(`<workspace>/bots/<id>`), not the shared root. The shell jail binds
that same directory at `/work`. Another bot's tree is outside. The
baseline is `DATA_DIR/permbroker/git-baseline.json` (mode `0600`,
directory mode `0700`). Startup loads it. A bot with no stored baseline
is recorded once, at boot or on the first turn or shell that has a
workspace. A later turn does not record it again. A stored baseline in
the older piece set (no system git config piece, and one root
`.gitattributes` piece) is re-recorded in the current format when that
old digest still matches the current files and the home paths match.
The write is audited with actor `upgrade`. If a file differs, the old
record stays and the git command asks. Drift from the baseline makes a
git command ask, for Claude and for `run_shell`, even when an allow
rule matches. The pending item includes `git_reason`: `Git config
changed since it was last reviewed`, `A .gitattributes file changed`,
or `System git config changed`.
`POST /api/permbroker/bots/{id}/git-baseline` records a new baseline
after review. An unreadable baseline file makes those git commands ask
until an admin records one for that bot.

A Claude git command and a `run_shell` git command also ask, and cannot
be covered by a once-token, a task grant, or an allow rule, when the
scan finds any of the following. Config keys, in any subsection, are
`core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, `core.pager`,
`core.editor`, `core.attributesFile`, `core.askPass`, `core.gitProxy`,
`diff.external`, `diff.<name>.textconv`, `diff.<name>.command`,
`merge.<name>.driver`, `alias.*`, `credential.helper`, `filter.*`,
`gpg.program`, `gpg.<format>.program`, `sequence.editor`,
`uploadpack.packObjectsHook`, `protocol.allow` set to `always`, and
`protocol.ext.allow` set to anything other than `never`. A
`url.<base>.insteadOf` or `pushInsteadOf` whose value starts with
`ext::` asks as well. `include` and `includeIf` still ask. Stock
git-lfs on the system git config and on each home's `.gitconfig` and
`~/.config/git/config` is not one of those asks when `filter.lfs.clean`
is `git-lfs clean -- %f`, `filter.lfs.smudge` is `git-lfs smudge -- %f`,
`filter.lfs.process` is `git-lfs filter-process`, and
`filter.lfs.required` is `true`. A key or a later section on the same
line as the header is scanned too; a `#` or `;` comment after `]` is
not a key. Any other filter value, any other
filter name, a repo config, `config.worktree`, and an attribute file
still ask. The other keys in that list still ask in a host file. Attribute
files ask when `diff`, `merge`, or `filter` is set to a driver name. A
bare `diff`, `-diff`, or `binary` does not. The scan reads the repo
config, `<git-dir>/config.worktree`, and include targets that resolve, every `.gitattributes` file in
the worktree, `<git-dir>/info/attributes`, the system git config, each home's `.gitconfig`,
`~/.config/git/config`, and `~/.config/git/attributes`, the file named
by `core.attributesFile`, and `GIT_*` variables in the environment
stored for that bot. A location, config, or command-helper variable
asks when it is set, including an empty value and a value that points
at this workspace. That set is `GIT_DIR`, `GIT_WORK_TREE`,
`GIT_COMMON_DIR`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`,
`GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_EXEC_PATH`, `GIT_CONFIG`,
`GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`, `GIT_CONFIG_COUNT`,
`GIT_CONFIG_KEY_*`, `GIT_CONFIG_VALUE_*`, `GIT_CONFIG_PARAMETERS`,
`GIT_CONFIG_NOSYSTEM`, `GIT_TEMPLATE_DIR`, `GIT_NAMESPACE`,
`GIT_CEILING_DIRECTORIES`, `GIT_SSH`, `GIT_SSH_COMMAND`, `GIT_ASKPASS`,
`GIT_EDITOR`, `GIT_PAGER`, `GIT_EXTERNAL_DIFF`, `GIT_SEQUENCE_EDITOR`,
and `GIT_SSH_VARIANT`. The same names ask when they are a shell
assignment prefix on a git command. Identity variables such as
`GIT_AUTHOR_NAME` do not. A nested `.gitattributes` is read the same way as
the one at the worktree root. A directory reached by a symlink inside
the worktree that contains a `.gitattributes` file asks, and that file
is not added to the baseline. The walk skips the contents of `.git`
except `info/attributes`, which is read on its own. `config.worktree` is
read by the config scan, not by that walk. Too many attribute
files, or a tree that is too deep to finish, asks. A hook in
`<git-dir>/hooks` asks when it is a symlink or an executable file and
its name does not end in `.sample`. `core.hooksPath` is not followed.
The baseline covers the repo config, a digest of that hooks directory,
those attribute files, the system git config, and each home's git
config and attributes. The system git config path is resolved at
startup: the first file reported by `git config --system --list
--show-origin` when that file exists, otherwise `<prefix>/etc/gitconfig`
taken from `git --exec-path` when that file exists, otherwise
`/etc/gitconfig`. A change in any covered file asks until an admin
records a new baseline for that bot. The reason is recorded.

If the managed isolation environment has no PATH, the daemon fills one
and logs a single startup warning naming the PATH used to resolve the
CLI: the process PATH, or `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`
when the process PATH is empty. A non-empty managed PATH is kept.

Pending items do not expire. They are cancelled when the session ends,
when the bot is deleted or the daemon restarts, or when the ruleset
changes. Approving a cancelled item is refused (HTTP 409). Identical asks
collapse, including a repeat after a human deny. CLI permission cards are
separate: they also stay pending until answered or the run is cancelled,
and `prompt_timeout` only reminds. An unanswered `AskUserQuestion` is the
exception: at `prompt_timeout` it resolves as no answer, the tool is allowed
to continue, and `updatedInput.answers` is an empty object.

`git push` as a literal simple command still uses the existing push
approval card. The broker does not rewrite git arguments. Risky git
config still asks, for Claude and for `run_shell`. A compound command
that contains a push goes through the broker instead. The audit row includes the shipped
table version.

`run_shell` calls the same engine in-process. A deny is the tool error.
The model can continue. The shell is not started.

The optional local classifier is off unless policy turns it on.

```toml
[cli.permission.classifier]
enabled = false
endpoint = "http://127.0.0.1:11434"
model = "local"
# timeout = "4s"   # default when enabled and unset
```

The endpoint, when set, must be loopback `http` or `https`: the host
`localhost`, or an address that is a loopback IP. A userinfo part is
refused. A non-loopback URL is a config error even when `enabled` is
false. An enabled classifier with an empty endpoint is the same error.
The daemon calls it only when `enabled` is true. The default timeout is
4 seconds.

The request body is the tool name, the redacted argv, and the model
name. The environment and file contents are not sent. The reply is one
JSON object, `{"level":"...","advisory":"..."}`, and nothing after it.
A timeout, a transport error, an unknown level, or a reply that is not
that object leaves the table level unchanged and sets the advisory to
`Not checked`. An empty level does not raise. Advisory text is stored
on the item with control characters removed and cut at 300 characters.
The note source is `table`, or `local model raised this to {level}`
when the rank goes up. The classifier can only raise a level or add
that note. It cannot lower a level and it cannot allow the call. When
the model raises a command to high or above relative to the table, an
existing bot or global allow asks.

A classifier result is eligible to contribute to an allow only for a
literal, eligible, non-compound command that is not critical and has
no git risk, on Linux, for a bot whose workspace and git baseline still
match. That guard does not itself allow the call.

## Decision model

The optional decision model is off unless policy turns it on. It is a
separate stage from the classifier. The classifier still only raises a
level. Static tables and that raise still run. The model then chooses
allow, deny, or ask. The jail is still the boundary.

```toml
[cli.permission.decision_model]
enabled = false
endpoint = "http://127.0.0.1:11434/api/chat"
model = "..."
# timeout = "12s"         # enabled-and-unset default; local cap is 15s
# explain = false         # optional untrusted reason; managed wins when set
# load_timeout = "30s"    # managed only; cold-start wait, at most 120s
# model_may_allow = false # managed policy only
# static_allow_first = false # managed policy only; default false
```

The endpoint, when set, must be loopback `http` or `https`, the same
rule as the classifier. A non-loopback URL is a config error. An
enabled model with an empty endpoint is the same error. The daemon
calls it only when `enabled` is true. A local timeout is at most 15
seconds. When the key is unset, the default is 12 seconds. Managed
policy may set `timeout` up to 60 seconds. A longer value is clamped.
`timeout_cap`, from managed policy, can only lower that result. It
does not raise a local timeout past 15 seconds. A redirect is not
followed. Managed `load_timeout` (default 30 seconds when the managed
file has a `decision_model` section, at most 120) is the deadline for
one chat call when that Ollama model is not already loaded. It applies
on the native path. A local-only config gets no cold-load wait. A
local `load_timeout` is ignored. A bad value refuses startup. On the
hook path the whole decision stage is bounded at 12 seconds
(`HookDecisionBudget`), with no `/api/ps` probe and no load wait. A
timeout there asks before the socket's 15 second deadline. That ask
carries a pending id. The socket tells the hook deny, with the pending
reason, because the hook cannot wait. If the socket deadline wins
before a result is stored, the reply is that same kind of ask. If the
hook process gives up with no pending id, the refusal says it timed
out awaiting a decision and the user can approve or retry. Timeouts
above the 12 second budget apply only on the native path. Deadlines,
shortest first: the hook decision budget (12s), the socket evaluate
(15s), the hook process deadline (18s), then the CLI settings timeout
(30s).

The call sees the tool name, redacted argv (at most 32 items, each cut
at 200 characters), path arguments named `file_path`, `path`, or
`notebook_path` (at most 16), the level, and short redacted user text
and bot description (each cut at 200). It does not see the environment,
the raw command, or file contents. An `/api/chat` URL is an Ollama chat
call. The user message is one JSON object, `{"call":{...}}`, and the
system prompt says every value in it is untrusted data. The body sets
`stream` false, `think` false, `truncate` false, and `shift` false.
`truncate` and `shift` false make an over-long prompt an error. A
non-2xx reply, including HTTP 400, is an ask. `format` is a JSON schema
whose required `verdict` is `allow`, `ask`, or `deny`. The first round may
also say `need_info`, with up to four path strings. A later round
cannot. Optional `reason_code` is `safe`, `unsafe`, `unsure`, or
`injection`. When `explain` is on, the schema adds an optional
`reason` string. That text is untrusted and is stored only on the
audit row. `additionalProperties` is false. `options` sends `num_ctx`
(default 4096, at most 8192), `temperature` 0, `seed` 7, and
`num_predict` (default 16, at most 48; when explain is on and the key
is unset, the default is 96 and the cap is 128). `keep_alive` defaults
to `30m`. `-1`, an integer number of seconds, or a Go duration is
accepted. A loopback path other than `/api/chat` and `/v1/systemone`
receives the context JSON at the top level and may include `model`
when one is set. The reply is one JSON
object, with an optional `reason_code`, and nothing after it, at most
8 KiB. The broker reads one byte past that cap. A longer body is an
ask and is not parsed. The grammar is not trusted. A bad, truncated,
oversized, or unknown reply is an ask. The audit stores the verdict
and the reason code. An Ollama chat reply is accepted when
`message.content` is that same object.

A URL whose path ends in `/v1/systemone` is an Ollama System One call.
The state is that same JSON object, sent as an object rather than a
string, with the same `keep_alive`. The questions ask for a verdict of
allow, ask, or deny and a reason code of safe, unsafe, unsure, or
injection. That path does not offer `need_info`. Reply scores are not
a threshold. The cold-start `/api/ps` probe stays on the chat path.

`need_info` is only the first reply. Each path must be one argument of
the command, must not be a secret name, and must stay inside the bot's
registered workspace. A request workspace or working directory is not
the read root. No registered workspace means no read. The broker
refuses a `.git` component or a bare-repo name ending in `.git`, a
hard link, and the other secret names, on the asked token and on the
cleaned workspace path. The byte budget is `(num_ctx - num_predict -
1536) * 2`, clamped to 0..64 KiB: 5088 at the defaults (4096/16), 4928
when explain raises `num_predict` to 96, and 13280 at 8192/16. Each
file is at most the smaller of 32 KiB and that budget. Over the budget,
the broker asks and does not send the read. A decider that does not
report a budget keeps 32 KiB per file and 64 KiB total. File text is
untrusted data in the user message. A second `need_info`, a refused
path, or any error asks. The audit records the path, the digest, and
the size. It does not record the bytes.

`num_ctx`, `temperature`, `num_predict`, `keep_alive`, and `timeout_cap`
are stored only from the managed policy file, same as `model_may_allow`.
A valid local value is ignored, and the daemon logs a warning. An
out-of-range value refuses startup and clears the decider. A call with
a bad shape asks and does not send HTTP. `timeout_cap`, when set, is
applied after the tier: a local timeout is at most 15 seconds, a
managed timeout is at most 60 seconds, and the cap can only lower
that. A cap above 15 seconds does not raise a local timeout. An
enabled timeout that is unset is 12 seconds. A bad
timeout string is still a load warning. A bad cap is not. A reload
that fails to load, including a non-loopback endpoint or a path
overlap, clears the live decider. `explain` may be set in either file.
A non-bool refuses startup. `load_timeout` is managed-only. A local-only
config stays at 0. The 30 second default is filled only when the managed
file has a `decision_model` section.

`model_may_allow` is stored only from the managed policy file. The same
key in the local file is ignored, and the daemon logs a warning. Keys
merge: a present key replaces that key. A managed file that sets only
`model_may_allow` does not clear a local endpoint or turn the model
off. When the flag is false, a model allow is an ask. When it is true,
a model allow of one command is an allow only for a literal, eligible,
non-compound command that is not critical, has no git risk, does not
name a protected or git-secret path, and is not a git command whose
table row writes or is hard, on Linux. Protected-path and
git-secret checks match the spelled token and its cleaned form, so
`.git/./config` is the same as `.git/config`. Any other single-command
allow is an ask. A git write stays an ask when the model says allow.

`static_allow_first` is stored only from the managed policy file. The
default is false. The same key in a user or bot policy file cannot turn
it on, and a local false cannot clear a managed true. The daemon logs a
warning when a local file sets it true. When the flag is false, an
enabled model stays terminal and does not fall through to the ceiling
or to read-only auto-allow. When it is true, Evaluate decides a ceiling
match or a read-only auto-allow before the model. The model can only
veto that allow. It cannot turn an ask or a deny into an allow, and
`model_may_allow` is a separate key that stays off unless managed
policy sets it. A pure `cat`, `ls`, or `head` of a workspace file, with
no redirect and no user text, skips the model. User text still asks the
model for a veto. If the model is unconfigured, unreachable, or times
out, only that pure shape stays allowed. Every other static candidate
asks.

A shell compound is split only on an unquoted `|` or `&&`. A leading
literal `cd` under `/work` may be peeled when the directory stays
inside the workspace. `;`, `||`, a redirection, a substitution, a
subshell, braces, a background job, a heredoc, a newline, or an
unbalanced quote is not split. The whole command then asks, and the
model is not called when a decider is installed. With no decider, that
command stays on the old path.

Guards run on every part first. A critical part, git risk, or a
non-literal word asks with no model call. When every part is in the
read-only table, including a stdin filter such as `grep -n x` or
`head -10`, the whole command is allowed with actor `auto_readonly`
and no model call. Otherwise one model call covers the whole command.
The call includes the parts and which of them already passed the
read-only table. An allow stands only when every part that is not
read-only is eligible. A model deny of a compound is an ask. A model
ask, a timeout, a transport error, or a bad reply is an ask and does
not fall through.

A timeout, a transport error, a non-2xx status, a non-loopback URL at
call time, or a reply that is not that object is an ask. That ask does
not fall through to the ceiling, to read-only auto-allow, or to an
allow rule. A model deny of one command stands only when the reason
code is unsafe or injection and the command is not a static workspace
read. Any other deny is an ask. The audit keeps the raw model verdict
and records `model_downgrade`. A failed audit
write on a model allow is a deny. One audit row records the parts and,
when a call happened, the model verdict, the prompt hash, and the
latency. Pinning the model digest is a follow-up.

A deny rule, the hard deny of credential output and hook-path changes,
a one-time human approval, and an ask rule still run first. The model
does not run for a resumed approval, and it does not run again for a
consumed one-time approval. The audit row uses source `model` and actor
`model`. The hook reason stays the usual deny or pending text. The
model reason is stored on the card.

## Risk levels

The shipped table is `builtin-2026-11-30.1`. The five levels are
`critical`, `high`, `medium`, `unclassified`, and `low`. Policy may
raise a level or repeat it. A lower level, or an unknown name, is a
startup error. A command the table does not list is `unclassified`.

| Level | What the table ships | Saved rule |
| --- | --- | --- |
| critical | `git config`, `git remote`, `gh auth`, `gh secret`, `gh ssh-key`, and a protected path | once only |
| high | `git push`, `gh pr merge`, and `gh` `api`, `alias`, `extension`, `config`, `variable`, `gpg-key`, `browse`. Non-shell `WebFetch`, `WebSearch`, `Task`, and `mcp__*` | bot, not global. `gh` rows above that are hard are once only |
| medium | git writes (`add`, `commit`, `checkout`, and the other write subcommands) and gh writes (`pr create`, `issue comment`, and the other write subcommands). Non-shell `Write`, `Edit`, `MultiEdit`, `NotebookEdit` | bot or global |
| low | git reads (`status`, `log`, `diff`, `show`, and the other read subcommands), gh reads (`pr view`, `issue list`, and the other read subcommands), `head`, `tail`, `wc`, `sort`, `uniq`, `cut`, `grep`, `jq`, `tr`, `nl`, `column`, `basename`, `dirname`, `tac`, `rev`, `paste`, `fold`, `expand` when the flags are in the filter table, `cat -n` with no file, print-only `sed`, and `cat`, `ls`, `rg`, `find` with in-workspace file arguments. `head`, `tail`, `wc`, and `grep` with a file argument in the workspace are low and not hard. Non-shell `Read`, `Glob`, `Grep` | bot or global |
| unclassified | any other command, including `ls` with no path, `pwd`, and `echo` | once only. Not a task grant |

`ls` with no path, `pwd`, and `echo` are unclassified. They are a hard
ask, once only. They are not task-grantable and not eligible for a bot
or global allow. `cat`, `ls`, `rg`, and `find` with a file argument
inside the workspace are low, so a task grant can cover that call.
The profile auto-allow list in `docs/cli-permissions.md` is a different
classifier.

## Read-only auto-allow

`auto_allow_readonly` allows a fixed set of read-only commands when
every path argument stays inside the bot workspace. The default is
false. The local policy file may set it. It does not require
`managed_path`, and it is not
`dangerouslyAllowAllPermissionRequestsUpThrough`.

```toml
[cli.permission]
auto_allow_readonly = true
```

The set is `cat`, `ls`, `head`, `tail`, `wc`, `grep`, and `rg` with
file arguments, `find` with its predicate allowlist, and git `status`.
Git `log`, `diff`, and `show` are in the set when they match the ceiling
git shapes: a diff or a show needs a non-content format, a show object
is a commit, and a bare diff or a bare show asks. Print-only `sed` is
`sed -n` with one print script, also written with `-e` or
`--expression`, and at most one file inside the workspace. Any other
sed form asks. Stdin filters with no file operand are `head`, `tail`,
`wc`, `sort`, `uniq`, `cut`, `grep`, `jq`, `tr`, `nl`, `column`,
`basename`, `dirname`, `tac`, `rev`, `paste`, `fold`, `expand`, and
`cat -n`. A positional the command uses as an output file asks. The
second operand of `uniq` is that output. An output flag asks, including
`sort -o`, `sort --output`, and `sort --temporary-directory`. `sed -i`
and `find -fprint` ask. `tr` takes one or two sets and no path. `gh`, git push,
`go test`, interpreters, network commands, and writes are not in the
set. A path outside the workspace asks. `/work` and `/work/...` are the
bot workspace. A file operand, including a bare name, is resolved before
that check. A symlink whose target is outside the workspace asks. A
missing ordinary file whose spelled path is inside stays a read. A
symlink that does not resolve asks. One leading
`cd /work` or `cd /work/<sub>` joined by `&&` is peeled, and every
remaining part must be in the set. A pipe is allowed only when every
part is in the set. A protected or secret path in any part asks. The
audit row is `decision=allow` and
`actor=auto_readonly`. A failed audit write does not allow. The
classifier can raise a level or time out. It cannot be the reason for
an allow. With the decision model enabled and `static_allow_first`
left at its default false, the model does not fall through to this
allow. A model failure asks. When managed policy sets
`static_allow_first`, this allow is decided before the model, and the
model can only veto it. A pure `cat`, `ls`, or `head` of a workspace
file with no redirect and no user text skips the model. If the model
is unavailable, only that pure shape stays allowed. Every other
candidate asks. The Linux literal check used by other
non-human allows still applies.

## Auto-approval ceiling

`dangerouslyAllowAllPermissionRequestsUpThrough` maps a bot id to a
ceiling: `low`, `medium`, `high`, or `critical`. Only the managed policy
file may set it. The same key in the local policy file is a startup
error. It does nothing unless `broker` is `hook`. It does not add a bot
to `broker_bots`. A ceiling for a bot that is not listed there is a
startup error, including when `broker_bots` is empty.

Level names are lowercase only. There is no case folding and no
trimming. `HIGH`, `Low`, and a padded name are startup errors.
`unclassified` is not a ceiling. Bot ids are stored lowercase. Two keys
that are the same id after that are a startup error.

The comparison is a strict rank: low is 1, medium is 2, high is 3, and
critical is 4. A lower rank does not cover a higher one. Unclassified,
an empty name, and any unknown name have no rank and are never covered.
The comparison uses the final level. That level is the shipped table,
then a policy raise, then a classifier raise, then a critical-path
check. A ceiling cannot skip one of those. A request at or below the
bot's ceiling is auto-approved with no card. A request above the
ceiling still asks. A critical request auto-approves only when the
ceiling is exactly `critical` and that level or a critical path is the
only reason, as below.

Evaluate order for this check is deny, then a hard deny of credential
output and of hook-path changes when a ceiling is set, then a one-time
human approval, then an ask rule, then the decision model when it is
enabled, then the ceiling. Read-only auto-allow, when its own knob is
on, is the next check after the model. It does not widen this ceiling.
The model does not run on a resumed approval. A model deny, a model
ask, and a model failure do not fall through to the ceiling or to
read-only auto-allow. That order is the default.
Managed `static_allow_first` (default false) runs a ceiling match or a
read-only auto-allow before the model. The model can veto that allow.
It cannot create an allow. With no model, only a pure `cat`, `ls`, or
`head` of a workspace file with no redirect is allowed on that path.
Every other static candidate asks. A model allow is an allow only when managed
`model_may_allow` is on and the command is a literal, eligible,
non-compound call that is not critical, has no git risk, does not
name a protected or git-secret path, and is not a git command whose
table row writes or is hard, on Linux. Any other model allow
is an ask. The veto path does not use `model_may_allow`: a model allow
there keeps the static actor, and a model ask or deny replaces it. A git write stays an ask when the model says allow. A one-time approval is consumed before
the ask rule, so the next identical call asks again. An ask rule still
wins over the ceiling and over the decision model, including a pattern
or legacy ask. It does not win over the hard deny.

These are never auto-approved: a deny rule, an ask rule, an unclassified
command, a parse error, a malformed or ambiguous command, a broker
error, a compound command with a part that has no known level, a
git-risk or a baseline drift, and a call that names the local or managed
policy file. See [Critical ceiling](#critical-ceiling) for the path
resolver and for what a critical ceiling still auto-approves.

## Critical ceiling

One resolver walks every ceiling path. It starts at the real workspace
root, or at the resolved working directory, and resolves each symlink
target against the parent it has already resolved. The hop cap is 40.
A seen-set refuses a loop. A dangling symlink is an error. A missing
final component that is not a symlink is a new file and stays eligible
when the rest of the checks pass. The walk keeps the bytes of each
component and each symlink target. It does not trim whitespace and it
does not turn a backslash into a slash. A NUL, or any other path that
cannot be a kernel name, is an error. Any walk error means the request
is not eligible for ceiling auto-approval. An unquoted backslash makes
the shell word not literal, so the command is not eligible either. A
quoted backslash stays in the word.

An existing regular file whose link count is above one is not
auto-approved. A regular file that is the same inode as an existing
sensitive file is not auto-approved either. That set is `.git/config`,
a file in `.git/hooks`, a policy file, a critical or protected file,
and a client-config file that is already on disk. An already-hardlinked
file, including a file under a pnpm `node_modules` tree, asks. The
broker is not the writer. A file can be replaced between this check and
the write. That window is an accepted residual. Closing it would mean
the daemon performs the write, with `openat` and `O_NOFOLLOW`, and
resolves the path again at the write. A write whose resolved path, or
the nearest existing parent, is on a different device than the
workspace root asks. On Linux the check also compares mount ids from
`/proc/self/mountinfo`. A bind on the same filesystem keeps the device
id and changes the mount id, so that write asks. If the mount table
cannot be read, the write asks. Darwin compares the device id only. The
same-inode check still covers an existing sensitive file. `git fetch`,
`git ls-remote`, `git clone`, and `git pull` ask when an argument
contains `ext::`, including when that remote is a single quoted word.

The spelled path and the resolved target are both checked. If either
one matches, the ceiling does not auto-approve at any level, including
critical:

- outside the workspace
- a protected path, compared case-insensitively
- a write of a path on the critical list
- the local or managed policy file, including a link to that file
- a git-sensitive path: any `.git` component (case-folded), a
  `objects`, `refs`, `hooks`, or `modules` component, or a final name
  of `HEAD`, `config`, `packed-refs`, `commondir`, `config.worktree`,
  `gitdir`, or `attributes` (case-folded). This does not wait until the
  directory already contains `HEAD`, `objects`, or `refs`
- client config that can run commands (case-folded): `.grok/`,
  `.claude/`, `.husky/`, `.lgb/`, `.vscode/tasks.json`,
  `.vscode/settings.json`, `.vscode/launch.json`,
  `.idea/runConfigurations/`, `.idea/workspace.xml`, `.envrc` and
  `.env` loader files, and `.devcontainer/`. A directory created by
  `git clone`, `git init`, `git mv`, `mkdir` (including `-p`),
  `install`, `cp`, `mv`, `ln`, or `rsync` uses this class on the spelled
  path and the resolved path. For that created directory, `.vscode` and
  `.idea` themselves count, including `.VSCode` and `.IDEA`.

A Glob `pattern` that contains `..` or `{`, starts with `~`, or is an
absolute path is refused before that walk. `git -C`, `--git-dir`, and
git whose working directory is not the workspace root are not
auto-approved. `>/dev/null` and `2>&1` stay eligible.

A hard ask or a request that is not eligible does not auto-approve,
including at a critical ceiling, unless the only reason is the critical
level or a critical path. These still ask when the ceiling is critical:
an unresolved or unknown program, a wrapper, a leading `cd`, a void
command, a read of a protected path, a git form that runs a command, a
non-shell path outside the workspace, and any other ineligible reason.
The git forms that run a command are refused on the ceiling side. The
classifier is unchanged, so a rule or a task grant keeps its current
eligibility when no ceiling applies. The ceiling does not use the
Linux-only allow choke that saved rules and task grants use.

Ceiling auto-approval of git is an allowlist. The only table is
`ceilingGitAllow` in `internal/permbroker/gitallow.go`. A subcommand
that is not a row asks, at every ceiling including critical. The shipped
classifier table above is a different list.

| Subcommand | Auto-approves when |
| --- | --- |
| `status` | the listed status flags only. `--untracked-files` / `-u`, `--ignored`, and `--find-renames` take an optional value only as `--flag=value` or an attached short form such as `-uall`. The next word is a pathspec. A pathspec that starts with `:`, contains `*`, `?`, or `[`, is absolute, or whose clean form is `.`, `..`, `/`, or a parent asks. A directory pathspec asks when it contains a credential or client-config file. Low |
| `log` | no `-p`, `--patch`, `-L`, `--ext-diff`, `--textconv`, or `--output`. `--pretty` and `--format` take an optional value only with `=`. A `%G` placeholder in that value asks. A named path prints commit subjects only, including `.env`. A magic, glob, absolute, or root pathspec asks. A directory pathspec asks when it contains a credential or client-config file. Low |
| `diff` | a non-content format (`--stat`, `--name-only`, `--name-status`, `--numstat`, `--shortstat`) and none of `--patch`, `-p`, `--no-index`, `--output`, `-L`, `--ext-diff`, or `--textconv`. A sensitive path asks. A magic, glob, absolute, or root pathspec asks. A directory pathspec asks when it contains a credential or client-config file. Bare `git diff` asks. Low |
| `show` | a non-patch format (`--stat`, `--name-only`, `--name-status`, `--no-patch`, `-s`) and every object is a confirmed commit. `HEAD`, `@`, and a strict `HEAD` or `@` form that uses only `^` and `~` are commits and do not run git. Any other branch, tag, or ref is auto-approved only when a read-only type check in the workspace repository reports a commit. A hex object id asks and is not looked up. A describe-style name (`<name>-<digits>-g<hex>`) asks before that check. A tag or ref that is not a commit asks. A tag that peels to a commit may auto-approve. `rev:path`, a magic, glob, or absolute pathspec, and a root pathspec ask. A directory pathspec asks when it contains a credential or client-config file. `--pretty` and `--format` take a value only with `=`. A `%G` placeholder in that value asks. Bare `git show <commit>` asks because it prints the patch. Low |
| `rev-parse` | the listed flags. No `rev:path`. A magic, glob, absolute, or root pathspec asks. A directory pathspec asks when it contains a credential or client-config file. Low |
| `ls-files` | the listed flags. A magic, glob, absolute, or root pathspec asks. A directory pathspec asks when it contains a credential or client-config file. Low |
| `blame` | a path that is not secret material. Secret names are the shared credential list below, plus `.env*` (including `.env.example`), `*.pem`, `*.key`, `id_*`, `.git/config`, and hooks. A magic, glob, absolute, or root pathspec asks. A directory pathspec asks when it contains a credential or client-config file. Low |
| `describe` | the listed flags. `--abbrev` takes a value only with `=`. `--match` still takes the next word. A magic, glob, absolute, or root pathspec asks. A directory pathspec asks when it contains a credential or client-config file. Low |
| `branch` | no arguments, or the list flags `--list`, `-l`, `-a`, `--all`, `-v`, `-vv`, `--verbose`, `-r`, `--remotes`. A positional pattern is allowed only with `--list` or `-l`. `-a` and `-r` need `--list` as well. `-v` or `-vv` with a name asks, because that creates a branch. No create or delete. Low |
| `tag` | `--list`, `-l`, or no arguments. Low |
| `remote` | no arguments. `-v`, `--verbose`, `-vv`, `show`, and `get-url` ask because they print remote URLs. Bare `git remote` is low on the ceiling. The shipped table still calls `git remote` critical |
| `add` | ordinary named pathspecs. An absolute pathspec asks, including a file inside the workspace. A pathspec that starts with `:`, contains a glob character, resolves to the work tree root or a parent, or is a symlink to that root asks. A directory asks when anything under it is a credential or a client-config / auto-run file (`.vscode/tasks.json`, `.claude/settings.json`, `.envrc`, `.mcp.json`, `.github/workflows`, and the same class). A directory that contains none of those may still auto-approve. If the directory cannot be inspected, add asks. No `-A`, `--all`, or `-u`. Medium. The path class still applies |
| `commit` | `-m` or `--message` only, plus ordinary pathspecs, including pathspecs after `--`. The same absolute, magic, glob, and root pathspecs ask. A directory that contains a credential or client-config / auto-run file asks. If the directory cannot be inspected, commit asks. No `--amend`, `-a`, `-F`, or `--no-verify`. Medium |

These ask at every ceiling because they can write work-tree files from
content: `apply` (including `--cached` and `--index`), `am`, `checkout`,
`switch`, `restore`, `merge`, `pull`, `rebase`, `cherry-pick`, `revert`,
`reset` (any), `stash` (any, including `pop` and `apply`), `mv`,
`read-tree` (any, including `-u`), `worktree add`, `clone`,
`submodule update`, `checkout-index`, and `sparse-checkout`. `git init`,
`git fetch`, `git push`, and any other unlisted subcommand ask too.

`mv`, `cp`, `install`, `ln`, and `rsync` into a client-config directory
ask. The destination is class-checked.

A path-valued flag is split on `=` and the value is resolved and
class-checked the same way as the next-argument form. The flags are
`--separate-git-dir`, `--template`, `--git-dir`, `--work-tree`,
`--output`, `--exec-path`, `--reference`, `--reference-if-able`, `-C`,
and `git config --file`.

These git reads ask: `git show rev:path`, `git show` of a blob id, a tag or
ref that is not a commit, a describe-style `<name>-<digits>-g<hex>` name, or
any object that is not a confirmed commit, any `git cat-file`, `git grep`
with no pathspec, `git grep` of a sensitive path, and `git log -p` or
`git diff` of a sensitive path. Sensitive paths are the shared credential
list (`.npmrc`, `.netrc`, `.pypirc`, `.git-credentials`, `.aws/*`,
`.ssh/*`, `.docker/*`, `.kube/*`, `credentials*`, `auth.json`, `cookies`,
and the token files below) plus `.env*` (including `.env.example`),
`*.pem`, `*.key`, `id_*`, `.git/config`, and `.git/hooks`. `git grep TOKEN`
with no path filter asks. `git log` without `-p` may name a secret path.
A `%G` placeholder in `--pretty` or `--format` asks. An optional git
value (`--pretty`, `--format`, `--abbrev`, `--untracked-files`, `-u`,
`--ignored`, `--find-renames`, and the same class) counts only when it
is attached with `=` or an attached short form. The next word stays a
positional.

Hard deny, only when a ceiling is set, is an exact argv match. It is
not a substring of a message or of another command. A bot with no
ceiling still gets the human approval prompt. The audit actor and source
are `ceiling_never_allow` and the severity is `critical`.

Credential output (`credential output is never allowed`):

- `gh auth token`, including flags such as `--hostname`
- `git credential fill`, `git credential approve`, and `git credential reject`
- `cat`, `head`, `tail`, `less`, and the Read tool, of a known token file.
  Git reads use this same list. The names are `id_rsa`, `id_ed25519`,
  `id_ecdsa`, `id_dsa`, `.netrc`, `.npmrc`, `.pypirc`,
  `.git-credentials`, `admin-token`, `github.token`, `auth.json`,
  `cookies`, a basename that starts with `credentials`, anything under
  `.aws`, `.ssh`, `.docker`, or `.kube`, `.config/git/credentials`,
  `hosts.yml` under a `gh` directory, `.env`, and `.env.*` other than
  `.env.example`, `.env.sample`, and `.env.template`

These ask and are not a hard deny: `gh auth status` (including `-t` and
`--show-token`), `gh auth login --with-token`, `gh secret list`,
`gh ssh-key list`, `cat .env.example`, a `*.pem` or `*.key` file,
`git credential-store`, and `git commit -m "core.hooksPath"`. `gh auth`,
`gh secret`, and `gh ssh-key` still do not auto-approve.

Hook-path changes (`hook path changes are never allowed`):

- `git config`, or `git -c` / `--config`, whose key is exactly `core.hooksPath`
- a write into `.git/hooks`, including a tool write and an output redirect onto that path
- a path-valued flag whose value is inside `.git/hooks`

A read of a hook path asks. A config value that is only the text
`core.hooksPath` is not a key. Wrappers ask and do not auto-approve:
`command`, `env`, `timeout`, `sh -c`, `printenv`, an input redirect, and
`cp`, `mv`, `ln`, or `tee` into `.git/hooks`. An environment assignment
of `core.hooksPath` asks through the git location check. It is not this
hard deny.

Non-shell tools use this table. A path is `file_path`, `path`, or
`notebook_path`. Every path must be inside the workspace. No path,
a protected path, or a policy path does not auto-approve. A write of a
critical path does not auto-approve at any ceiling. Anything not in the
table does not auto-approve.

| Tool | Level | Auto-approves when |
| --- | --- | --- |
| `Read`, `Glob`, `Grep` | low | every path is inside the workspace and is not protected or a policy file. A path on the critical list is critical and needs an exact critical ceiling. A Glob `pattern` that contains `..` or `{`, starts with `~`, or is absolute does not auto-approve |
| `Write`, `Edit`, `MultiEdit`, `NotebookEdit` | medium | every path is inside the workspace and is not protected, a policy file, a critical path, git-sensitive, or client config that can run commands. The spelled path and the resolved target are both checked |
| `WebFetch`, `WebSearch`, `Task`, `mcp__*`, any other tool | none | never |

A wildcard key such as `*`, a key that is not a UUID, an empty value,
an unknown level, and a value that is not a map are startup errors.

Write the map as a subtable in the managed policy file. A multi-line
inline table is not valid TOML 1.0.

```toml
[cli.permission]
broker = "hook"
broker_bots = ["00000000-0000-4000-8000-000000000000"]

[cli.permission.dangerouslyAllowAllPermissionRequestsUpThrough]
00000000-0000-4000-8000-000000000000 = "low"
```

Each auto-approval appends an audit row whose `source` is
`dangerously_allow_all_up_through`. The row's `level` is the final
level. `ceiling` is the bot's cap. The in-memory audit mirror records
the row only after that append succeeds. If the append fails, the
failure is written to the daemon log and the auto-approval is a deny.
The mirror does not keep the allow. A human ask does not depend on that
write.
Startup logs each configured bot id and its ceiling, and logs that the
ceiling is ignored when `broker` is not `hook`. A running daemon keeps
the ceilings from process start. Editing the file does not change them
until restart. A change to this key is reported as a restart key. `broker`
and `broker_bots` stay on the startup snapshot and are not restart keys.

A stricter row is:

```toml
[[cli.permission.risk]]
tool = "run_shell"   # shell, bash, and run_shell are the same name; empty means shell
argv = ["git", "status"]
level = "high"
```

## Rules file

Saved rules are `DATA_DIR/permbroker/rules.json` (mode `0600`, directory
mode `0700`). A row has an id, effect, scope, bot, argv or pattern,
kind (`exact`, `pattern`, or `legacy`; empty means exact), source,
whether an imported allow is still inactive, and created, last used,
and use count. `GET /api/permbroker/rules` lists them.
`DELETE /api/permbroker/rules/{id}` revokes one, including a
migrated legacy row. Revoke writes an audit row of ids and hashes,
bumps the ruleset, and the next evaluation asks again. The per-bot hook
socket cannot list or revoke.

## Rule migration

On startup the daemon copies each active profile permission rule into
the broker rules file. An exact command becomes an exact broker rule
with the same effect. A glob becomes a pattern only when every argv
that pattern matches also matched the original glob, and only when the
pattern syntax accepts it: the same number of tokens, `*` is one whole
token and is not a flag or a path separator, the first and last tokens
are literal, `*` is not inside a word, and the first token is not a
wrapper or interpreter. Anything else is a read-only legacy row. The
legacy allow keeps the original glob and does not grow to a longer
argv. Confirmed legacy allows match less than before: a legacy glob such as `git log*` now matches `git log` but not `git log --oneline`; add a pattern rule to cover more. An allow, whether pattern or legacy, never covers a critical
command, a compound, or a wrapper. A legacy or pattern allow copied
from a profile rule is stored inactive (`active` false,
`needs_confirm` true) and does not allow. A matching call asks until
an admin confirms that row with
`POST /api/permbroker/rules/{id}/confirm`. An exact command copied from
a profile rule, and an exact rule the broker saved, stays active.
Confirm writes an audit row with the id and a hash and bumps the
ruleset. A legacy deny or ask still matches, and its `*` may cross a
slash. Pattern syntax is unchanged: `*` is one non-flag token and does
not cross a slash. A task grant may cover a compound only when every
part is granted and none of those parts is a hard ask. A saved rule
does not. Each new row records source `migrated` and the original
text, and one audit row is written. The ruleset bumps once per batch.
The profile source is not deleted. A second start does not add
duplicates.

## Admin API

These routes require an admin token. When none is configured the
response is 403 `{"error":"admin token required"}`. Live mode with a
CLI backend and no `AUTH_TOKEN` writes `DATA_DIR/admin-token` and uses
that token. When a token is configured, a missing credential is 401 and
a live run token is 403. The same gate covers the non-broker permission
routes (the decision, the pending lists, and the durable
permission-rule routes). Auth is the registered route. A path that is
not one of those routes is not a broker handler. Routes that are not
permission routes stay open when no admin token is configured. Every
state-changing `/api` route (POST, PUT, PATCH, DELETE) uses the host
allowlist and the same cross-site check (`Sec-Fetch-Site` and
`Origin`). Those routes require `Content-Type: application/json` (a
parameter such as `charset` is allowed). Another type, or a missing
type on a request with a body, is 415. A DELETE with an empty body may
omit Content-Type. Non-broker permission writes still require a JSON
body: empty or non-JSON is 400. `POST /api/mcp/permission` and
`POST /api/mcp/permission/{token}` authenticate by token for the CLI
MCP client and do not require JSON Content-Type. `POST /api/stt`
accepts `application/octet-stream` audio and keeps its origin check.

- `GET /api/permbroker/pending` lists open items. Command text is redacted.
  Each item includes `bot_name`, `level`, `hard_ask`, `eligible`,
  `compound`, `allowed_scopes`, `parts`, `operators`, `advisory`,
  `task_text`, `suggest_always`, `critical_reason`, and `git_reason`.
  `allowed_scopes` is the subset of `once`, `task`, `bot`, and `global`
  that this item can take. Critical is `once`. A hard compound is
  `once`. A command that is not literal words is `once` only. High and
  unclassified omit `global`. `git_reason` is set when a git baseline
  changed. `parts` lists each
  command with `argv`, `raw`, `granted_for_task`, and `has_bot_rule`.
  `advisory` is `{text, source, checked}`. `task_text` is the user
  message that started the task, redacted and cut at 200 characters.
  `suggest_always` is true on a low or medium, non-compound command
  after two earlier human approvals of that same command within 24
  hours. Those approvals are `once`, `task`, `bot`, or `global`. The
  open item is not counted. The count is kept in memory.
  `critical_reason` is card copy when a path made the level critical,
  for example `Reads outside the workspace: /` or `Touches your home
  directory`. The level stays critical. `created_at` is the age.
  The response also includes `batches`, one entry per bot and run
  (`batch_id`, `bot_id`, `run_id`, `ids`). Each item has `batch_id`.
  An item with an empty `run_id` is its own batch.
- `POST /api/permbroker/pending/{id}` with `{"decision":"approve","scope":"once"}`
  or `"decision":"deny"`. `scope` is `once`, `task`, `bot`, or `global`.
  A deny does not end the run.
- `POST /api/permbroker/pending/deny-all` with `{"ids":["..."]}` denies
  those items. An empty body or `{"ids":[]}` is 400 and denies nothing.
  A stale or unknown id is skipped. The response is 200 with `results`
  (`id`, `ok`, `error`), `ok_count`, `skipped`, and `denied`. One stale
  id does not refuse the rest.
- `POST /api/permbroker/pending/approve-all` uses the same body and the
  same per-item result, with `approved` instead of `denied`. Each
  accepted id is approved once. A critical item, or an item with
  `git_reason`, is skipped and stays pending. It is not approved by
  approve-all.
- `POST /api/permbroker/hook/repin` records the current hook file as the
  pin. Policy publish does not do this. The call is audited. A hook that
  is missing or not safe to run is refused and the old pin stays.
- `POST /api/permbroker/rules/{id}/confirm` activates one imported allow
  that is waiting for review. The call is audited with the id and a
  hash, and it bumps the ruleset. A row that is already active is refused.
  A legacy allow that can never match returns 400
  `{"error":"...","code":"never_matches"}`. The rules list includes
  `confirmable`, and `never_reason` when the row cannot match.
- `POST /api/permbroker/bots/{id}/git-baseline` records that bot's git
  baseline again. It does not bump the ruleset. The call is audited
  with the bot id.
- `GET /api/permbroker/rules` lists saved rules and current task grants.
  A rule includes `kind` (`exact`, `pattern`, or `legacy`), `effect`,
  `scope`, `bot_id`, `source_line`, `last_used_at`, `confirmable`, and
  `never_reason` when set. `task_grants`
  lists each live grant with `argv`, `raw`, `task_text`, and `expires`.
- `POST /api/permbroker/rules` creates a rule.
  `{"kind":"exact"|"pattern","argv":[...],"pattern":"...","scope":"bot"|"global","bot_id":"...","effect":"allow"|"ask"|"deny"}`.
  An exact rule that contains a shell operator is 400
  `{"error":"...","code":"operators"}`. A pattern uses the same checks
  as validate and returns 400 with `code` one of `trailing_wildcard`,
  `wrapper`, `flag_star`, `star_in_word`, `star_first`, or `operators`.
  An allow pattern does not cover a critical command or a compound when
  it matches. An exact or pattern allow whose command cannot be allowed
  by a rule returns 400 with `code` `never_matches`. A deny of a
  critical command is stored. The call uses the same origin check as
  the other broker posts.
- `POST /api/permbroker/rules/{id}/replace` stores the new rule, then
  revokes the old one. The body is the same shape as create. When both
  succeed the response is 200 with `created` and `revoked` true. When
  the new rule is stored and the revoke fails, both rules stay and the
  response is 207 with `created`, `revoked` false, and `error`.
- `POST /api/permbroker/patterns/validate` with `{"pattern":"..."}`
  returns `{"ok":true|false,"code":"...","message":"..."}`. A pattern
  that fails is still HTTP 200.
- `GET /api/permbroker/patterns/wrappers` returns the wrapper and
  interpreter names the validator uses.
- `POST /api/permbroker/patterns/preview` scores the last 50 evaluated
  requests in that scope against a draft. The body is the same shape as
  create. A bot scope uses that bot's ring. A global scope merges the
  rings and keeps the newest 50. Each row has redacted `argv`, `level`,
  `compound`, `time`, and `outcome`: `would_allow`, `would_ask`,
  `would_deny`, `still_asks_compound`, `still_asks_critical`, or
  `no_match`. A miss may set `reason` to `flag_in_star`, `extra_word`,
  or `missing_word`. `summary` counts every outcome, including zeros.
- `GET /api/permbroker/risk-tables` returns `{version, builtin, stricter}`.
  Each builtin row is `{level, matches, applies_to}`. A stricter row
  also has `raised_from`. The call does not write.
- `GET /api/permbroker/recent` returns the last 50 finished outcomes,
  newest first, redacted. `kind` is `allowed_by_rule` (with the rule
  id), `allowed_by_task_grant` (with a parts count), `denied_by_rule`,
  `approved`, `denied`, or `expired`. An open ask is not in this list.
- `DELETE /api/permbroker/rules/{id}` revokes one saved rule, including a
  read-only legacy row. The call is audited with the action and the id.

The socket accepts only `evaluate`. Approve, deny, create-rule, list, and
revoke on the socket are denies and do not change state.

`GET /api/permbroker/pending` returns the open items. Command text is
redacted. One item looks like:

```json
{
  "pending": [
    {
      "id": "p_example",
      "bot_id": "bot-id",
      "session_id": "sess",
      "run_id": "run",
      "task_id": "task",
      "tool": "shell",
      "argv": ["git", "status"],
      "command": "git status",
      "cwd": "/work",
      "level": "low",
      "hard_ask": false,
      "eligible": true,
      "allowed_scopes": ["once", "task", "bot", "global"],
      "parts": [
        {
          "argv": ["git", "status"],
          "raw": "git status",
          "granted_for_task": false,
          "has_bot_rule": false
        }
      ],
      "operators": [],
      "advisory": {"text": "", "source": "table", "checked": false},
      "task_text": "",
      "suggest_always": false,
      "critical_reason": "",
      "bot_name": "Ada",
      "input_hash": "0123456789abcdef",
      "created_at": "2026-10-30T00:00:00Z",
      "ruleset": 1
    }
  ]
}
```

On a host that is already on the allowlist, with the admin token in
`LGB_ADMIN_TOKEN`:

```sh
curl -sS -H "Authorization: Bearer $LGB_ADMIN_TOKEN" \
  "https://myhost.tailnet-example.ts.net/api/permbroker/pending"
curl -sS -X POST -H "Authorization: Bearer $LGB_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"decision":"approve","scope":"once"}' \
  "https://myhost.tailnet-example.ts.net/api/permbroker/pending/p_example"
curl -sS -H "Authorization: Bearer $LGB_ADMIN_TOKEN" \
  "https://myhost.tailnet-example.ts.net/api/permbroker/rules"
curl -sS -X DELETE -H "Authorization: Bearer $LGB_ADMIN_TOKEN" \
  "https://myhost.tailnet-example.ts.net/api/permbroker/rules/r_example"
curl -sS -X POST -H "Authorization: Bearer $LGB_ADMIN_TOKEN" \
  -H "Content-Type: application/json" -d '{}' \
  "https://myhost.tailnet-example.ts.net/api/permbroker/rules/r_example/confirm"
curl -sS -X POST -H "Authorization: Bearer $LGB_ADMIN_TOKEN" \
  -H "Content-Type: application/json" -d '{}' \
  "https://myhost.tailnet-example.ts.net/api/permbroker/bots/bot-id/git-baseline"
```

The broker flag is daemon-wide. `broker_bots` only limits which bots use
it. An empty list means every bot.

## Pages

HTML responses, including `/`, `/rules`, `/login`, and the signed-out
page, send `Content-Security-Policy: default-src 'self'; frame-ancestors
'none'; base-uri 'none'; form-action 'self'` and `X-Content-Type-Options: nosniff`. Scripts
and styles are same-origin files: `/theme.js`, `/app.css`, and
`/app.js`. The theme script loads from `/theme.js` before the page
paints. A `*` in a pattern stands for exactly one word and cannot be
last.

Browser notifications are sent only for a critical pending item, and
only when the tab is hidden and notification permission is on.

## Audit

The daemon appends redacted rows to `DATA_DIR/permbroker/audit.jsonl`
(mode 0600) with a hash chain. Hook transport failures are not rows,
because the daemon did not make the decision. An approve, a deny, and
each item of a deny-all append a row when the decision is stored. A rule
save does the same. The row records the actor, the decision, the scope
when there is one, and the pending id when there is one. The mirror row
in the daemon audit log, when that log is enabled, is a short
`permbroker` event. Secrets in commands are redacted before they are stored.

## How to test

From the repo root:

```sh
gofmt -l .
go vet ./...
go test -race ./...
go test -v ./web/... | grep -i skip
```

`gofmt -l` prints nothing. The fail-closed tests are named `TestGolden_*`:

- daemon stopped
- an unusable hook refuses the turn before the CLI starts
- daemon hangs past the hook deadline
- hook killed (the fake CLI treats SIGKILL as a non-blocking hook error;
  `onFailure` `block` denies a Read, and the tool marker is absent)
- hook over the CLI timeout (same block, without waiting 30 seconds)
- an older Claude release refuses the turn before the CLI starts
- the version check uses the Claude binary on the launch PATH
- a hook binary that changes after startup refuses the turn before the CLI starts
- a hook that was not pinned when policy loaded refuses the turn
- with the daemon critical paths set, a benign command can be approved once, granted for the task, or saved as a bot rule
- a command that touches a critical path stays critical
- a deadline that wins before the result is stored records an ask with a pending id and leaves a one-time approval unused
- a deadline after the token was taken either returns the stored result or puts the token back and asks
- risky git config is a hard ask for run_shell as well as Claude git
- the shell jail binds the bot directory, and the Claude deny list names the hook, settings, permbroker, and the token file
- only an admin repin records a changed hook
- a hook that changes during a turn ends the run
- the launch executes the Claude path the version check accepted
- allowed-tools aliases are refused on a broker launch
- garbage, empty, unknown, and oversized verdicts
- ask, approve, identical retry once
- second retry, and a different argv, cwd, or session, blocked
- project and user Claude settings ignored
- jail socket cannot approve or create a rule
- deny lets the run continue
- classifier only escalates
- policy cannot lower a shipped level
- critical and compound commands cannot be saved as bot or global rules
- parsing bypasses stay denied when a literal allow rule or task grant exists
- a task grant covers a compound only when every part is granted
- a task grant ends on the next user message and after 4 hours
- one argv rule applies to Claude Bash and run_shell
- a deny rule beats a task grant
- a critical part inside a granted compound still asks
- another bot's workspace is outside this bot
- risky git config is a hard ask for Claude git
- writes under `.git/info/`, `.gitmodules`, and `~/.config/git/` ask
- a classifier allow does not allow, and the guard is false without per-bot context
- a non-literal command still asks when a bot allow or a task grant matches
- a non-literal command can be approved only once
- an old git baseline whose files still match is re-recorded and audited as upgrade; a real change asks with git_reason
- a task grant matches the raw cwd and the same task id
- deny-all and approve-all take an ids list, skip a stale id, and return per-item results
- confirming a legacy allow that cannot match returns never_matches; an ineligible allow is refused the same way; a deny of a critical command is stored
- a model raise to high makes an existing bot or global allow ask
- a symlinked directory that contains .gitattributes asks
- pages send the content security policy and nosniff headers
- replacing a rule keeps both when the revoke fails
- auto-allow asks when the OS is not Linux; a deny still denies
- a classifier reply cannot lower a level, and it cannot allow a compound, critical, git-risk, non-literal, or ineligible command
- a decision model is off unless policy enables it; a deny, an ask, a timeout, bad JSON, and a non-loopback URL do not fall through; a model allow is an ask unless managed `model_may_allow` is on and the command may be allowed; a git command whose table row writes or is hard stays an ask; a deny rule, a one-time approval, and an ask rule win without calling the model
- `static_allow_first` is managed-only and defaults to false; when it is on, a ceiling or read-only allow is decided before the model and the model can only veto; a pure cat, ls, or head with no redirect and no user text skips the model; with no model only that pure shape is allowed
- a nested `.gitattributes` or the system git config asks the same way as the root attributes file
- broker routes and the other permission routes require an admin token, including when none is configured
- resolved critical-path forms, including a relative `cd`, a symlink, and a glob
- once-tokens and task grants expire at `approval_ttl`; pending items do not
- a same-uid process that is not the hook under the launched CLI is denied
- a once-token cwd matches the canonical directory
- profile rules migrate once and do not allow a critical command
- a pattern is token for token; a star is one argv token and is not a flag
- migration stores a pattern only when it is a subset of the original glob
- a legacy or pattern allow does not cover a wrapper, a critical command, or a compound
- a task grant covers a compound only when every part is granted and none is a hard ask
- a single deny and deny-all leave the run `done` on Ollama, Grok, and Claude
- listing and revoking rules is admin-only and takes effect on the next evaluation
- native file tools stay inside that bot's directory

The fake Claude enters hook mode only when `--settings` contains a
PreToolUse command. Launches that still set `disableAllHooks` keep the
previous permission-host behaviour.
