# Git-risk approvals are resume binds, and stock host git-lfs is not a hard ask

A native approval whose pending item has a non-empty `GitReason` is a one-shot resume bind, same as a native critical approval. `pendingItem` does not store `GitRisk`. `GitReason` is the sentence, including baseline drift. `consumeBind` accepts the bind when the resumed inspection has `LevelCritical` or a non-empty `GitRisk`. `takeToken` still refuses both, so a plain retry cannot spend the approval. Hook-origin git-risk approvals stay once-tokens and remain unusable through `takeToken`.

The risk scan still reads the system git config and each home's `.gitconfig` and `.config/git/config`. On those three paths only, the stock `filter.lfs` values (`clean`/`smudge`/`process`/`required` exactly as git-lfs writes them) are not a hard ask. Any other filter section or value, repo config, `config.worktree`, attribute files, includes, `core.fsmonitor`, `core.hooksPath`, `core.sshCommand`, and the rest of the risky keys still ask. A later change to a host file still asks through baseline drift. `credential.<url>.helper` was already not a hard ask; do not start flagging it as part of this exception.

`git --version`, `git version`, and those two with only `--build-options` exec the real git before the wrapper appends `-c`. Any other shape, including `--exec-path` and `-C`, stays on the probe path.
