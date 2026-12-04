# Worktree git config is scanned with the repo config

`git log`, `git diff`, and `git show` can auto-allow. The risk scan for the workspace root reads `<git-dir>/config.worktree` the same way it reads `<git-dir>/config`. That name is also a protected path, and a write of `.git/config.worktree` is blocked with `.git/config`.

The jail git wrapper pins `gpg.program`, `gpg.openpgp.program`, `gpg.x509.program`, `gpg.ssh.program`, and `log.showSignature` off for those commands. A print-only `sed` test has to include a script that is not a single print address, a print with no `-n`, and a file operand of `-` that exists in the workspace. A redirect such as `cat README.md > out.txt` asks.
