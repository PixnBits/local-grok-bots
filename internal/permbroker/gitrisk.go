package permbroker

import (
	iofs "io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// gitConfigRisk reports a git config key, attribute driver, or hook that
// makes a git command ask. Claude Bash and run_shell both use it. The
// scan reads the bot repo, included files, attribute files, hooks in the
// git directory, the bot and user git config, and the managed environment
// stored for that bot. A missing file is not itself a reason. The stock
// git-lfs filter keys on the system git config and on each home's
// .gitconfig and .config/git/config are not a reason. Any other filter,
// and every repo or worktree filter, still is.
func gitConfigRisk(ws string, homes, env []string) string {
	return gitConfigRiskExtra(ws, homes, env, nil)
}

func gitConfigRiskExtra(ws string, homes, env []string, extra []string) string {
	seen := map[string]bool{}
	var files []string
	if strings.TrimSpace(ws) != "" {
		files = append(files, gitConfigPath(ws))
		if dir, ok := gitDir(ws); ok {
			files = append(files, filepath.Join(dir, "info", "attributes"))
			// config.worktree is scanned for the workspace root. Extra
			// directories already scan that name in scanWorkTreeGit.
			files = append(files, filepath.Join(dir, "config.worktree"))
		}
		rels, capped := listGitAttributes(ws)
		if capped {
			return "cap"
		}
		for _, rel := range rels {
			files = append(files, filepath.Join(ws, rel))
		}
	}
	files = append(files, systemGitconfig)
	for _, home := range homes {
		home = strings.TrimSpace(home)
		if home == "" {
			continue
		}
		files = append(files,
			filepath.Join(home, ".gitconfig"),
			filepath.Join(home, ".config", "git", "config"),
			filepath.Join(home, ".config", "git", "attributes"),
		)
	}
	for _, f := range files {
		if why := scanGitFile(f, seen, 0, homes, false); why != "" {
			return why
		}
	}
	if why := scanGitEnv(env, seen, homes); why != "" {
		return why
	}
	if strings.TrimSpace(ws) != "" {
		if why := gitHookRisk(ws); why != "" {
			return why
		}
		if why := symlinkAttrRisk(ws); why != "" {
			return why
		}
		if why := scanNestedGitDirs(ws, seen, homes); why != "" {
			return why
		}
	}
	for _, dir := range extra {
		if why := scanWorkTreeGit(dir, seen, homes); why != "" {
			return why
		}
	}
	if why := gitLocationEnv(env); why != "" {
		return why
	}
	return ""
}

func gitCommandDirs(argv []string, cwd, ws string) []string {
	if len(argv) == 0 || baseName(argv[0]) != "git" {
		return nil
	}
	var out []string
	cur := cwd
	if cur == "" {
		cur = ws
	}
	args := argv[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || !strings.HasPrefix(a, "-") {
			break
		}
		name, val, has := splitFlag(a)
		add := func(p string) {
			p = strings.TrimSpace(p)
			if p == "" {
				return
			}
			if !filepath.IsAbs(p) {
				if cur == "" {
					return
				}
				p = filepath.Join(cur, p)
			}
			p = filepath.Clean(p)
			out = append(out, p)
			if name == "-C" {
				cur = p
			}
		}
		switch name {
		case "-C", "--git-dir":
			if has {
				add(val)
			} else if i+1 < len(args) {
				i++
				add(args[i])
			}
		default:
			if gitOptionSkipsNext(a) {
				i++
			}
		}
	}
	return out
}

func scanWorkTreeGit(dir string, seen map[string]bool, homes []string) string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return ""
	}
	if why := scanGitFile(gitConfigPath(dir), seen, 0, homes, false); why != "" {
		return why
	}
	if gd, ok := gitDir(dir); ok {
		if why := scanGitFile(filepath.Join(gd, "info", "attributes"), seen, 0, homes, false); why != "" {
			return why
		}
		if why := scanGitFile(filepath.Join(gd, "config.worktree"), seen, 0, homes, false); why != "" {
			return why
		}
		if why := gitHookRiskDir(gd); why != "" {
			return why
		}
		return ""
	}
	if dirLooksLikeGit(dir) {
		if why := scanGitFile(filepath.Join(dir, "config"), seen, 0, homes, false); why != "" {
			return why
		}
		if why := gitHookRiskDir(dir); why != "" {
			return why
		}
	}
	return ""
}

func scanNestedGitDirs(ws string, seen map[string]bool, homes []string) string {
	n := 0
	walk := func(root string) string {
		if _, err := os.Lstat(root); err != nil {
			return ""
		}
		var why string
		_ = filepath.WalkDir(root, func(path string, d iofs.DirEntry, err error) error {
			if err != nil || why != "" {
				why = "cap"
				return iofs.SkipAll
			}
			rel, relErr := filepath.Rel(root, path)
			if relErr != nil {
				why = "cap"
				return iofs.SkipAll
			}
			depth := 0
			if rel != "." {
				depth = strings.Count(rel, string(os.PathSeparator))
			}
			if d.IsDir() {
				if depth > gitAttrMaxDepth {
					why = "cap"
					return iofs.SkipDir
				}
				if d.Name() == "hooks" {
					if h := gitHookRiskDir(filepath.Dir(path)); h != "" {
						why = h
						return iofs.SkipAll
					}
				}
				return nil
			}
			name := d.Name()
			if name == "gitdir" {
				if w := scanGitdirPointer(path, filepath.Dir(path), seen, homes); w != "" {
					why = w
					return iofs.SkipAll
				}
				return nil
			}
			if name != "config" && name != "config.worktree" {
				return nil
			}
			n++
			if n > gitAttrMaxFiles {
				why = "cap"
				return iofs.SkipAll
			}
			if w := scanGitFile(path, seen, 0, homes, false); w != "" {
				why = w
				return iofs.SkipAll
			}
			return nil
		})
		return why
	}
	if why := walk(filepath.Join(ws, ".git", "modules")); why != "" {
		return why
	}
	if why := walk(filepath.Join(ws, ".git", "worktrees")); why != "" {
		return why
	}
	for _, p := range submodulePaths(ws) {
		if why := scanWorkTreeGit(filepath.Join(ws, p), seen, homes); why != "" {
			return why
		}
	}
	if why := scanLooseGitDirs(ws, seen, homes); why != "" {
		return why
	}
	return ""
}

// scanLooseGitDirs scans a nested git dir or gitfile that is not the
// workspace root and is not listed in .gitmodules. The walk does not
// enter a .git directory. The file cap is gitAttrMaxFiles.
func scanLooseGitDirs(ws string, seen map[string]bool, homes []string) string {
	ws = filepath.Clean(strings.TrimSpace(ws))
	if ws == "" {
		return ""
	}
	st, err := os.Stat(ws)
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		return "cap"
	}
	if !st.IsDir() {
		return ""
	}
	n := 0
	var why string
	_ = filepath.WalkDir(ws, func(path string, d iofs.DirEntry, err error) error {
		if err != nil || why != "" {
			why = "cap"
			return iofs.SkipAll
		}
		rel, relErr := filepath.Rel(ws, path)
		if relErr != nil {
			why = "cap"
			return iofs.SkipAll
		}
		depth := 0
		if rel != "." {
			depth = strings.Count(rel, string(os.PathSeparator))
		}
		if d.Name() == ".git" && rel != ".git" {
			n++
			if n > gitAttrMaxFiles {
				why = "cap"
				return iofs.SkipAll
			}
			if w := scanWorkTreeGit(filepath.Dir(path), seen, homes); w != "" {
				why = w
				return iofs.SkipAll
			}
			if d.IsDir() {
				return iofs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return iofs.SkipDir
			}
			if depth > gitAttrMaxDepth {
				why = "cap"
				return iofs.SkipDir
			}
		}
		return nil
	})
	return why
}

func scanGitdirPointer(path, base string, seen map[string]bool, homes []string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(string(b))
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if line == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(line), "gitdir:") {
		line = strings.TrimSpace(line[len("gitdir:"):])
	}
	line = strings.Trim(line, `"'`)
	if line == "" {
		return ""
	}
	if !filepath.IsAbs(line) {
		line = filepath.Join(base, line)
	}
	line = filepath.Clean(line)
	st, err := os.Lstat(line)
	if err != nil {
		return scanWorkTreeGit(line, seen, homes)
	}
	if st.Mode().IsRegular() {
		if dir, ok := gitdirFile(line, filepath.Dir(line)); ok {
			return scanWorkTreeGit(dir, seen, homes)
		}
		return scanWorkTreeGit(filepath.Dir(line), seen, homes)
	}
	return scanWorkTreeGit(line, seen, homes)
}

func submodulePaths(ws string) []string {
	b, err := os.ReadFile(filepath.Join(ws, ".gitmodules"))
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		key, val, ok := splitKV(strings.TrimSpace(line))
		if !ok || key != "path" || val == "" {
			continue
		}
		if strings.Contains(val, "..") {
			continue
		}
		out = append(out, val)
		if len(out) >= gitAttrMaxFiles {
			break
		}
	}
	return out
}

// gitRiskReason is the card text for a git-risk hard ask that is not
// baseline drift. Drift keeps its own sentence.
func gitRiskReason(why string) string {
	switch why {
	case "filter":
		return "A .gitattributes file sets a filter"
	case "diff":
		return "A .gitattributes file sets a diff driver"
	case "merge":
		return "A .gitattributes file sets a merge driver"
	case "cap":
		return "Too many git attribute files to review"
	default:
		if why == "" {
			return ""
		}
		if gitLocationName(why) {
			return why + " is set"
		}
		return "Git config sets " + why
	}
}

// gitDir is the git directory for ws. A gitdir file is resolved. A
// symlink or a real directory uses that .git path. core.hooksPath is
// not consulted.
func gitDir(ws string) (string, bool) {
	p := filepath.Join(ws, ".git")
	st, err := os.Lstat(p)
	if err != nil {
		return "", false
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return p, true
	}
	if st.Mode().IsRegular() {
		if dir, ok := gitdirFile(p, ws); ok {
			return dir, true
		}
		return "", false
	}
	if st.IsDir() {
		return p, true
	}
	return "", false
}

func gitdirFile(path, ws string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	line := strings.TrimSpace(string(b))
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if !strings.HasPrefix(strings.ToLower(line), "gitdir:") {
		return "", false
	}
	dir := strings.TrimSpace(line[len("gitdir:"):])
	dir = strings.Trim(dir, `"'`)
	if dir == "" {
		return "", false
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(ws, dir)
	}
	return filepath.Clean(dir), true
}

func gitConfigPath(ws string) string {
	if dir, ok := gitDir(ws); ok {
		return filepath.Join(dir, "config")
	}
	return filepath.Join(ws, ".git", "config")
}

func scanGitFile(path string, seen map[string]bool, depth int, homes []string, missingIsInclude bool) string {
	if depth > 8 {
		return "include"
	}
	abs := path
	if a, err := filepath.Abs(path); err == nil {
		abs = a
	}
	abs = filepath.Clean(abs)
	if seen[abs] {
		if missingIsInclude {
			return "include"
		}
		return ""
	}
	b, err := os.ReadFile(abs)
	if err != nil {
		if missingIsInclude {
			return "include"
		}
		return ""
	}
	seen[abs] = true
	if isAttrPath(abs) {
		if why := scanAttr(b); why != "" {
			return why
		}
	}
	return scanConfig(b, filepath.Dir(abs), seen, depth, homes, hostLevelGitConfig(abs, homes))
}

// hostLevelGitConfig is a system or home git config file. Repo config,
// worktree config, attribute files, and included files are not host files
// even when they contain the same filter.lfs keys. An include of another
// path is still scanned as that path.
func hostLevelGitConfig(abs string, homes []string) bool {
	if sameCleanPath(abs, systemGitconfig) {
		return true
	}
	for _, home := range homes {
		home = strings.TrimSpace(home)
		if home == "" {
			continue
		}
		if sameCleanPath(abs, filepath.Join(home, ".gitconfig")) || sameCleanPath(abs, filepath.Join(home, ".config", "git", "config")) {
			return true
		}
	}
	return false
}

func sameCleanPath(abs, other string) bool {
	other = strings.TrimSpace(other)
	if other == "" {
		return false
	}
	got, err := filepath.Abs(other)
	if err != nil {
		return false
	}
	return filepath.Clean(abs) == filepath.Clean(got)
}

// stockHostLFS is the git-lfs filter block written by a normal install.
// The values are exact. A different program, a different filter name, or
// an extra key still asks.
func stockHostLFS(section, sub, key, val string) bool {
	if section != "filter" || sub != "lfs" {
		return false
	}
	switch key {
	case "clean":
		return val == "git-lfs clean -- %f"
	case "smudge":
		return val == "git-lfs smudge -- %f"
	case "process":
		return val == "git-lfs filter-process"
	case "required":
		return val == "true"
	default:
		return false
	}
}

func isAttrPath(path string) bool {
	base := filepath.Base(path)
	return base == ".gitattributes" || base == "attributes"
}

// scanAttr flags an attribute that names a diff, merge, or filter driver.
// A bare diff, -diff, or binary attribute is not a driver name.
func scanAttr(b []byte) string {
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		for _, tok := range fields[1:] {
			if why := attrDriver(tok); why != "" {
				return why
			}
		}
	}
	return ""
}

func attrDriver(tok string) string {
	tok = strings.TrimSpace(tok)
	if tok == "" || strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "!") {
		return ""
	}
	name, val, ok := strings.Cut(tok, "=")
	if !ok || strings.Trim(val, `"'`) == "" {
		return ""
	}
	switch strings.ToLower(name) {
	case "diff", "merge", "filter":
		return strings.ToLower(name)
	default:
		return ""
	}
}

func scanAttrPath(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return scanAttr(b)
}

func stripConfigBOM(b []byte) []byte {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return b[3:]
	}
	return b
}

func scanConfig(b []byte, dir string, seen map[string]bool, depth int, homes []string, host bool) string {
	b = stripConfigBOM(b)
	section := ""
	sub := ""
	var includes []string
	includeKind := "include"
	applyKey := func(key, val string) string {
		if why := riskyConfig(section, sub, key, val); why != "" {
			if host && stockHostLFS(section, sub, key, val) {
				return ""
			}
			if why == "core.attributesFile" {
				if awhy := scanAttrPath(resolveInclude(val, dir, homes)); awhy != "" {
					return awhy
				}
			}
			return why
		}
		if key == "path" && (section == "include" || section == "includeif") {
			includes = append(includes, val)
		}
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		rest := strings.TrimSpace(line)
		if rest == "" || strings.HasPrefix(rest, "#") || strings.HasPrefix(rest, ";") {
			continue
		}
		if !strings.HasPrefix(rest, "[") {
			key, val, ok := splitKV(rest)
			if !ok {
				continue
			}
			if why := applyKey(key, val); why != "" {
				return why
			}
			continue
		}
		for rest != "" {
			if strings.HasPrefix(rest, "#") || strings.HasPrefix(rest, ";") {
				break
			}
			if strings.HasPrefix(rest, "[") {
				if strings.IndexByte(rest, ']') < 0 {
					return "config"
				}
				section, sub = sectionParts(rest)
				// A host [filter "lfs"] is read key by key so the stock git-lfs
				// values can be skipped. Every other filter section still asks
				// before its keys, including a repo-local [filter "lfs"].
				// Keys and further headers on this same line are not skipped.
				if section == "filter" && !(host && sub == "lfs") {
					return "filter"
				}
				if section == "includeif" {
					includeKind = "includeIf"
				}
				rest = strings.TrimSpace(afterSectionHeader(rest))
				continue
			}
			key, val, bad := parseConfigAssignment(rest)
			if bad {
				if key != "" {
					if why := riskyConfig(section, sub, key, "true"); why != "" && !(host && stockHostLFS(section, sub, key, "true")) {
						return why
					}
				}
				return "config"
			}
			if key == "" {
				break
			}
			if why := applyKey(key, val); why != "" {
				return why
			}
			break
		}
	}
	for _, p := range includes {
		target := resolveInclude(p, dir, homes)
		if why := scanGitFile(target, seen, depth+1, homes, true); why != "" {
			return why
		}
	}
	if len(includes) > 0 {
		return includeKind
	}
	return ""
}

// configFollowRefs lists include, includeIf, and core.attributesFile targets
// in the order they appear. Paths are resolved the same way as scanConfig.
func configFollowRefs(b []byte, dir string, homes []string) []string {
	b = stripConfigBOM(b)
	section := ""
	sub := ""
	var refs []string
	note := func(key, val string) {
		val = strings.TrimSpace(val)
		if val == "" {
			return
		}
		follow := (key == "path" && (section == "include" || section == "includeif")) ||
			(section == "core" && sub == "" && key == "attributesfile")
		if !follow {
			return
		}
		refs = append(refs, resolveInclude(val, dir, homes))
	}
	for _, line := range strings.Split(string(b), "\n") {
		rest := strings.TrimSpace(line)
		if rest == "" || strings.HasPrefix(rest, "#") || strings.HasPrefix(rest, ";") {
			continue
		}
		if !strings.HasPrefix(rest, "[") {
			key, val, ok := splitKV(rest)
			if !ok {
				continue
			}
			note(key, val)
			continue
		}
		for rest != "" {
			if strings.HasPrefix(rest, "#") || strings.HasPrefix(rest, ";") {
				break
			}
			if strings.HasPrefix(rest, "[") {
				if strings.IndexByte(rest, ']') < 0 {
					break
				}
				section, sub = sectionParts(rest)
				rest = strings.TrimSpace(afterSectionHeader(rest))
				continue
			}
			key, val, bad := parseConfigAssignment(rest)
			if bad || key == "" {
				break
			}
			note(key, val)
			break
		}
	}
	return refs
}

func afterSectionHeader(line string) string {
	end := strings.IndexByte(line, ']')
	if end < 0 || end+1 >= len(line) {
		return ""
	}
	return line[end+1:]
}

// parseConfigAssignment reads one git key from the start of a line or from
// the text after a section header. A bare key is boolean true. # and ;
// outside double quotes start a comment. A second token without "=" is
// rejected by git, so it is reported as bad instead of skipped.
func parseConfigAssignment(rest string) (key, val string, bad bool) {
	rest = strings.TrimSpace(rest)
	if rest == "" || strings.HasPrefix(rest, "#") || strings.HasPrefix(rest, ";") {
		return "", "", false
	}
	i := 0
	for i < len(rest) && configKeyByte(rest[i]) {
		i++
	}
	if i == 0 {
		return "", "", true
	}
	key = strings.ToLower(rest[:i])
	tail := strings.TrimSpace(rest[i:])
	if tail == "" || strings.HasPrefix(tail, "#") || strings.HasPrefix(tail, ";") {
		return key, "true", false
	}
	if tail[0] != '=' {
		return key, "", true
	}
	raw := cutConfigComment(strings.TrimSpace(tail[1:]))
	val = strings.Trim(strings.TrimSpace(raw), `"'`)
	return key, val, false
}

func configKeyByte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
}

func cutConfigComment(s string) string {
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			inQuote = !inQuote
		case '#', ';':
			if !inQuote {
				return s[:i]
			}
		}
	}
	return s
}

func sectionParts(line string) (name, sub string) {
	end := strings.IndexByte(line, ']')
	if end < 0 {
		return "", ""
	}
	inner := strings.TrimSpace(line[1:end])
	if inner == "" {
		return "", ""
	}
	i := strings.IndexAny(inner, " \t\"")
	if i < 0 {
		return strings.ToLower(inner), ""
	}
	name = strings.ToLower(strings.TrimSpace(inner[:i]))
	rest := strings.TrimSpace(inner[i:])
	rest = strings.Trim(rest, `"'`)
	return name, strings.ToLower(rest)
}

func splitKV(line string) (string, string, bool) {
	i := strings.IndexByte(line, '=')
	if i < 0 {
		return "", "", false
	}
	k := strings.ToLower(strings.TrimSpace(line[:i]))
	v := strings.TrimSpace(line[i+1:])
	v = strings.Trim(v, `"'`)
	if k == "" {
		return "", "", false
	}
	return k, v, true
}

// riskyConfig reports a config key that runs a program or opens a protocol.
// section and sub are already lower case. key is lower case.
func riskyConfig(section, sub, key, val string) string {
	full := key
	if section != "" {
		if sub != "" {
			full = section + "." + sub + "." + key
		} else {
			full = section + "." + key
		}
	}
	return riskyFlat(full, val)
}

func riskyFlat(full, val string) string {
	full = strings.ToLower(strings.TrimSpace(full))
	switch full {
	case "core.hookspath":
		return "core.hooksPath"
	case "core.fsmonitor":
		return "core.fsmonitor"
	case "core.sshcommand":
		return "core.sshCommand"
	case "core.pager":
		return "core.pager"
	case "core.editor":
		return "core.editor"
	case "core.attributesfile":
		return "core.attributesFile"
	case "core.askpass":
		return "core.askPass"
	case "core.gitproxy":
		return "core.gitProxy"
	case "diff.external":
		return "diff.external"
	case "credential.helper":
		return "credential.helper"
	case "sequence.editor":
		return "sequence.editor"
	case "uploadpack.packobjectshook":
		return "uploadpack.packObjectsHook"
	case "gpg.program":
		return "gpg.program"
	case "protocol.allow":
		if strings.EqualFold(strings.TrimSpace(val), "always") {
			return "protocol.allow"
		}
		return ""
	case "protocol.ext.allow":
		if strings.EqualFold(strings.TrimSpace(val), "never") {
			return ""
		}
		return "protocol.ext.allow"
	}
	if full == "filter" || strings.HasPrefix(full, "filter.") {
		return "filter"
	}
	if strings.HasPrefix(full, "diff.") && strings.HasSuffix(full, ".textconv") {
		return "diff.textconv"
	}
	if strings.HasPrefix(full, "diff.") && strings.HasSuffix(full, ".command") {
		return "diff.command"
	}
	if strings.HasPrefix(full, "merge.") && strings.HasSuffix(full, ".driver") {
		return "merge.driver"
	}
	if strings.HasPrefix(full, "alias.") && len(full) > len("alias.") {
		return "alias"
	}
	// pager.<cmd> is a per-command pager, including pager.status=true
	// and a command value. A bare "pager." key names no command.
	if strings.HasPrefix(full, "pager.") && len(full) > len("pager.") {
		return "pager." + full[len("pager."):]
	}
	if strings.HasPrefix(full, "gpg.") && strings.HasSuffix(full, ".program") {
		return "gpg.program"
	}
	if strings.HasPrefix(strings.ToLower(full), "url.ext::") || (strings.HasPrefix(full, "url.") && strings.HasPrefix(strings.ToLower(strings.TrimSpace(val)), "ext::")) {
		if strings.HasSuffix(full, ".pushinsteadof") {
			return "url.pushInsteadOf"
		}
		if strings.HasSuffix(full, ".insteadof") {
			return "url.insteadOf"
		}
	}
	return ""
}

func resolveInclude(p, dir string, homes []string) string {
	p = strings.TrimSpace(p)
	p = strings.Trim(p, `"'`)
	if p == "~" || strings.HasPrefix(p, "~/") {
		home := ""
		for _, h := range homes {
			if strings.TrimSpace(h) != "" {
				home = h
				break
			}
		}
		if home == "" {
			home = os.Getenv("HOME")
		}
		if p == "~" {
			p = home
		} else if home != "" {
			p = filepath.Join(home, p[2:])
		}
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	return filepath.Clean(p)
}

func scanGitEnv(env []string, seen map[string]bool, homes []string) string {
	vals := map[string]string{}
	for _, e := range env {
		k, v, ok := strings.Cut(e, "=")
		if !ok || !strings.HasPrefix(k, "GIT_") {
			continue
		}
		vals[k] = v
	}
	if n, err := strconv.Atoi(strings.TrimSpace(vals["GIT_CONFIG_COUNT"])); err == nil && n > 0 && n < 64 {
		for i := 0; i < n; i++ {
			key := vals["GIT_CONFIG_KEY_"+strconv.Itoa(i)]
			val := vals["GIT_CONFIG_VALUE_"+strconv.Itoa(i)]
			if why := riskyFlat(key, val); why != "" {
				return why
			}
			low := strings.ToLower(key)
			if low == "include.path" || strings.HasPrefix(low, "includeif.") {
				return "include"
			}
		}
	}
	if p := vals["GIT_CONFIG_PARAMETERS"]; p != "" {
		if why := riskyInText(p); why != "" {
			return why
		}
	}
	for _, name := range []string{"GIT_CONFIG", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"} {
		if p := strings.TrimSpace(vals[name]); p != "" {
			if why := scanGitFile(p, seen, 0, homes, false); why != "" {
				return why
			}
		}
	}
	if dir := strings.TrimSpace(vals["GIT_DIR"]); dir != "" {
		if why := scanGitFile(filepath.Join(dir, "config"), seen, 0, homes, false); why != "" {
			return why
		}
	}
	return ""
}

// gitLocationEnv asks when a location, config, or command-helper variable
// is present. An empty value counts. Identity variables do not.
func gitLocationEnv(env []string) string {
	seen := map[string]bool{}
	for _, e := range env {
		k, _, ok := strings.Cut(e, "=")
		if !ok || seen[k] || !gitLocationName(k) {
			continue
		}
		seen[k] = true
		return k
	}
	return ""
}

func gitLocationName(k string) bool {
	switch k {
	case "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE",
		"GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
		"GIT_EXEC_PATH", "GIT_CONFIG", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
		"GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_NOSYSTEM",
		"GIT_TEMPLATE_DIR", "GIT_NAMESPACE", "GIT_CEILING_DIRECTORIES",
		"GIT_SSH", "GIT_SSH_COMMAND", "GIT_ASKPASS", "GIT_EDITOR", "GIT_PAGER",
		"GIT_EXTERNAL_DIFF", "GIT_SEQUENCE_EDITOR", "GIT_SSH_VARIANT":
		return true
	}
	return strings.HasPrefix(k, "GIT_CONFIG_KEY_") || strings.HasPrefix(k, "GIT_CONFIG_VALUE_")
}

func riskyInText(s string) string {
	low := strings.ToLower(s)
	switch {
	case strings.Contains(low, "hookspath"):
		return "core.hooksPath"
	case strings.Contains(low, "fsmonitor"):
		return "core.fsmonitor"
	case strings.Contains(low, "sshcommand"):
		return "core.sshCommand"
	case strings.Contains(low, "credential.helper"):
		return "credential.helper"
	case strings.Contains(low, "diff.external"):
		return "diff.external"
	case strings.Contains(low, "core.pager"):
		return "core.pager"
	case strings.Contains(low, "core.editor"):
		return "core.editor"
	case strings.Contains(low, "textconv"):
		return "diff.textconv"
	case strings.Contains(low, "askpass"):
		return "core.askPass"
	case strings.Contains(low, "gitproxy"):
		return "core.gitProxy"
	case strings.Contains(low, "attributesfile"):
		return "core.attributesFile"
	case strings.Contains(low, "gpg.program"), strings.Contains(low, ".program"):
		return "gpg.program"
	case strings.Contains(low, "sequence.editor"):
		return "sequence.editor"
	case strings.Contains(low, "packobjectshook"):
		return "uploadpack.packObjectsHook"
	case strings.Contains(low, "ext::"):
		return "url.insteadOf"
	case strings.Contains(low, "includeif"), strings.Contains(low, "include.path"):
		return "include"
	case strings.Contains(low, "filter."):
		return "filter"
	case strings.Contains(low, "alias."):
		return "alias"
	default:
		return riskyPagerText(low)
	}
}

// riskyPagerText reports pager.<cmd> inside a config-parameter string.
// A bare "pager." names no command. A longer token such as notpager.status
// or foo.pager.status is not this key. core.pager is handled separately.
func riskyPagerText(low string) string {
	const mark = "pager."
	for from := 0; from < len(low); {
		rel := strings.Index(low[from:], mark)
		if rel < 0 {
			return ""
		}
		i := from + rel
		if i > 0 {
			prev := low[i-1]
			if pagerCmdByte(prev) || prev == '.' {
				from = i + len(mark)
				continue
			}
		}
		cmd := pagerCmdName(low[i+len(mark):])
		if cmd != "" {
			return mark + cmd
		}
		from = i + len(mark)
	}
	return ""
}

func pagerCmdByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
}

func pagerCmdName(s string) string {
	n := 0
	for n < len(s) && pagerCmdByte(s[n]) {
		n++
	}
	if n == 0 {
		return ""
	}
	return s[:n]
}

// gitHookRisk reports a hook in the git directory that can run.
// A name ending in .sample is not a reason. core.hooksPath is not read.
func gitHookRisk(ws string) string {
	dir, ok := gitDir(ws)
	if !ok {
		return ""
	}
	return gitHookRiskDir(dir)
}

func gitHookRiskDir(dir string) string {
	entries, err := os.ReadDir(filepath.Join(dir, "hooks"))
	if err != nil {
		return ""
	}
	for _, ent := range entries {
		name := ent.Name()
		if name == "" || strings.HasSuffix(name, ".sample") {
			continue
		}
		info, err := os.Lstat(filepath.Join(dir, "hooks", name))
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "git hook"
		}
		if info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return "git hook"
		}
	}
	return ""
}
