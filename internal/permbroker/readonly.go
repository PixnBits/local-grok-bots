package permbroker

import (
	"path/filepath"
	"strings"
)

// autoReadonlyActor is the audit actor for cli.permission.auto_allow_readonly.
const autoReadonlyActor = "auto_readonly"

// autoReadonlyMatch is the fixed read-only allow. The classifier is
// escalate-only: a timeout, a garbled body, or a raise asks.
// A command outside the set asks. The ceiling is a different knob.
func (e *Engine) autoReadonlyMatch(req Request, in inspected) bool {
	if e == nil || !e.autoReadonly {
		return false
	}
	return e.staticReadonlyShape(req, in)
}

// staticReadonlyShape is autoReadonlyMatch without the auto-allow-readonly
// toggle. A model deny uses it so the outcome does not depend on that switch.
func (e *Engine) staticReadonlyShape(req Request, in inspected) bool {
	if e == nil || !autoAllowOK(in) {
		return false
	}
	if in.Level == LevelCritical || in.GitRisk != "" || in.GitReason != "" {
		return false
	}
	if in.ClassRan && !in.AdvisoryChecked {
		return false
	}
	if in.ClassRaised || in.RaisedHigh {
		return false
	}
	if ceilingParseBlock(in.ParseReason) {
		return false
	}
	if in.Compound {
		if Rank(in.Level) > Rank(LevelMedium) {
			return false
		}
	} else if Rank(in.Level) > Rank(LevelLow) {
		return false
	}
	ws := strings.TrimSpace(req.Workspace)
	if b, ok := e.bots[req.BotID]; ok && strings.TrimSpace(b.Workspace) != "" {
		ws = b.Workspace
	}
	if ws == "" {
		ws = strings.TrimSpace(req.Cwd)
	}
	return readonlyCommandOK(commandRaw(in), req.Cwd, ws)
}

// pureReadonlyShape is the static-allow-first skip set: one cat, ls, or
// head of workspace paths, and no redirect. User text is not part of
// the shape. The auto-allow toggle is not part of it either. The caller
// still requires a ceiling or a read-only auto-allow before this can
// allow a command.
func (e *Engine) pureReadonlyShape(req Request, in inspected) bool {
	if e == nil || in.Compound || !e.staticReadonlyShape(req, in) {
		return false
	}
	if commandHasRedirect(commandRaw(in)) {
		return false
	}
	if len(in.Argv) == 0 {
		return false
	}
	switch baseName(in.Argv[0]) {
	case "cat", "ls", "head":
	default:
		return false
	}
	paths, _, ok := readFileShape(in.Argv)
	if !ok {
		return false
	}
	ws := strings.TrimSpace(req.Workspace)
	if b, ok := e.bots[req.BotID]; ok && strings.TrimSpace(b.Workspace) != "" {
		ws = b.Workspace
	}
	if ws == "" {
		ws = strings.TrimSpace(req.Cwd)
	}
	for _, p := range paths {
		if pureSecretPath(p) || pureSecretLinkTarget(p, req.Cwd, ws) {
			return false
		}
	}
	return true
}

// pureSecretLinkTarget is true when the resolved path stays inside
// workspace and that target looks secret. Intermediate directory links
// count. The resolved workspace-relative path gets the same checks a
// spelled path gets. A link that leaves the workspace is already
// refused before the pure skip.
func pureSecretLinkTarget(p, cwd, workspace string) bool {
	if strings.TrimSpace(workspace) == "" {
		return false
	}
	abs := hostAbs(p, cwd, workspace)
	if abs == "" {
		return false
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return false
	}
	ws := workspace
	if resolved, rerr := filepath.EvalSymlinks(workspace); rerr == nil {
		ws = resolved
	}
	if !workspaceInside(real, ws) {
		return false
	}
	rel, err := filepath.Rel(ws, real)
	if err != nil {
		return true
	}
	return pureSecretPath(rel) || readonlyPathRefused(rel)
}

// readonlyCommandOK is true when every part is in the fixed set and every
// path stays inside workspace. One leading cd /work or cd /work/<sub>
// joined by && is peeled first. Its target must stay inside.
func readonlyCommandOK(raw, cwd, workspace string) bool {
	if strings.TrimSpace(workspace) == "" || strings.ContainsRune(raw, 0) {
		return false
	}
	parsed := ParseCommand(raw)
	if ceilingParseBlock(parsed.Reason) || parsed.Void || parsed.Reason == "wrapper" || parsed.Reason == "state" {
		return false
	}
	if parsed.Reason != "" && parsed.Reason != "compound" && parsed.Reason != "not eligible" {
		return false
	}
	// A compound redirection is not a split, including >/dev/null.
	// A single command may still use that one redirect.
	if parsed.Compound && commandHasRedirect(raw) {
		return false
	}
	ops := commandOperators(raw)
	parts := parsed.Parts
	if len(parts) == 0 && len(parsed.Argv) > 0 {
		parts = []Part{{Argv: append([]string(nil), parsed.Argv...)}}
	}
	if parsed.LeadingCD != "" {
		if !jailWorkCD(parsed.LeadingCD) || !resolvesInside(parsed.LeadingCD, cwd, workspace) {
			return false
		}
		if len(ops) == 0 || ops[0] != "&&" {
			return false
		}
		ops = ops[1:]
		if len(parts) == 0 || len(parts[0].Argv) == 0 || baseName(parts[0].Argv[0]) != "cd" {
			return false
		}
		parts = parts[1:]
		cwd = hostAbs(parsed.LeadingCD, cwd, workspace)
	}
	if len(parts) == 0 || len(ops) != len(parts)-1 {
		return false
	}
	for _, op := range ops {
		if op != "&&" && op != "|" {
			return false
		}
	}
	for _, p := range parts {
		if wrapperArgv(p.Argv) || !readonlyPart(p.Argv, cwd, workspace) {
			return false
		}
	}
	return true
}

func jailWorkCD(path string) bool {
	path = strings.TrimSpace(path)
	return path == "/work" || strings.HasPrefix(path, "/work/")
}

// ReadonlyArgv is readonlyPart. It is true when argv is in the fixed
// read-only set and every path stays inside workspace. Callers pass the
// working directory and workspace the broker already uses.
func ReadonlyArgv(argv []string, cwd, workspace string) bool {
	return readonlyPart(argv, cwd, workspace)
}

func readonlyPart(argv []string, cwd, workspace string) bool {
	if len(argv) == 0 {
		return false
	}
	if baseName(argv[0]) == "git" {
		return gitReadonlyArgv(argv, cwd, workspace)
	}
	paths, _, ok := readFileShape(argv)
	if !ok {
		// A stdin filter has no file operand. readFileShape rejects that
		// shape. The filter table is the allowlist for it. A file operand
		// on that allow still has to stay inside the workspace.
		if !filterArgv(argv) {
			return false
		}
		return filterOperandsInside(argv, cwd, workspace)
	}
	for _, p := range paths {
		if readonlyPathRefused(p) || pureSecretLinkTarget(p, cwd, workspace) || !operandInside(p, cwd, workspace) {
			return false
		}
	}
	return true
}

func filterOperandsInside(argv []string, cwd, workspace string) bool {
	files, parsed := filterFileOperands(argv)
	if !parsed {
		return false
	}
	for _, p := range files {
		if readonlyPathRefused(p) || pureSecretLinkTarget(p, cwd, workspace) || !operandInside(p, cwd, workspace) {
			return false
		}
	}
	return true
}

func readonlyPathRefused(p string) bool {
	if protectedPath(p) || secretAskPath(p) {
		return true
	}
	return secretNameHit(strings.ToLower(pathBase(p)), secretReadonly)
}

func gitReadonlyArgv(argv []string, cwd, workspace string) bool {
	sub, rest, ok := splitGit(argv)
	if !ok {
		return false
	}
	// log, diff, and show use the ceiling shapes. The sandbox git wrap
	// clears pager, external diff, textconv, and fsmonitor for those
	// subcommands, and pins signature display off. A -C path still has
	// to stay inside the workspace. status keeps the table below.
	switch sub {
	case "log", "diff", "show":
		return gitReadonlyContent(argv, cwd, workspace)
	case "status":
	default:
		return false
	}
	cmd, known := gitTable()[sub]
	if !known || !cmd.read || cmd.write || cmd.critical || cmd.hard || len(cmd.sub) > 0 {
		return false
	}
	pos, flagsOK := cmd.flags.ok(rest)
	if !flagsOK || gitUpstream(sub, rest) {
		return false
	}
	paths := append([]string{}, gitDashC(argv)...)
	paths = append(paths, pathTokens(pos)...)
	for _, p := range paths {
		if readonlyPathRefused(p) || !resolvesInside(p, cwd, workspace) {
			return false
		}
	}
	return true
}

// gitReadonlyContent is ceilingGitPermit for log, diff, and show, plus
// the workspace check for each -C directory.
func gitReadonlyContent(argv []string, cwd, workspace string) bool {
	if !ceilingGitPermit(argv, cwd, workspace) {
		return false
	}
	for _, p := range gitDashC(argv) {
		if readonlyPathRefused(p) || !resolvesInside(p, cwd, workspace) {
			return false
		}
	}
	return true
}

// classifyReadFile classifies file-arg reads. A stdin-only filter that
// already passes filterArgv is left to that path. A bad flag is low and
// hard. A workspace path alone is not hard when it stays inside.
func classifyReadFile(argv []string, cwd, workspace string) (argvClass, bool) {
	if len(argv) == 0 {
		return argvClass{}, false
	}
	base := baseName(argv[0])
	switch base {
	case "cat", "ls", "rg", "find", "head", "tail", "wc", "grep", "sed":
	default:
		return argvClass{}, false
	}
	if filterArgv(argv) && (base == "head" || base == "tail" || base == "wc" || base == "grep" || base == "sed") {
		return argvClass{}, false
	}
	paths, why, ok := readFileShape(argv)
	if !ok {
		if why == "" {
			return argvClass{}, false
		}
		return argvClass{Level: LevelLow, Hard: true, Reason: why}, true
	}
	c := argvClass{Level: LevelLow}
	if workspace != "" {
		for _, p := range paths {
			if !operandInside(p, cwd, workspace) {
				c.Hard = true
				c.Reason = "path"
				break
			}
		}
	}
	return c, true
}

type readOptKind int

const (
	readOptFlag readOptKind = iota
	readOptRaw
	readOptPath
)

// readOptTable is the tight flag allowlist for file-arg reads.
// It matches internal/permission readOpts, except grep keeps the broker
// refusals for -f/--file, -r/-R/--recursive, and the include/exclude family.
func readOptTable(bin string) map[string]readOptKind {
	switch bin {
	case "cat":
		return readFlags(
			"-n", "--number", "-b", "--number-nonblank", "-A", "--show-all",
			"-E", "--show-ends", "-T", "--show-tabs", "-v", "--show-nonprinting",
			"-s", "--squeeze-blank", "-e", "-t", "-u",
		)
	case "ls":
		return readFlags(
			"-a", "-A", "-C", "-d", "-F", "-h", "-i", "-l", "-n", "-r", "-R", "-s", "-S", "-t", "-1", "-g", "-o", "-G",
			"--all", "--almost-all", "--classify", "--human-readable", "--inode",
			"--numeric-uid-gid", "--reverse", "--recursive", "--size", "--directory",
		)
	case "head", "tail":
		return mergeReadOpts(
			readFlags("-q", "--quiet", "--silent", "-v", "--verbose"),
			readRaws("-n", "--lines", "-c", "--bytes"),
		)
	case "wc":
		return readFlags(
			"-c", "-l", "-m", "-w", "-L",
			"--bytes", "--chars", "--lines", "--words", "--max-line-length",
		)
	case "grep":
		return mergeReadOpts(
			readFlags(
				"-n", "--line-number", "-H", "--with-filename", "-h", "--no-filename",
				"-i", "--ignore-case", "-E", "--extended-regexp", "-F", "--fixed-strings",
				"-w", "--word-regexp", "-x", "--line-regexp", "-o", "--only-matching",
				"-v", "--invert-match", "-c", "--count", "-l", "--files-with-matches",
				"-L", "--files-without-match", "-a", "--text", "-I", "-s", "--no-messages",
				"-q", "--quiet", "--silent",
			),
			readRaws(
				"-m", "--max-count", "-A", "--after-context", "-B", "--before-context",
				"-C", "--context", "-e", "--regexp",
			),
		)
	case "rg":
		return mergeReadOpts(
			readFlags(
				"-n", "--line-number", "-i", "--ignore-case", "-w", "--word-regexp",
				"-l", "--files-with-matches", "-c", "--count", "-H", "--with-filename",
				"--no-filename", "-o", "--only-matching", "-v", "--invert-match",
				"-s", "--case-sensitive", "-S", "--smart-case", "-F", "--fixed-strings",
				"-a", "--text", "--heading", "--no-heading", "--column",
			),
			readRaws(
				"-g", "--glob", "-t", "--type", "-T", "--type-not", "-m", "--max-count",
				"-A", "--after-context", "-B", "--before-context", "-C", "--context",
				"-e", "--regexp", "-d", "--max-depth",
			),
		)
	case "find":
		return mergeReadOpts(
			readFlags(
				"-print", "-print0", "-o", "-or", "-a", "-and", "-not",
				"-true", "-false", "-prune", "-depth", "-xdev", "-mount", "-noleaf",
				"-empty", "-readable", "-nouser", "-nogroup", "-P", "-quit",
			),
			readRaws(
				"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename",
				"-regex", "-iregex", "-maxdepth", "-mindepth", "-type", "-size",
				"-mtime", "-mmin", "-ctime", "-cmin", "-group", "-user", "-perm", "-links",
			),
			readPaths("-newer"),
		)
	default:
		return nil
	}
}

func readFlags(names ...string) map[string]readOptKind {
	out := map[string]readOptKind{}
	for _, n := range names {
		out[n] = readOptFlag
	}
	return out
}

func readRaws(names ...string) map[string]readOptKind {
	out := map[string]readOptKind{}
	for _, n := range names {
		out[n] = readOptRaw
	}
	return out
}

func readPaths(names ...string) map[string]readOptKind {
	out := map[string]readOptKind{}
	for _, n := range names {
		out[n] = readOptPath
	}
	return out
}

func mergeReadOpts(parts ...map[string]readOptKind) map[string]readOptKind {
	out := map[string]readOptKind{}
	for _, p := range parts {
		for k, v := range p {
			out[k] = v
		}
	}
	return out
}

// readFileShape reports the file operands of one read command.
// ok is false when the flags are not in the allowlist or there is no path.
// why is "flag" for a refused option and empty when the only miss is a path.
func readFileShape(argv []string) (paths []string, why string, ok bool) {
	if len(argv) == 0 {
		return nil, "flag", false
	}
	base := baseName(argv[0])
	if base == "find" {
		return findFileShape(argv)
	}
	if base == "sed" {
		file, hasFile, ok := sedPrintShape(argv)
		if !ok {
			return nil, "flag", false
		}
		if !hasFile {
			return nil, "", false
		}
		return []string{file}, "", true
	}
	table := readOptTable(base)
	if table == nil {
		return nil, "flag", false
	}
	hasPatternOpt := false
	var positionals []string
	for i := 1; i < len(argv); i++ {
		t := argv[i]
		if t == "--" {
			positionals = append(positionals, argv[i+1:]...)
			break
		}
		if followRefused(base, t) || grepFileRefused(base, t) || rgExecRefused(base, t) {
			return nil, "flag", false
		}
		if strings.HasPrefix(t, "-") && t != "-" {
			kind, attached, has, found := lookupReadOpt(base, t)
			if !found {
				return nil, "flag", false
			}
			name := readOptName(t)
			if (name == "-e" || name == "--regexp") && (base == "grep" || base == "rg") {
				hasPatternOpt = true
			}
			if kind != readOptFlag && !has {
				i++
				if i >= len(argv) {
					return nil, "flag", false
				}
				attached = argv[i]
				has = true
			}
			if has && rawValueRefused(attached) {
				return nil, "flag", false
			}
			continue
		}
		positionals = append(positionals, t)
	}
	paths = positionals
	if base == "grep" || base == "rg" {
		if hasPatternOpt {
			paths = positionals
		} else {
			if len(positionals) == 0 {
				return nil, "flag", false
			}
			paths = positionals[1:]
		}
	}
	if len(paths) == 0 {
		return nil, "", false
	}
	return paths, "", true
}

func findFileShape(argv []string) (paths []string, why string, ok bool) {
	expr := false
	for i := 1; i < len(argv); i++ {
		t := argv[i]
		if findRefused(t) {
			return nil, "flag", false
		}
		if t == "--" {
			continue
		}
		if !expr && t == "-P" {
			continue
		}
		if !expr && (strings.HasPrefix(t, "-") || t == "!" || t == "(" || t == ")") {
			expr = true
		}
		if !expr {
			if strings.HasPrefix(t, "-") {
				return nil, "flag", false
			}
			paths = append(paths, t)
			continue
		}
		if t == "!" || t == "(" || t == ")" {
			continue
		}
		kind, attached, has, found := lookupReadOpt("find", t)
		if !found {
			return nil, "flag", false
		}
		if kind == readOptFlag {
			continue
		}
		if !has {
			i++
			if i >= len(argv) {
				return nil, "flag", false
			}
			attached = argv[i]
			has = true
		}
		if !has {
			return nil, "flag", false
		}
		if kind == readOptPath {
			paths = append(paths, attached)
			continue
		}
		if rawValueRefused(attached) {
			return nil, "flag", false
		}
	}
	if len(paths) == 0 {
		return nil, "", false
	}
	return paths, "", true
}

func findRefused(t string) bool {
	switch t {
	case "-follow", "-L", "-H", "-delete", "-exec", "-execdir", "-ok", "-okdir",
		"-fls", "-fprint", "-fprintf", "-fprint0":
		return true
	}
	return strings.HasPrefix(t, "-fprint")
}

func followRefused(bin, token string) bool {
	if bin != "head" && bin != "tail" {
		return false
	}
	name := readOptName(token)
	return name == "-f" || name == "-F" || name == "--follow" || strings.HasPrefix(token, "--follow=")
}

func grepFileRefused(bin, token string) bool {
	if bin != "grep" {
		return false
	}
	switch readOptName(token) {
	case "-f", "--file", "-R", "-r", "--recursive", "--include", "--exclude", "--exclude-dir":
		return true
	default:
		return false
	}
}

func rgExecRefused(bin, token string) bool {
	if bin != "rg" {
		return false
	}
	switch readOptName(token) {
	case "--pre", "--pre-glob", "--hostname-bin", "-z", "--search-zip":
		return true
	default:
		return strings.HasPrefix(token, "--pre=") || strings.HasPrefix(token, "--pre-glob=") || strings.HasPrefix(token, "--hostname-bin=")
	}
}

func rawValueRefused(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || strings.HasPrefix(v, "~") || strings.HasPrefix(v, "/") {
		return true
	}
	for _, seg := range strings.FieldsFunc(v, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." || seg == "~" || strings.HasPrefix(seg, "~") {
			return true
		}
	}
	return false
}

func readOptName(token string) string {
	if name, _, ok := strings.Cut(token, "="); ok && strings.HasPrefix(token, "--") {
		return name
	}
	if strings.HasPrefix(token, "-") && !strings.HasPrefix(token, "--") && len(token) > 2 {
		return token[:2]
	}
	return token
}

func lookupReadOpt(bin, token string) (kind readOptKind, attached string, hasAttached, ok bool) {
	table := readOptTable(bin)
	if table == nil {
		return 0, "", false, false
	}
	if k, found := table[token]; found {
		return k, "", false, true
	}
	if strings.HasPrefix(token, "--") {
		name, val, has := strings.Cut(token, "=")
		if !has {
			return 0, "", false, false
		}
		k, found := table[name]
		if !found || k == readOptFlag {
			return 0, "", false, false
		}
		return k, val, true, true
	}
	if (bin == "head" || bin == "tail") && numericShort(token) {
		return readOptFlag, "", false, true
	}
	if strings.HasPrefix(token, "-") && len(token) > 2 {
		letter := token[:2]
		if k, found := table[letter]; found && k != readOptFlag {
			return k, token[2:], true, true
		}
		for i := 1; i < len(token); i++ {
			k, found := table["-"+token[i:i+1]]
			if !found || k != readOptFlag {
				return 0, "", false, false
			}
		}
		return readOptFlag, "", false, true
	}
	return 0, "", false, false
}

func numericShort(token string) bool {
	if len(token) < 2 || token[0] != '-' || token[1] == '-' {
		return false
	}
	for _, c := range token[1:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
