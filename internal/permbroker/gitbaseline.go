package permbroker

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	iofs "io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// systemGitconfig is read when a git command is classified and when a
// baseline is recorded. It is never written. Tests point it at a temp file.
var systemGitconfig = "/etc/gitconfig"

// gitAttrMaxFiles and gitAttrMaxDepth bound the worktree attribute walk.
// Hitting either cap is treated as a git risk.
var (
	gitAttrMaxFiles = 64
	gitAttrMaxDepth = 16
)

const gitBaselineName = "git-baseline.json"

type gitBaselineDoc struct {
	Version int              `json:"version"`
	Format  int              `json:"format,omitempty"`
	Bots    []gitBaselineBot `json:"bots"`
}

type gitBaselineBot struct {
	ID   string `json:"id"`
	Blob string `json:"blob"`
}

// gitBaselineBlob is the per-bot snapshot. It covers the repo config, a
// digest of the hooks directory, attribute files, and each home's git
// config and attributes. The text is stable for unchanged inputs.
func gitBaselineBlob(ws string, homes []string) []byte {
	var b strings.Builder
	b.WriteString("v1\n")
	repo, repoOK := readRepoConfig(ws)
	writePiece(&b, "repo-config", repo, repoOK)
	digest := hooksDigest(ws)
	b.WriteString("hooks ")
	b.WriteString(digest)
	if !strings.HasSuffix(digest, "\n") {
		b.WriteByte('\n')
	}
	var infoData []byte
	var infoOK bool
	if dir, ok := gitDir(ws); ok {
		infoData, infoOK = readBaselineFile(filepath.Join(dir, "info", "attributes"))
	}
	writePiece(&b, "info-attributes", infoData, infoOK)
	rels, capped := listGitAttributes(ws)
	if capped {
		writePiece(&b, "gitattributes", []byte("capped"), true)
	} else {
		for _, rel := range rels {
			data, ok := readBaselineFile(filepath.Join(ws, rel))
			writePiece(&b, "gitattributes "+rel, data, ok)
		}
	}
	sys, sysOK := readBaselineFile(systemGitconfig)
	writePiece(&b, "system-gitconfig", sys, sysOK)
	writeHomes(&b, homes)
	return []byte(b.String())
}

// listGitAttributes walks the worktree for .gitattributes. It does not
// enter a .git directory. .git/info/attributes is recorded separately.
// A walk that hits the file or depth cap returns capped so the caller asks.
func listGitAttributes(ws string) (rels []string, capped bool) {
	ws = strings.TrimSpace(ws)
	if ws == "" {
		return nil, false
	}
	ws = filepath.Clean(ws)
	st, statErr := os.Stat(ws)
	if statErr != nil || !st.IsDir() {
		return nil, false
	}
	err := filepath.WalkDir(ws, func(path string, d iofs.DirEntry, err error) error {
		if err != nil {
			capped = true
			return iofs.SkipDir
		}
		rel, relErr := filepath.Rel(ws, path)
		if relErr != nil {
			capped = true
			return iofs.SkipAll
		}
		depth := 0
		if rel != "." {
			depth = strings.Count(rel, string(os.PathSeparator))
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return iofs.SkipDir
			}
			if depth > gitAttrMaxDepth {
				capped = true
				return iofs.SkipDir
			}
			return nil
		}
		if d.Name() != ".gitattributes" {
			return nil
		}
		if depth > gitAttrMaxDepth {
			capped = true
			return nil
		}
		if len(rels) >= gitAttrMaxFiles {
			capped = true
			return iofs.SkipAll
		}
		rels = append(rels, rel)
		return nil
	})
	if err != nil {
		capped = true
	}
	sort.Strings(rels)
	return rels, capped
}

func writePiece(b *strings.Builder, name string, data []byte, ok bool) {
	if !ok {
		fmt.Fprintf(b, "%s missing\n", name)
		return
	}
	sum := sha256.Sum256(data)
	fmt.Fprintf(b, "%s %x\n", name, sum[:])
}

func readRepoConfig(ws string) ([]byte, bool) {
	if strings.TrimSpace(ws) == "" {
		return nil, false
	}
	p := filepath.Join(ws, ".git")
	st, err := os.Lstat(p)
	if err != nil {
		return nil, false
	}
	var body []byte
	switch {
	case st.Mode()&os.ModeSymlink != 0:
		target, err := os.Readlink(p)
		if err != nil {
			body = []byte("symlink")
		} else {
			body = []byte("symlink:" + target)
		}
	case st.Mode().IsRegular():
		b, err := os.ReadFile(p)
		if err != nil {
			body = []byte("file-unreadable")
		} else {
			body = append([]byte("file:"), b...)
		}
	case st.IsDir():
		body = []byte("dir")
	default:
		body = []byte("other")
	}
	if dir, ok := gitDir(ws); ok {
		cfg, cfgOK := readBaselineFile(filepath.Join(dir, "config"))
		if cfgOK {
			body = append(append(body, '\n'), cfg...)
		} else {
			body = append(body, []byte("\nconfig-missing")...)
		}
		return body, true
	}
	return body, true
}

// hooksDigest lists hook names, modes, and content hashes in name order.
// A missing hooks directory is "absent". The text ends with a newline
// when it has entries.
func hooksDigest(ws string) string {
	dir, ok := gitDir(ws)
	if !ok {
		return "absent"
	}
	return hooksDigestDir(dir)
}

func hooksDigestDir(dir string) string {
	if strings.TrimSpace(dir) == "" {
		return "absent"
	}
	hooks := filepath.Join(dir, "hooks")
	entries, err := os.ReadDir(hooks)
	if err != nil {
		if os.IsNotExist(err) {
			return "absent"
		}
		return "unreadable"
	}
	names := make([]string, 0, len(entries))
	for _, ent := range entries {
		names = append(names, ent.Name())
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		path := filepath.Join(hooks, name)
		info, err := os.Lstat(path)
		if err != nil {
			fmt.Fprintf(&b, "%s missing\n", name)
			continue
		}
		sum := sha256.New()
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			if target, err := os.Readlink(path); err == nil {
				_, _ = sum.Write([]byte(target))
			} else {
				_, _ = sum.Write([]byte("unreadable"))
			}
		case info.Mode().IsRegular():
			if buf, err := os.ReadFile(path); err == nil {
				_, _ = sum.Write(buf)
			} else {
				_, _ = sum.Write([]byte("unreadable"))
			}
		}
		fmt.Fprintf(&b, "%s %s %x\n", name, modeTag(info), sum.Sum(nil))
	}
	if b.Len() == 0 {
		return "empty"
	}
	return b.String()
}

func modeTag(info os.FileInfo) string {
	m := info.Mode()
	kind := "o"
	switch {
	case m&os.ModeSymlink != 0:
		kind = "l"
	case m.IsDir():
		kind = "d"
	case m.IsRegular():
		kind = "f"
	}
	return fmt.Sprintf("%s%o", kind, m.Perm())
}

// gitStateDigest covers the baseline blob plus the other git files and
// environment the risk scan reads. The text is stable when those inputs
// are unchanged. It is computed before the engine lock.
func gitStateDigest(ws string, homes, env, extra []string) string {
	var b strings.Builder
	b.Write(gitBaselineBlob(ws, homes))
	b.WriteString("--scanned--\n")
	ws = strings.TrimSpace(ws)
	if ws != "" {
		if dir, ok := gitDir(ws); ok {
			writeFilePiece(&b, "ws-config.worktree", filepath.Join(dir, "config.worktree"))
		} else {
			writePiece(&b, "ws-config.worktree", nil, false)
		}
	} else {
		writePiece(&b, "ws-config.worktree", nil, false)
	}
	for _, dir := range uniqueCleanPaths(extra) {
		writeExtraGitState(&b, dir)
	}
	writeGitEnvState(&b, env)
	writeFollowedConfigs(&b, ws, homes, env, extra)
	sum := sha256.Sum256([]byte(b.String()))
	return fmt.Sprintf("%x", sum[:])
}

// writeFollowedConfigs hashes include, includeIf, and core.attributesFile
// targets reached from the config files already covered above. The walk
// uses the scan depth limit and records each path once.
func writeFollowedConfigs(b *strings.Builder, ws string, homes, env, extra []string) {
	seen := map[string]bool{}
	var walk func(path string, depth int, emit bool)
	walk = func(path string, depth int, emit bool) {
		if depth > 8 {
			return
		}
		path = strings.TrimSpace(path)
		if path == "" {
			return
		}
		abs := path
		if a, err := filepath.Abs(path); err == nil {
			abs = a
		}
		abs = filepath.Clean(abs)
		if seen[abs] {
			return
		}
		seen[abs] = true
		data, state := readFollowState(abs)
		if emit {
			switch state {
			case "ok":
				sum := sha256.Sum256(data)
				fmt.Fprintf(b, "follow %s %x\n", abs, sum[:])
			case "missing":
				fmt.Fprintf(b, "follow %s missing\n", abs)
			default:
				fmt.Fprintf(b, "follow %s error\n", abs)
			}
		}
		if state != "ok" {
			return
		}
		for _, ref := range uniqueCleanPaths(configFollowRefs(data, filepath.Dir(abs), homes)) {
			walk(ref, depth+1, true)
		}
	}
	for _, root := range uniqueCleanPaths(digestConfigRoots(ws, homes, env, extra)) {
		walk(root, 0, false)
	}
}

func digestConfigRoots(ws string, homes, env, extra []string) []string {
	var roots []string
	ws = strings.TrimSpace(ws)
	if ws != "" {
		roots = append(roots, gitConfigPath(ws))
		if dir, ok := gitDir(ws); ok {
			roots = append(roots, filepath.Join(dir, "config.worktree"))
		}
	}
	if p := strings.TrimSpace(systemGitconfig); p != "" {
		roots = append(roots, p)
	}
	for _, h := range cleanHomes(homes) {
		roots = append(roots,
			filepath.Join(h, ".gitconfig"),
			filepath.Join(h, ".config", "git", "config"),
		)
	}
	for _, dir := range uniqueCleanPaths(extra) {
		roots = append(roots, gitConfigPath(dir))
		if gd, ok := gitDir(dir); ok {
			roots = append(roots, filepath.Join(gd, "config.worktree"))
		} else if dirLooksLikeGit(dir) {
			roots = append(roots, filepath.Join(dir, "config"))
		}
	}
	vals := map[string]string{}
	for _, e := range env {
		k, v, ok := strings.Cut(e, "=")
		if ok {
			vals[k] = v
		}
	}
	for _, name := range []string{"GIT_CONFIG", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"} {
		if p := strings.TrimSpace(vals[name]); p != "" {
			roots = append(roots, p)
		}
	}
	if dir := strings.TrimSpace(vals["GIT_DIR"]); dir != "" {
		roots = append(roots, filepath.Join(dir, "config"))
	}
	return roots
}

func readFollowState(path string) ([]byte, string) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, "missing"
		}
		return nil, "error"
	}
	return b, "ok"
}

func writeFilePiece(b *strings.Builder, name, path string) {
	data, ok := readBaselineFile(path)
	writePiece(b, name, data, ok)
}

func writeExtraGitState(b *strings.Builder, dir string) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return
	}
	dir = filepath.Clean(dir)
	fmt.Fprintf(b, "extra %s\n", dir)
	writeFilePiece(b, "extra-config "+dir, gitConfigPath(dir))
	if gd, ok := gitDir(dir); ok {
		writeFilePiece(b, "extra-info "+dir, filepath.Join(gd, "info", "attributes"))
		writeFilePiece(b, "extra-worktree "+dir, filepath.Join(gd, "config.worktree"))
		fmt.Fprintf(b, "extra-hooks %s %s\n", dir, hooksDigestDir(gd))
		return
	}
	if dirLooksLikeGit(dir) {
		writeFilePiece(b, "extra-gitdir-config "+dir, filepath.Join(dir, "config"))
		fmt.Fprintf(b, "extra-hooks %s %s\n", dir, hooksDigestDir(dir))
	}
}

func uniqueCleanPaths(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range in {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		p = filepath.Clean(p)
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func writeGitEnvState(b *strings.Builder, env []string) {
	vals := map[string]string{}
	var loc []string
	seen := map[string]bool{}
	for _, e := range env {
		k, v, ok := strings.Cut(e, "=")
		if !ok || !gitLocationName(k) {
			continue
		}
		vals[k] = v
		if !seen[k] {
			seen[k] = true
			loc = append(loc, k)
		}
	}
	sort.Strings(loc)
	for _, k := range loc {
		fmt.Fprintf(b, "env %s=%s\n", k, vals[k])
	}
	for _, name := range []string{"GIT_CONFIG", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"} {
		p := strings.TrimSpace(vals[name])
		if p == "" {
			continue
		}
		writeFilePiece(b, "env-file "+name, p)
	}
	if dir := strings.TrimSpace(vals["GIT_DIR"]); dir != "" {
		writeFilePiece(b, "env-gitdir-config", filepath.Join(dir, "config"))
	}
}

func loadGitBaseline(path string) (map[string][]byte, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string][]byte{}, false
		}
		log.Printf("permission broker: git baseline file is unreadable: %s", path)
		return map[string][]byte{}, true
	}
	if len(bytesTrim(b)) == 0 {
		log.Printf("permission broker: git baseline file is unreadable: %s", path)
		return map[string][]byte{}, true
	}
	var doc gitBaselineDoc
	if err := json.Unmarshal(b, &doc); err != nil || doc.Version != 1 {
		log.Printf("permission broker: git baseline file is unreadable: %s", path)
		return map[string][]byte{}, true
	}
	out := map[string][]byte{}
	for _, bot := range doc.Bots {
		id := strings.TrimSpace(bot.ID)
		if id == "" || bot.Blob == "" {
			continue
		}
		out[id] = []byte(bot.Blob)
	}
	return out, false
}

func (e *Engine) persistBaselinesLocked() error {
	ids := make([]string, 0, len(e.savedBaseline))
	for id := range e.savedBaseline {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	doc := gitBaselineDoc{Version: 1, Format: gitBaselineFormat, Bots: make([]gitBaselineBot, 0, len(ids))}
	for _, id := range ids {
		doc.Bots = append(doc.Bots, gitBaselineBot{ID: id, Blob: string(e.savedBaseline[id])})
	}
	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	return writePrivate(e.baselinePath, body)
}

func writePrivate(path string, body []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "baseline-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return os.Chmod(path, 0o600)
}
