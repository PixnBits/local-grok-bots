package permbroker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// collectNeedInfo reads the paths a first-round need_info reply named.
// A refused path returns no files and no audit entries. Content is not logged.
// fileMax and totalMax are the byte caps for this round. A non-positive cap
// refuses before any read.
func collectNeedInfo(ctx context.Context, req Request, in inspected, ws string, paths []string, fileMax, totalMax int) ([]DecisionFile, []AuditFile, bool) {
	if ctx.Err() != nil || strings.TrimSpace(ws) == "" || len(paths) == 0 || len(paths) > needInfoPathsMax {
		return nil, nil, false
	}
	tokens := commandTokens(in)
	seen := map[string]struct{}{}
	type item struct {
		asked string
		rel   string
	}
	items := make([]item, 0, len(paths))
	for _, p := range paths {
		if ctx.Err() != nil || p == "" || utf8.RuneCountInString(p) > needInfoPathMax {
			return nil, nil, false
		}
		if _, dup := seen[p]; dup {
			return nil, nil, false
		}
		seen[p] = struct{}{}
		if !tokenExact(tokens, p) || needInfoPathDenied(p) {
			return nil, nil, false
		}
		rel, ok := needInfoRel(p, req.Cwd, ws)
		if !ok || needInfoPathDenied(rel) {
			return nil, nil, false
		}
		items = append(items, item{asked: p, rel: rel})
	}
	if fileMax < 1 || totalMax < 1 {
		return nil, nil, false
	}
	contents := make([][]byte, 0, len(items))
	total := 0
	for _, it := range items {
		if ctx.Err() != nil {
			return nil, nil, false
		}
		b, err := readBeneath(ws, it.rel, fileMax+1)
		if err != nil || len(b) > fileMax {
			return nil, nil, false
		}
		total += len(b)
		if total > totalMax {
			return nil, nil, false
		}
		contents = append(contents, b)
	}
	files := make([]DecisionFile, len(items))
	audit := make([]AuditFile, len(items))
	for i, it := range items {
		b := contents[i]
		sum := sha256.Sum256(b)
		files[i] = DecisionFile{Path: it.asked, Content: string(b)}
		audit[i] = AuditFile{
			Path:   clip(Redact(it.asked), decisionArgLimit),
			SHA256: hex.EncodeToString(sum[:]),
			Bytes:  len(b),
		}
	}
	return files, audit, true
}

func commandTokens(in inspected) []string {
	out := append([]string(nil), in.Argv...)
	for _, p := range in.Parts {
		out = append(out, p.Argv...)
	}
	return out
}

func tokenExact(tokens []string, path string) bool {
	for _, t := range tokens {
		if t == path {
			return true
		}
	}
	return false
}

func needInfoRel(path, cwd, ws string) (string, bool) {
	if strings.TrimSpace(ws) == "" || path == "" || strings.ContainsRune(path, 0) {
		return "", false
	}
	if operandHasDotDot(path) {
		return "", false
	}
	abs := hostAbs(path, cwd, ws)
	if abs == "" || strings.ContainsRune(abs, 0) {
		return "", false
	}
	ws = filepath.Clean(ws)
	abs = filepath.Clean(abs)
	rel, err := filepath.Rel(ws, abs)
	if err != nil || rel == "" || rel == "." || filepath.IsAbs(rel) {
		return "", false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	for _, c := range strings.Split(rel, string(filepath.Separator)) {
		if c == ".." {
			return "", false
		}
	}
	return rel, true
}

// needInfoPathDenied is the secret denylist for need_info.
// It matches the base name and every path component, case-insensitively,
// and reuses the ceiling credential checks. A .git directory, or a bare
// repo whose name ends in .git, is refused. Callers pass both the asked
// token and the cleaned workspace-relative path that would be opened.
func needInfoPathDenied(p string) bool {
	if secretAskPath(p) || ceilingTokenFile(p) {
		return true
	}
	p = strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	parts := strings.Split(p, "/")
	for _, c := range parts {
		if c == "" || c == "." {
			continue
		}
		if needInfoComponentDenied(c) {
			return true
		}
		low := strings.ToLower(c)
		if low == ".ssh" {
			return true
		}
		if low == ".git" || strings.HasSuffix(low, ".git") {
			return true
		}
	}
	return false
}

func needInfoComponentDenied(c string) bool {
	low := strings.ToLower(c)
	switch {
	case strings.HasPrefix(low, ".env"):
		return true
	case strings.HasSuffix(low, ".pem") || strings.HasSuffix(low, ".key") || strings.HasSuffix(low, ".p12") || strings.HasSuffix(low, ".pfx"):
		return true
	case strings.HasPrefix(low, "id_"):
		return true
	case low == ".git-credentials" || low == ".netrc":
		return true
	case low == "credentials" || strings.HasPrefix(low, "credentials."):
		return true
	case strings.Contains(low, "token") || strings.Contains(low, "secret"):
		return true
	default:
		return false
	}
}
