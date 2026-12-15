package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/PixnBits/local-grok-bots/internal/clisession"
	"github.com/PixnBits/local-grok-bots/internal/sandbox"
	"github.com/PixnBits/local-grok-bots/internal/store"
)

func (a *App) toolReadFile(botID string, args map[string]any) (string, error) {
	root, err := a.shellWorkspace(botID)
	if err != nil {
		return "", err
	}
	rel, err := workspaceRel(root, strArg(args, "path"))
	if err != nil {
		return "", err
	}
	b, err := clisession.ReadRegularInDir(root, rel)
	if err != nil {
		return "", fileErr(err)
	}
	const max = 256 * 1024
	s := string(b)
	if len(s) > max {
		s = s[:max] + "\n…(truncated)"
	}
	return s, nil
}

func (a *App) toolWriteFile(ctx context.Context, bot store.Bot, args map[string]any) (string, error) {
	root, err := a.shellWorkspace(bot.ID)
	if err != nil {
		return "", err
	}
	rel, err := workspaceRel(root, strArg(args, "path"))
	if err != nil {
		return "", err
	}
	if err := a.gateFileWrite(ctx, bot, "write_file", args); err != nil {
		return "", err
	}
	if err := sandbox.CheckWrite(root, filepath.Join(root, rel)); err != nil {
		a.log(bot.ID, "sandbox_block", map[string]any{"path": rel, "detail": err.Error()})
		return "", err
	}
	content := strArg(args, "content")
	if len(content) > 1<<20 {
		return "", errors.New("content too large")
	}
	if err := clisession.WriteRegularInDir(root, rel, []byte(content), 0o644); err != nil {
		return "", fileErr(err)
	}
	if err := ownWorkspaceParents(root, filepath.Join(root, rel)); err != nil {
		return "", err
	}
	return `{"ok":true}`, nil
}

func fileOnceKey(tool string, args map[string]any) string {
	return tool + ":" + strArg(args, "path")
}

func fileToolInput(tool string, args map[string]any) ([]byte, error) {
	switch tool {
	case "edit_file":
		return editToolInput(args)
	case "write_file":
		return json.Marshal(map[string]any{
			"path":    strArg(args, "path"),
			"content": strArg(args, "content"),
		})
	case "delete_file":
		return json.Marshal(map[string]any{"path": strArg(args, "path")})
	default:
		return nil, errors.New("file tool")
	}
}

func editToolInput(args map[string]any) ([]byte, error) {
	body := map[string]any{
		"path":       strArg(args, "path"),
		"old_string": strArg(args, "old_string"),
		"new_string": strArg(args, "new_string"),
	}
	if v, ok := args["expected_count"]; ok {
		body["expected_count"] = v
	}
	return json.Marshal(body)
}

func (a *App) toolEditFile(ctx context.Context, bot store.Bot, args map[string]any) (string, error) {
	root, err := a.shellWorkspace(bot.ID)
	if err != nil {
		return "", err
	}
	rel, err := workspaceRel(root, strArg(args, "path"))
	if err != nil {
		return "", err
	}
	if err := a.gateFileWrite(ctx, bot, "edit_file", args); err != nil {
		return "", err
	}
	if err := sandbox.CheckWrite(root, filepath.Join(root, rel)); err != nil {
		a.log(bot.ID, "sandbox_block", map[string]any{"path": rel, "detail": err.Error()})
		return "", err
	}
	old := strArg(args, "old_string")
	if old == "" {
		return "", errors.New("old_string required")
	}
	if _, ok := args["new_string"]; !ok {
		return "", errors.New("new_string required")
	}
	newStr := strArg(args, "new_string")
	want, set, err := countArg(args["expected_count"])
	if err != nil {
		return "", err
	}
	b, err := clisession.ReadRegularInDir(root, rel)
	if err != nil {
		return "", fileErr(err)
	}
	n := strings.Count(string(b), old)
	if !set && n != 1 {
		return "", fmt.Errorf("old_string matched %d times", n)
	}
	if set && (want < 1 || n != want) {
		return "", fmt.Errorf("old_string matched %d times", n)
	}
	next := strings.Replace(string(b), old, newStr, n)
	if len(next) > 1<<20 {
		return "", errors.New("content too large")
	}
	if err := clisession.WriteRegularInDir(root, rel, []byte(next), 0o644); err != nil {
		return "", fileErr(err)
	}
	return fmt.Sprintf(`{"ok":true,"replacements":%d}`, n), nil
}

func (a *App) toolDeleteFile(ctx context.Context, bot store.Bot, args map[string]any) (string, error) {
	root, err := a.shellWorkspace(bot.ID)
	if err != nil {
		return "", err
	}
	rel, err := workspaceRel(root, strArg(args, "path"))
	if err != nil {
		return "", err
	}
	if err := a.gateFileWrite(ctx, bot, "delete_file", args); err != nil {
		return "", err
	}
	if err := sandbox.CheckWrite(root, filepath.Join(root, rel)); err != nil {
		a.log(bot.ID, "sandbox_block", map[string]any{"path": rel, "detail": err.Error()})
		return "", err
	}
	if err := clisession.RemoveRegularInDir(root, rel); err != nil {
		return "", fileErr(err)
	}
	return `{"ok":true}`, nil
}

func workspaceRel(root, p string) (string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	root = filepath.Clean(root)
	if strings.TrimSpace(p) == "" {
		return "", errors.New("path required")
	}
	if strings.ContainsRune(p, 0) {
		return "", errors.New("invalid path")
	}
	p = filepath.Clean(p)
	// A shell sees the workspace at /work. Map that jail path back here,
	// then keep the escape check on the host path.
	const jailWork = "/work"
	if p == jailWork {
		p = "."
	} else if rest, ok := strings.CutPrefix(p, jailWork+"/"); ok {
		p = filepath.Clean(rest)
	}
	if filepath.IsAbs(p) {
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", errors.New("path escapes workspace")
		}
		p = rel
	}
	if p == "." || p == ".." || strings.HasPrefix(p, ".."+string(filepath.Separator)) {
		return "", errors.New("path escapes workspace")
	}
	host := filepath.Clean(filepath.Join(root, p))
	rel, err := filepath.Rel(root, host)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("path escapes workspace")
	}
	return rel, nil
}

func countArg(v any) (int, bool, error) {
	if v == nil {
		return 0, false, nil
	}
	f, ok := v.(float64)
	if !ok || f != float64(int(f)) || f < 1 || f > 1_000_000 {
		return 0, true, errors.New("expected_count must be an integer >= 1")
	}
	return int(f), true, nil
}

func fileErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, clisession.ErrCredSymlink) {
		return errors.New("symlink refused")
	}
	if errors.Is(err, clisession.ErrNotRegular) {
		return errors.New("not a regular file")
	}
	return err
}
