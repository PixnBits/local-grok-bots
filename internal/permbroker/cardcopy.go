package permbroker

import (
	"path/filepath"
	"strings"
)

// criticalReason is card copy for a path that made the level critical.
// It does not change the level. Other critical commands get an empty string.
// /work is the bot workspace when workspace is set. An absolute path that
// remaps inside is not an outside read. A real escape still is.
func criticalReason(level Level, argv []string, raw, cwd, workspace string) string {
	if level != LevelCritical {
		return ""
	}
	fields := append([]string{}, argv...)
	fields = append(fields, strings.Fields(raw)...)
	for _, f := range fields {
		if f == "~" || strings.HasPrefix(f, "~/") {
			return "Touches your home directory"
		}
	}
	for _, f := range fields {
		if !strings.HasPrefix(f, "/") {
			continue
		}
		if workspace != "" && resolvesInside(f, cwd, workspace) {
			continue
		}
		return "Reads outside the workspace: " + filepath.Clean(f)
	}
	return ""
}
