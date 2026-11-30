package permbroker

import "testing"

func TestGitRemoteListingIsRead(t *testing.T) {
	resolve := func(string) (string, bool) { return "/usr/bin/git", true }
	reads := [][]string{
		{"git", "remote"},
		{"git", "remote", "-v"},
		{"git", "remote", "--verbose"},
		{"git", "--no-pager", "remote"},
		{"git", "--no-pager", "remote", "-v"},
		{"git", "-C", "/work", "remote", "--verbose"},
	}
	for _, argv := range reads {
		c := classifyArgv(argv, "/work", "/work", nil, resolve)
		if c.Level != LevelLow || c.Hard || !c.Eligible || !readOnlyArgv(argv) {
			t.Fatalf("%v %+v read=%v", argv, c, readOnlyArgv(argv))
		}
	}
	stays := [][]string{
		{"git", "remote", "add", "origin", "https://example.invalid/x.git"},
		{"git", "remote", "set-url", "origin", "https://example.invalid/x.git"},
		{"git", "remote", "remove", "origin"},
		{"git", "remote", "rename", "origin", "up"},
		{"git", "remote", "prune", "origin"},
		{"git", "remote", "update"},
		{"git", "remote", "show"},
		{"git", "remote", "show", "origin"},
		{"git", "remote", "get-url", "origin"},
		{"git", "remote", "-vv"},
		{"git", "remote", "-v", "origin"},
		{"git", "remote", "--verbose", "-v"},
	}
	for _, argv := range stays {
		c := classifyArgv(argv, "/work", "/work", nil, resolve)
		if c.Level != LevelCritical || readOnlyArgv(argv) {
			t.Fatalf("%v %+v read=%v", argv, c, readOnlyArgv(argv))
		}
	}
}
