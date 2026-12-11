package permbroker

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGolden_FilterOutputOperandAsks(t *testing.T) {
	e, ws := readonlyEngine(t, true)
	mustWrite(t, filepath.Join(ws, "f"), "alpha\nbeta\n")
	for _, cmd := range []string{
		"uniq f out",
		"uniq f out.txt",
		"cat f | uniq - out.txt",
		"cat f | uniq f out",
	} {
		t.Run(cmd, func(t *testing.T) {
			wantReadonlyAsk(t, e, ws, cmd)
		})
	}
	for _, cmd := range []string{
		"uniq f",
		"cat f | uniq",
		"uniq not-there",
	} {
		t.Run(cmd, func(t *testing.T) {
			wantReadonlyAllow(t, e, ws, cmd)
		})
	}
}

func TestGolden_FilterOutputFlagAsks(t *testing.T) {
	e, ws := readonlyEngine(t, true)
	mustWrite(t, filepath.Join(ws, "f"), "alpha\nbeta\n")
	for _, cmd := range []string{
		"sort -o out f",
		"sort --output=out f",
		"sort --output out f",
		"sort -ofile f",
		"sort -T tmpdir f",
		"sort --temporary-directory=tmpdir f",
		"sort --temporary-directory tmpdir f",
		"sort --compress-program=cat f",
		"sed -i -n 1p f",
		"sed --in-place -n 1p f",
		"find . -fprint out",
		"find . -fprintf out %f",
		"find . -fls out",
		"find . -fprint0 out",
		"cut --output-delimiter=, f",
		"cat f | column -t",
	} {
		t.Run(cmd, func(t *testing.T) {
			if cmd == "cat f | column -t" {
				wantReadonlyAllow(t, e, ws, cmd)
				return
			}
			wantReadonlyAsk(t, e, ws, cmd)
		})
	}
	// A separator value is not an output file.
	wantReadonlyAllow(t, e, ws, "cat f | column -o ,")
}

func TestDecisionModel_FilterOutputAsks(t *testing.T) {
	cmds := []string{
		"uniq f out",
		"uniq f out.txt",
		"cat f | uniq - out.txt",
		"cat f | uniq f out",
		"sort -o out f",
	}
	for _, auto := range []bool{true, false} {
		for _, cmd := range cmds {
			name := cmd
			if !auto {
				name = "noauto " + cmd
			}
			t.Run(name, func(t *testing.T) {
				dm, _ := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
				e, ws := readonlyEngine(t, auto)
				mustWrite(t, filepath.Join(ws, "f"), "alpha\nbeta\n")
				e.SetDecisionModel(dm, true)
				d := readonlyEval(e, ws, cmd)
				if d.Verdict == VerdictAllow {
					t.Fatalf("auto %v %s %+v", auto, cmd, d)
				}
			})
		}
	}
}

func TestCommandMayAllowRejectsFilterOutput(t *testing.T) {
	in := inspected{Literal: true, Eligible: true, Level: LevelLow, Argv: []string{"uniq", "f", "out"}}
	if commandMayAllow(in) {
		t.Fatal("output positional")
	}
	in.Argv = []string{"sort", "-o", "out", "f"}
	if commandMayAllow(in) {
		t.Fatal("output flag")
	}
	in.Argv = []string{"uniq", "f"}
	if !commandMayAllow(in) {
		t.Fatal("input only")
	}
}

func TestGolden_FilterSymlinkOperandAsks(t *testing.T) {
	e, ws := readonlyEngine(t, true)
	mustWrite(t, filepath.Join(ws, "f"), "alpha\nbeta\n")
	mustWrite(t, filepath.Join(ws, "x"), "x\n")
	mustWrite(t, filepath.Join(ws, "pf"), "pf\n")
	mustWrite(t, filepath.Join(ws, "sub", "f"), "sub\n")
	outside := t.TempDir()
	mustWrite(t, filepath.Join(outside, "secret"), "secret\n")
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(ws, "link-out")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(ws, "link-passwd")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(ws, "missing-target"), filepath.Join(ws, "link-dangling")); err != nil {
		t.Fatal(err)
	}
	mustDirlink(t, ws)
	mustOutsideDir(t, ws, "symdir")
	mustOutsideDir(t, ws, "linkdir")
	ask := []string{
		"sort link-passwd",
		"uniq link-passwd",
		"cut -f1 link-passwd",
		"wc link-passwd",
		"head link-passwd",
		"tail link-passwd",
		"cat link-passwd",
		"grep a link-passwd",
		"jq . link-passwd",
		"cat f | sort link-out",
		"cat f | uniq link-passwd",
		"cat f | cut -f1 link-passwd",
		"cat f | wc link-passwd",
		"sort link-dangling",
		"uniq link-dangling",
	}
	for _, row := range []struct{ name, cmd string }{
		{"dirlink_dotdot_outside", "cat dirlink/../outside"},
		{"dirlink_dotdot_missing", "head dirlink/../missing"},
		{"decoy_dirlink_dotdot_f", "cat dirlink/../f"},
		{"ls_dirlink_dotdot", "ls dirlink/.."},
		{"ls_dirlink_dotdot_slash", "ls dirlink/../"},
		{"find_dirlink_dotdot", "find dirlink/.."},
		{"dot_dirlink_dotdot_x", "cat ./dirlink/../x"},
		{"cat_dotdot_x", "cat ../x"},
		{"symdir_dotdot_cat", "cat symdir/../f"},
		{"symdir_dotdot_wc", "wc symdir/../f"},
		{"symdir_dotdot_head", "head symdir/../f"},
		{"symdir_dotdot_tail", "tail symdir/../f"},
		{"symdir_dotdot_grep", "grep x symdir/../f"},
		{"symdir_dotdot_sed", "sed -n 1p symdir/../f"},
		{"linkdir_dotdot_wc", "wc linkdir/../pf"},
		{"git_c_dirlink_dotdot_status", "git -C dirlink/.. status"},
		{"git_c_dirlink_dotdot_slash_diff", "git -C dirlink/../ diff"},
		{"git_status_dirlink_dotdot", "git status -- dirlink/.."},
		{"git_c_dirlink_dotdot_slash_diff_stat", "git -C dirlink/../ diff --stat"},
	} {
		t.Run(row.name, func(t *testing.T) {
			wantReadonlyAsk(t, e, ws, row.cmd)
		})
	}
	for _, cmd := range ask {
		t.Run(cmd, func(t *testing.T) {
			wantReadonlyAsk(t, e, ws, cmd)
		})
	}
	for _, cmd := range []string{
		"sort f",
		"uniq f",
		"wc f",
		"cut -f1 f",
		"head f",
		"cat f",
		"cat sub/f",
		"cat f | sort",
		"cat f | wc",
	} {
		t.Run(cmd, func(t *testing.T) {
			wantReadonlyAllow(t, e, ws, cmd)
		})
	}
}

func TestDecisionModel_FilterDotDotAsks(t *testing.T) {
	rows := []struct{ name, cmd string }{
		{"dirlink_dotdot_outside", "cat dirlink/../outside"},
		{"dirlink_dotdot_missing", "head dirlink/../missing"},
		{"decoy_dirlink_dotdot_f", "cat dirlink/../f"},
		{"ls_dirlink_dotdot", "ls dirlink/.."},
		{"ls_dirlink_dotdot_slash", "ls dirlink/../"},
		{"find_dirlink_dotdot", "find dirlink/.."},
		{"dot_dirlink_dotdot_x", "cat ./dirlink/../x"},
		{"cat_dotdot_x", "cat ../x"},
		{"symdir_dotdot_cat", "cat symdir/../f"},
		{"symdir_dotdot_wc", "wc symdir/../f"},
		{"symdir_dotdot_head", "head symdir/../f"},
		{"symdir_dotdot_tail", "tail symdir/../f"},
		{"git_c_dirlink_dotdot_status", "git -C dirlink/.. status"},
		{"git_c_dirlink_dotdot_slash_diff", "git -C dirlink/../ diff"},
		{"git_status_dirlink_dotdot", "git status -- dirlink/.."},
		{"git_c_dirlink_dotdot_slash_diff_stat", "git -C dirlink/../ diff --stat"},
	}
	dm, _ := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
	e, ws := readonlyEngine(t, false)
	mustWrite(t, filepath.Join(ws, "f"), "alpha\nbeta\n")
	mustWrite(t, filepath.Join(ws, "x"), "x\n")
	mustDirlink(t, ws)
	mustOutsideDir(t, ws, "symdir")
	e.SetDecisionModel(dm, true)
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			d := readonlyEval(e, ws, row.cmd)
			if d.Verdict == VerdictAllow {
				t.Fatalf("%s %+v", row.cmd, d)
			}
		})
	}
}

func TestDecisionModel_FilterSymlinkOperandAsks(t *testing.T) {
	rows := []string{
		"sort link-passwd",
		"uniq link-passwd",
		"cut -f1 link-passwd",
	}
	for _, auto := range []bool{false, true} {
		for _, cmd := range rows {
			name := cmd
			if !auto {
				name = "noauto " + cmd
			}
			t.Run(name, func(t *testing.T) {
				dm, _ := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
				e, ws := readonlyEngine(t, auto)
				if err := os.Symlink("/etc/passwd", filepath.Join(ws, "link-passwd")); err != nil {
					t.Fatal(err)
				}
				e.SetDecisionModel(dm, true)
				d := readonlyEval(e, ws, cmd)
				if d.Verdict == VerdictAllow {
					t.Fatalf("%s %+v", cmd, d)
				}
			})
		}
	}
}

func mustDirlink(t *testing.T, ws string) {
	t.Helper()
	parent := t.TempDir()
	inner := filepath.Join(parent, "inner")
	if err := os.Mkdir(inner, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(parent, "outside"), "outside\n")
	if err := os.Symlink(inner, filepath.Join(ws, "dirlink")); err != nil {
		t.Fatal(err)
	}
}

func mustOutsideDir(t *testing.T, ws, name string) {
	t.Helper()
	if err := os.Symlink(t.TempDir(), filepath.Join(ws, name)); err != nil {
		t.Fatal(err)
	}
}
