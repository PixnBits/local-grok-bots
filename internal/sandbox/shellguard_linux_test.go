//go:build linux

package sandbox

import (
	"bufio"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func countFDs(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(ents)
}

func procState(pid int) (string, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return "", err
	}
	s := string(b)
	i := strings.LastIndex(s, ")")
	if i < 0 || i+2 >= len(s) {
		return "", os.ErrInvalid
	}
	fields := strings.Fields(strings.TrimSpace(s[i+1:]))
	if len(fields) == 0 {
		return "", os.ErrInvalid
	}
	return fields[0], nil
}

func waitState(t *testing.T, pid int, want string) string {
	t.Helper()
	var last string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st, err := procState(pid)
		if err != nil {
			return ""
		}
		last = st
		if st == want || (want == "dead" && (st == "Z" || st == "X")) {
			return st
		}
		time.Sleep(20 * time.Millisecond)
	}
	return last
}

func startSleep(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("sleep", "120")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})
	return cmd
}

func startTree(t *testing.T) (root *exec.Cmd, push, extra int) {
	t.Helper()
	cmd := exec.Command("bash", "-c", "sleep 120 &\necho $!\nsleep 120 &\necho $!\nwait\n")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(stdout)
	var kids []int
	for i := 0; i < 2; i++ {
		if !sc.Scan() {
			t.Fatalf("tree output: %v", sc.Err())
		}
		n, err := strconv.Atoi(strings.TrimSpace(sc.Text()))
		if err != nil || n <= 1 {
			t.Fatalf("tree pid %q", sc.Text())
		}
		kids = append(kids, n)
	}
	t.Cleanup(func() {
		for _, pid := range kids {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})
	return cmd, kids[0], kids[1]
}

func TestShellGuardClosesPidfds(t *testing.T) {
	child := startSleep(t)
	before := countFDs(t)
	g := &ShellGuard{}
	g.noteJail(os.Getpid())
	g.notePush(child.Process.Pid)
	g.notePush(child.Process.Pid)
	g.clearPush(child.Process.Pid)
	g.Close()
	g.Close()
	if got := countFDs(t); got != before {
		t.Fatalf("fds before %d after %d", before, got)
	}
}

func TestTrimSignalsDescendant(t *testing.T) {
	root, push, extra := startTree(t)
	if parentPID(push) != root.Process.Pid || parentPID(extra) != root.Process.Pid {
		t.Fatalf("tree parents push=%d extra=%d root=%d", parentPID(push), parentPID(extra), root.Process.Pid)
	}
	g := &ShellGuard{}
	defer g.Close()
	g.noteJail(root.Process.Pid)
	g.notePush(push)
	var refused []int
	g.OnRefused = func(pid int, reason string) {
		refused = append(refused, pid)
	}
	if !g.Trim() {
		t.Fatal("Trim returned false")
	}
	if len(refused) != 0 {
		t.Fatalf("refused %v", refused)
	}
	if st := waitState(t, extra, "dead"); st == "R" || st == "S" || st == "T" || st == "t" {
		t.Fatalf("extra state %q", st)
	}
	st, err := procState(push)
	if err != nil || st == "T" || st == "t" || st == "Z" {
		t.Fatalf("push state %q %v", st, err)
	}
	rst, err := procState(root.Process.Pid)
	if err != nil || rst == "T" || rst == "t" || rst == "Z" {
		t.Fatalf("root state %q %v", rst, err)
	}
}

func TestTrimRefusesNonDescendant(t *testing.T) {
	root := startSleep(t)
	sib := startSleep(t)
	g := &ShellGuard{}
	defer g.Close()
	g.noteJail(root.Process.Pid)
	g.notePush(sib.Process.Pid)
	var reasons []string
	g.OnRefused = func(pid int, reason string) {
		if pid == sib.Process.Pid {
			reasons = append(reasons, reason)
		}
	}
	if g.Trim() {
		t.Fatal("Trim signalled")
	}
	if len(reasons) == 0 {
		t.Fatal("refusal hook did not fire")
	}
	st, err := procState(sib.Process.Pid)
	if err != nil || st == "T" || st == "t" || st == "Z" {
		t.Fatalf("sibling state %q %v", st, err)
	}
}

func TestTrimRefusesReusedPushPID(t *testing.T) {
	root := startSleep(t)
	procA := startSleep(t)
	procB := startSleep(t)
	g := &ShellGuard{}
	defer g.Close()
	g.noteJail(root.Process.Pid)
	g.notePush(procA.Process.Pid)
	if err := procA.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = procA.Wait()
	aPID := procA.Process.Pid
	bPID := procB.Process.Pid
	bParent := parentPID(bPID)
	g.parentOf = func(pid int) int {
		if pid == aPID || pid == bPID {
			return bParent
		}
		if pid == bParent {
			return 1
		}
		return parentPID(pid)
	}
	g.childrenOf = func() map[int][]int {
		return map[int][]int{root.Process.Pid: {bPID}}
	}
	var sawB, sawA bool
	g.OnRefused = func(pid int, reason string) {
		if pid == bPID {
			sawB = true
		}
		if pid == aPID {
			sawA = true
		}
		if reason == "" {
			t.Errorf("empty reason for %d", pid)
		}
	}
	if g.Trim() {
		t.Fatal("Trim signalled")
	}
	if !sawA || !sawB {
		t.Fatalf("refusals A=%v B=%v", sawA, sawB)
	}
	st, err := procState(bPID)
	if err != nil || st == "T" || st == "t" || st == "Z" {
		t.Fatalf("B state %q %v", st, err)
	}
}

func TestTrimDeadRootPidfdSendsNothing(t *testing.T) {
	root, push, extra := startTree(t)
	g := &ShellGuard{}
	defer g.Close()
	g.noteJail(root.Process.Pid)
	g.notePush(push)
	if err := root.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = root.Wait()
	rootPID := root.Process.Pid
	g.parentOf = func(pid int) int {
		if pid == extra || pid == push {
			return rootPID
		}
		return 1
	}
	g.childrenOf = func() map[int][]int {
		return map[int][]int{rootPID: {extra}}
	}
	var reasons []string
	g.OnRefused = func(pid int, reason string) {
		if pid == extra {
			reasons = append(reasons, reason)
		}
	}
	if g.Trim() {
		t.Fatal("Trim signalled")
	}
	if len(reasons) == 0 || reasons[0] != "jail root pidfd is dead" {
		t.Fatalf("reasons %v", reasons)
	}
	st, err := procState(extra)
	if err != nil || st == "T" || st == "t" || st == "Z" {
		t.Fatalf("extra state %q %v", st, err)
	}
	st, err = procState(push)
	if err != nil || st == "T" || st == "t" || st == "Z" {
		t.Fatalf("push state %q %v", st, err)
	}
}

func startLeader(t *testing.T) (root *exec.Cmd, child int) {
	t.Helper()
	cmd := exec.Command("bash", "-c", "sleep 120 &\necho $!\nwait\n")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(stdout)
	if !sc.Scan() {
		t.Fatalf("leader output: %v", sc.Err())
	}
	n, err := strconv.Atoi(strings.TrimSpace(sc.Text()))
	if err != nil || n <= 1 {
		t.Fatalf("leader pid %q", sc.Text())
	}
	t.Cleanup(func() {
		_ = syscall.Kill(n, syscall.SIGKILL)
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})
	return cmd, n
}

func stillRunning(t *testing.T, pid int) {
	t.Helper()
	st, err := procState(pid)
	if err != nil || st == "T" || st == "t" || st == "Z" || st == "X" {
		t.Fatalf("pid %d state %q %v", pid, st, err)
	}
}

func endedProc(t *testing.T, pid int) {
	t.Helper()
	st := waitState(t, pid, "dead")
	if st == "R" || st == "S" || st == "D" || st == "T" || st == "t" {
		t.Fatalf("pid %d state %q", pid, st)
	}
}

func TestKillEndsJailTree(t *testing.T) {
	root, child := startLeader(t)
	outside := exec.Command("sleep", "120")
	outside.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: root.Process.Pid}
	if err := outside.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if outside.Process != nil {
			_ = outside.Process.Kill()
		}
		_ = outside.Wait()
	})
	pgid, err := syscall.Getpgid(outside.Process.Pid)
	if err != nil || pgid != root.Process.Pid {
		t.Fatalf("pgid %d err %v root %d", pgid, err, root.Process.Pid)
	}
	if parentPID(child) != root.Process.Pid {
		t.Fatalf("child parent %d root %d", parentPID(child), root.Process.Pid)
	}
	if parentPID(outside.Process.Pid) == root.Process.Pid {
		t.Fatal("outside process is a child of the jail root")
	}
	g := &ShellGuard{}
	defer g.Close()
	g.noteJail(root.Process.Pid)
	g.notePush(child)
	g.Kill()
	endedProc(t, child)
	endedProc(t, root.Process.Pid)
	stillRunning(t, outside.Process.Pid)
}

// startOutlivingRoot starts a process that keeps running after its child
// exits. exited closes when the root has been reaped.
func startOutlivingRoot(t *testing.T) (root *exec.Cmd, child int, exited <-chan struct{}) {
	t.Helper()
	cmd := exec.Command("bash", "-c", "sleep 120 & echo $!; while :; do sleep 1; done")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(stdout)
	if !sc.Scan() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("root output: %v", sc.Err())
	}
	n, err := strconv.Atoi(strings.TrimSpace(sc.Text()))
	if err != nil || n <= 1 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("child pid %q", sc.Text())
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		_ = syscall.Kill(n, syscall.SIGKILL)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	})
	return cmd, n, done
}

func TestKillEndsRootThatOutlivesItsChild(t *testing.T) {
	root, child, exited := startOutlivingRoot(t)
	if parentPID(child) != root.Process.Pid {
		t.Fatalf("child parent %d root %d", parentPID(child), root.Process.Pid)
	}
	g := &ShellGuard{}
	defer g.Close()
	g.noteJail(root.Process.Pid)
	g.Kill()
	endedProc(t, child)
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		st, err := procState(root.Process.Pid)
		t.Fatalf("root pid %d state %q %v", root.Process.Pid, st, err)
	}
}

func TestKillNoopWhenRootUnusable(t *testing.T) {
	victim := startSleep(t)
	g := &ShellGuard{}
	defer g.Close()
	g.noteJail(victim.Process.Pid)
	g.mu.Lock()
	g.root = 1
	g.mu.Unlock()
	g.parentOf = func(pid int) int {
		if pid == victim.Process.Pid {
			return 1
		}
		return 0
	}
	g.childrenOf = func() map[int][]int {
		return map[int][]int{1: {victim.Process.Pid}}
	}
	g.Kill()
	stillRunning(t, victim.Process.Pid)
}

func TestKillNoopWhenRootPidfdDead(t *testing.T) {
	t.Run("exited", func(t *testing.T) {
		root := startSleep(t)
		extra := startSleep(t)
		g := &ShellGuard{}
		defer g.Close()
		g.noteJail(root.Process.Pid)
		if err := root.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = root.Wait()
		rootPID := root.Process.Pid
		extraPID := extra.Process.Pid
		g.parentOf = func(pid int) int {
			if pid == extraPID {
				return rootPID
			}
			return 1
		}
		g.childrenOf = func() map[int][]int {
			return map[int][]int{rootPID: {extraPID}}
		}
		g.Kill()
		stillRunning(t, extraPID)
	})
	t.Run("closed", func(t *testing.T) {
		root := startSleep(t)
		g := &ShellGuard{}
		defer g.Close()
		g.noteJail(root.Process.Pid)
		g.mu.Lock()
		fd := g.rootFD.n
		if !g.rootFD.open {
			g.mu.Unlock()
			t.Fatal("root pidfd missing")
		}
		g.rootFD.open = false
		g.rootFD.n = -1
		g.mu.Unlock()
		closePidfd(fd)
		g.Kill()
		stillRunning(t, root.Process.Pid)
	})
}
