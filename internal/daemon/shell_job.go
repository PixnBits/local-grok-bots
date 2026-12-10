package daemon

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PixnBits/local-grok-bots/internal/github"
	"github.com/PixnBits/local-grok-bots/internal/id"
	"github.com/PixnBits/local-grok-bots/internal/sandbox"
	"github.com/PixnBits/local-grok-bots/internal/store"
)

// shellLease owns the resources a background shell must keep after the tool
// call returns: the github proxy, the shell guard, and the job context.
type shellLease struct {
	app        *App
	botID      string
	sock       string
	px         *github.Proxy
	guard      *sandbox.ShellGuard
	cancel     context.CancelFunc
	stopTimers func()
}

func (l *shellLease) release() {
	if l == nil {
		return
	}
	if l.stopTimers != nil {
		l.stopTimers()
		l.stopTimers = nil
	}
	if l.px != nil {
		l.px.Close()
		l.px = nil
	}
	if l.app != nil && l.sock != "" {
		l.app.clearGitHubSock(l.botID, l.sock)
		l.sock = ""
	}
	if l.guard != nil {
		l.guard.Close()
		l.guard = nil
	}
	if l.cancel != nil {
		l.cancel()
		l.cancel = nil
	}
}

type shellOut struct {
	res sandbox.Result
	err error
}

func shellBackgroundArg(args map[string]any) (bool, error) {
	v, ok := args["background"]
	if !ok || v == nil {
		return false, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("run_shell: \"background\" must be a boolean")
	}
	return b, nil
}

// execRunShell runs a jailed command. A short command returns its output.
// background true, or the shell cap with no push in flight, keeps the
// process as a daemon child and returns a job id. The job context is the
// app context, so the tool returning does not kill it.
func (a *App) execRunShell(ctx context.Context, bot store.Bot, args map[string]any) (string, error) {
	command, err := shellCommandArg(args)
	if err != nil {
		return "", err
	}
	immediate, err := shellBackgroundArg(args)
	if err != nil {
		return "", err
	}
	jobsOn := a.jobsEnabled()
	if immediate && !jobsOn {
		return "", errors.New("run_shell: background jobs are off")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	current := bot
	if fresh, err := a.st.GetBot(bot.ID); err == nil {
		current = fresh
	}
	stopStamp := a.jobStopStamp(current.ID)
	turnPol := a.effPol(current.ID)
	parent := a.ctx
	if parent == nil {
		parent = context.Background()
	}
	runCtx, runCancel := context.WithCancel(parent)
	marker := &shellJobCtx{id: id.New()}
	runCtx = withShellJob(runCtx, marker)
	var state atomic.Int32
	adopted := make(chan struct{})
	var adoptedOnce sync.Once
	notifyAdopted := func() { adoptedOnce.Do(func() { close(adopted) }) }
	go func() {
		select {
		case <-ctx.Done():
			if state.CompareAndSwap(0, 2) {
				runCancel()
			}
		case <-adopted:
		case <-runCtx.Done():
		}
	}()
	shellCancel := func() {
		if state.Load() == 1 || marker.adopted.Load() {
			return
		}
		runCancel()
	}
	lease := &shellLease{app: a, botID: current.ID, cancel: runCancel}
	handed := false
	// pushDone closes when no push handler is inside OnPush. A shell cap that
	// ends the command must not release (and cancel) while a handler is still
	// running: that cancel would deny the card.
	pushDone := make(chan struct{})
	var pushDoneOnce sync.Once
	signalPushDone := func() { pushDoneOnce.Do(func() { close(pushDone) }) }
	var releaseOnce sync.Once
	releaseLease := func() { releaseOnce.Do(func() { lease.release() }) }

	guard := &sandbox.ShellGuard{}
	lease.guard = guard
	guard.OnRefused = func(pid int, reason string) {
		a.noteShellSignalRefused(current, pid, reason)
	}
	var timerMu sync.Mutex
	var shellTimer *time.Timer
	var pushTimer *time.Timer
	var timerFired bool
	var capHeld bool
	var capMissed bool
	// capSpent means the shell cap already fired while a push was in
	// flight. The rest of the command is still capped: a later timer
	// kills it instead of adopting a background job.
	var capSpent bool
	var pushDepth int
	var pushSnips []string
	var shellStart time.Time
	var shellBudget time.Duration
	var shellLeft time.Duration
	var resumeShell func(time.Duration)
	defer func() {
		if handed {
			return
		}
		timerMu.Lock()
		livePush := pushDepth > 0 && capHeld
		timerMu.Unlock()
		if !livePush {
			releaseLease()
			return
		}
		go func() {
			<-pushDone
			releaseLease()
		}()
	}()
	detach := make(chan struct{})
	var detachOnce sync.Once
	signalDetach := func() { detachOnce.Do(func() { close(detach) }) }
	armShell := func(d time.Duration) {
		if shellTimer != nil {
			shellTimer.Stop()
		}
		shellStart = time.Now()
		shellBudget = d
		shellTimer = time.AfterFunc(d, func() {
			timerMu.Lock()
			timerFired = true
			depth := pushDepth
			spent := capSpent
			if depth > 0 {
				capSpent = true
			}
			timerMu.Unlock()
			if depth == 0 {
				if spent || !jobsOn || a.jobAdoptBlocked(current.ID, stopStamp) {
					shellCancel()
					return
				}
				signalDetach()
				return
			}
			if guard.Trim() {
				timerMu.Lock()
				capHeld = true
				timerMu.Unlock()
				// Other shell work was still running. End it at the shell
				// cap. Kill does not cancel the push handler, so the card
				// stays pending and a background push does not extend the
				// command.
				guard.Kill()
				return
			}
			timerMu.Lock()
			left := shellLeft
			ended := pushDepth == 0
			if !ended {
				capMissed = true
			}
			timerMu.Unlock()
			if ended {
				resumeShell(left)
			}
		})
	}
	resumeShell = func(left time.Duration) {
		if marker.adopted.Load() {
			return
		}
		if left <= 0 {
			shellCancel()
			return
		}
		if left < time.Second {
			left = time.Second
		}
		timerMu.Lock()
		armShell(left)
		timerMu.Unlock()
	}
	cap := a.shellCap(current)
	if !immediate {
		timerMu.Lock()
		armShell(cap)
		timerMu.Unlock()
	}
	lease.stopTimers = func() {
		timerMu.Lock()
		if shellTimer != nil {
			shellTimer.Stop()
			shellTimer = nil
		}
		if pushTimer != nil {
			pushTimer.Stop()
			pushTimer = nil
		}
		timerMu.Unlock()
	}

	ghSock := ""
	ghRepos := turnPol.EffectiveGitHubRepos(current.GitHubAllow)
	author, email, aerr := github.CommitAuthor(current.Name, turnPol.GitHub.AuthorName, turnPol.GitHub.AuthorEmail)
	if aerr != nil {
		author, email = "", ""
	}
	if granted(current.Grants, "github") {
		opened, perr := a.openGitHubProxy(current)
		if perr != nil || opened == nil {
			a.auditGitHubDecision(current, "github_proxy_denied", "", "", "deny", "proxy unavailable")
		} else {
			lease.px = opened
			ghSock = opened.Sock()
			lease.sock = ghSock
			a.noteGitHubSock(current.ID, ghSock)
		}
	}
	gate := &gitHubGate{px: lease.px}
	a.observeProtectBaseline()
	protect := a.shellProtectBot(current.ID)
	binds := a.cfg.BuildBinds
	if granted(current.Grants, "build") {
		var blocked []sandbox.Event
		binds, blocked = guardBuildBinds(protect, binds)
		for _, ev := range blocked {
			a.recordSandbox(current.ID, ev)
		}
	}
	cleanBash, gerr := a.gateShell(ctx, current, command)
	if gerr != nil {
		return "", gerr
	}
	shellWS, werr := a.shellWorkspace(current.ID)
	if werr != nil {
		a.clearShellPlan(current.ID)
		return "", werr
	}
	rel, rerr := a.shellExecRel(current.ID, shellWS)
	if rerr != nil {
		a.clearShellPlan(current.ID)
		return "", rerr
	}

	logRel := jobLogRel(marker.id)
	reserved := false
	var sink *jobSink
	var pidfd atomic.Int32
	if jobsOn {
		sink = &jobSink{}
	}
	if immediate {
		if err := a.reserveJob(current, marker.id, command, logRel); err != nil {
			return "", err
		}
		reserved = true
		logFile, lerr := openJobLog(shellWS, marker.id)
		if lerr != nil {
			a.dropReserved(true, marker.id, lerr)
			return "", lerr
		}
		sink.Adopt(logFile)
	}
	started := make(chan int, 1)
	done := make(chan shellOut, 1)
	goEnv := turnPol.EffectiveGoEnv()
	go func() {
		res, runErr := sandbox.Run(runCtx, sandbox.Request{
			Workspace:       shellWS,
			Command:         command,
			Chdir:           rel,
			CleanBash:       cleanBash,
			Grants:          current.Grants,
			NetAllow:        current.NetAllow,
			SSHAllow:        current.SSHAllow,
			BuildBinds:      binds,
			Protect:         protect,
			ProtectInodes:   a.protectInodes(),
			ProtectTripped:  a.protectBlockReason(),
			SSHKey:          a.sshKeyPath(),
			GitHubSock:      ghSock,
			GitHubRepos:     ghRepos,
			GitAuthor:       author,
			GitAuthorEmail:  email,
			GitAuthorRefuse: aerr != nil,
			BotGoRoot:       goRootForBot(a.cfg.DataDir, current.ID),
			GoProxy:         goEnv.Proxy,
			GoToolchain:     goEnv.Toolchain,
			GoFlags:         goEnv.Flags,
			GoSumDB:         goEnv.SumDB,
			NodePath:        turnPol.NodePath,
			Guard:           guard,
			Output:          sink,
			OnStart: func(pgid int) {
				if !jobsOn {
					return
				}
				if fd := openJobPidfd(pgid); fd > 0 {
					pidfd.Store(int32(fd))
				}
				if immediate {
					if state.CompareAndSwap(0, 1) {
						marker.adopted.Store(true)
					}
				}
				select {
				case started <- pgid:
				default:
					closeJobPidfd(int(pidfd.Swap(0)))
				}
			},
			OnPushStart: func() {
				timerMu.Lock()
				defer timerMu.Unlock()
				if marker.adopted.Load() {
					pushDepth++
					return
				}
				if pushDepth == 0 {
					// prompt_timeout must not cancel the shell or deny the
					// card. A foreground push pauses the shell cap. A
					// background push does not: the cap still trims and
					// ends the command. timerFired stays the shell-cap flag.
					shellLeft = shellBudget - time.Since(shellStart)
				}
				pushDepth++
			},
			OnPushEnd: func() {
				timerMu.Lock()
				if pushDepth > 0 {
					pushDepth--
				}
				if pushDepth == 0 && pushTimer != nil {
					pushTimer.Stop()
					pushTimer = nil
				}
				held := capHeld && pushDepth == 0
				missed := capMissed && pushDepth == 0
				left := shellLeft
				ended := pushDepth == 0
				if ended {
					capMissed = false
				}
				timerMu.Unlock()
				if ended {
					signalPushDone()
				}
				if marker.adopted.Load() {
					return
				}
				if held {
					shellCancel()
					return
				}
				if missed {
					resumeShell(left)
				}
			},
			OnPush: func(pctx context.Context, cwd string, pushArgs []string) sandbox.PushResult {
				var res sandbox.PushResult
				if gitPushHook != nil {
					res = gitPushHook(pctx, current, cwd, pushArgs)
				} else {
					res = a.handleGitPush(pctx, ctx, current, gate, cwd, pushArgs)
				}
				if res.Stdout != "" || res.Stderr != "" {
					timerMu.Lock()
					pushSnips = append(pushSnips, res.Stdout, res.Stderr)
					timerMu.Unlock()
					if res.Stdout != "" {
						_, _ = sink.Write([]byte(res.Stdout))
					}
					if res.Stderr != "" {
						_, _ = sink.Write([]byte(res.Stderr))
					}
				}
				return res
			},
			Dial: a.shellDial,
		})
		done <- shellOut{res: res, err: runErr}
	}()

	finish := func(out shellOut) (string, error) {
		closeJobPidfd(int(pidfd.Swap(0)))
		if sink != nil {
			sink.close()
		}
		a.dropReserved(reserved, marker.id, out.err)
		timerMu.Lock()
		fired := timerFired
		snips := append([]string{}, pushSnips...)
		timerMu.Unlock()
		return a.finishShell(ctx, current, shellWS, cap, fired, snips, out.res, out.err)
	}

	var pgid int
	select {
	case pgid = <-started:
	case out := <-done:
		return finish(out)
	case <-ctx.Done():
		runCancel()
		return finish(<-done)
	}
	if immediate && state.Load() != 1 {
		runCancel()
		return finish(<-done)
	}
	if !immediate {
		select {
		case out := <-done:
			return finish(out)
		case <-detach:
			select {
			case out := <-done:
				return finish(out)
			default:
			}
		case <-ctx.Done():
			runCancel()
			return finish(<-done)
		}
		if !jobsOn || a.jobAdoptBlocked(current.ID, stopStamp) {
			runCancel()
			return finish(<-done)
		}
		if !state.CompareAndSwap(0, 1) {
			runCancel()
			return finish(<-done)
		}
		marker.adopted.Store(true)
	}
	if !jobsOn || sink == nil || a.jobAdoptBlocked(current.ID, stopStamp) {
		runCancel()
		return finish(<-done)
	}
	select {
	case out := <-done:
		return finish(out)
	default:
	}
	if !sink.isAdopted() {
		if !reserved {
			if err := a.reserveJob(current, marker.id, command, logRel); err != nil {
				runCancel()
				<-done
				closeJobPidfd(int(pidfd.Swap(0)))
				sink.close()
				return "", err
			}
			reserved = true
		}
		logFile, lerr := openJobLog(shellWS, marker.id)
		if lerr != nil {
			runCancel()
			<-done
			closeJobPidfd(int(pidfd.Swap(0)))
			sink.close()
			_, _ = a.st.FinishJob(marker.id, store.JobError, nil, "log")
			reserved = false
			return "", lerr
		}
		sink.Adopt(logFile)
	}
	notifyAdopted()
	_ = a.st.SetJobPGID(marker.id, pgid)
	live := &liveJob{
		id: marker.id, botID: current.ID, command: command, pgid: pgid,
		pidfd: int(pidfd.Swap(0)), logPath: logRel,
		shellWS: shellWS, sink: sink, lease: lease, cancel: runCancel,
		started: time.Now(), stopStamp: stopStamp, stopStamped: true,
	}
	if !a.addLive(live) {
		if live.claim(store.JobStopped) {
			live.killGroup()
		}
		a.denyJobCards(live)
		live.closePidfd()
		runCancel()
		return finish(<-done)
	}
	life := a.jobLifetime(current)
	live.timer = time.AfterFunc(life, func() {
		if !live.claim(store.JobExpired) {
			return
		}
		live.killGroup()
		a.denyJobCards(live)
		runCancel()
	})
	handed = true
	a.noteJobStarted(live)
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		a.finishJob(live, <-done)
	}()
	return jobRunningText(marker.id, logRel), nil
}

func (a *App) finishShell(ctx context.Context, bot store.Bot, shellWS string, cap time.Duration, timerFired bool, snips []string, res sandbox.Result, err error) (string, error) {
	a.recordSandboxEvents(bot.ID, res.Events)
	summary := formatShell(res.Stdout, res.Stderr)
	for _, snip := range snips {
		if snip == "" || strings.Contains(summary, snip) {
			continue
		}
		summary += snip
		if !strings.HasSuffix(snip, "\n") {
			summary += "\n"
		}
	}
	err = adjustShellStop(ctx, timerFired, err)
	if err != nil {
		a.clearShellPlan(bot.ID)
		msg := err.Error()
		if msg == "shell timed out" {
			msg = a.shellCapMessage(bot, cap)
		}
		return summary, fmt.Errorf("%s\n%s", msg, summary)
	}
	a.commitShellPlan(bot.ID, shellWS)
	return summary, nil
}
