package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PixnBits/local-grok-bots/internal/audit"
	"github.com/PixnBits/local-grok-bots/internal/clisession"
	"github.com/PixnBits/local-grok-bots/internal/coi"
	"github.com/PixnBits/local-grok-bots/internal/config"
	"github.com/PixnBits/local-grok-bots/internal/model"
	"github.com/PixnBits/local-grok-bots/internal/permbroker"
	"github.com/PixnBits/local-grok-bots/internal/permission"
	"github.com/PixnBits/local-grok-bots/internal/policy"
	"github.com/PixnBits/local-grok-bots/internal/sandbox"
	"github.com/PixnBits/local-grok-bots/internal/store"
)

// resumeHold is one capped run's model transcript, including tool results.
// The thread does not store those, so a later user message cannot rebuild it.
type resumeHold struct {
	runID string
	msgs  []model.Message
}

// askQueueState is the in-memory side of queue mode for one run.
// Disk checkpoints stay the source of truth across a restart.
type askQueueState struct {
	live     bool
	inflight int
	starter  string
	ready    []model.Message
}

type loopState struct {
	running  bool
	again    bool
	runID    string
	cancel   context.CancelFunc
	cliPID   int
	idleKill bool
	// gen distinguishes the loop that is exiting from a resume that
	// already started the next one. endLoop ignores a stale gen.
	gen uint64
	// released is closed when this generation leaves running. Stored
	// status goes idle before that, so a waiter on status can still
	// observe the loop running.
	released chan struct{}
	// wake is set only while an async run_shell is in flight. It notifies
	// that run's quiet window. wakeRun and wakeGen keep a stale clear
	// from dropping a newer run's hook.
	wake    func(runID string, gen uint64)
	wakeRun string
	wakeGen uint64
	// interim is the event-loop start cap for interimRunID. It stays when
	// endLoop clears runID for an approval wait. A different run id replaces
	// it. The run goroutine is the only writer of the budget fields.
	interimRunID string
	interim      *interimBudget
	// nilRefused counts quiet windows dropped because the interim budget
	// was nil or refuse-all. Each drop also writes event_loop_interim_refused.
	nilRefused int
}

// App is the daemon: HTTP API, turn queue, timers, and the model loop.
type App struct {
	cfg config.Config
	// dataDirGiven is the DATA_DIR path as passed at startup, after cleaning,
	// when it differs from the resolved directory (a symlink ancestor).
	// The protect list includes it so a bind can name either path.
	dataDirGiven string
	// logw receives startup lines. Nil means stderr.
	logw  io.Writer
	st    *store.Store
	model model.Client
	ws    string
	bus   *Bus
	// startPol is the policy captured at startup.
	startPol policy.Policy
	// polCur is the published snapshot. Readers use pol.
	polCur atomic.Pointer[policy.Policy]
	// installMu publishes polCur together with voiceBlock and stt.
	installMu    sync.Mutex
	loadGen      atomic.Uint64
	installedGen uint64
	restartSig   string
	permErr      string
	// envWhisper is true when whisper paths came from the environment
	// rather than the startup policy file.
	envWhisper bool
	turnMu     sync.Mutex
	turnHeld   map[string]turnSnap
	perm       *permission.Broker
	// broker is the fail-closed permission broker. Nil only when Open failed
	// before the process started. brokerOn is true for a bot whose Claude
	// launch is armed with the hook.
	broker *permbroker.Engine
	// gated is the permission mux. Auth is attached to each handler
	// because ServeMux sets Pattern only after the handler is chosen.
	gated         *http.ServeMux
	adminPatterns []string
	permPatterns  []string
	brokerMu      sync.Mutex
	brokerLn      map[string]*permbroker.Listener
	brokerOn      map[string]bool
	// shellCwd is the directory a bot's run_shell session is in.
	// It stays inside that bot's workspace. shellPlan is the directory
	// to store after the command that was just allowed actually runs.
	shellCwdMu sync.Mutex
	shellCwd   map[string]string
	shellPlan  map[string]shellCwdPlan
	// shellOnce is a resumed command that gateShell may run without
	// asking again. shellExecRel still runs. The map key is the pending
	// id, so concurrent saved calls each keep their own slot. ckMu
	// guards checkpoints, the decision claim, and the tombstone ledger.
	shellOnce map[string]shellOnceSlot
	ckMu      sync.Mutex
	waitTool  map[string]string
	// askMu guards queue-mode delivery. One live loop owns a run. Other
	// approvals append a note. inflight keeps the loop from finishing
	// while a saved call is between consume and delivery.
	askMu    sync.Mutex
	askCond  *sync.Cond
	askQueue map[string]*askQueueState
	// deciding is the pending id whose decision is in progress.
	// The first claim wins. A loser returns 409 and does not touch the file.
	deciding map[string]struct{}
	// deadAt is the tombstone ledger (pending id → time).
	// corruptIDs are ledger lines that named an id and failed the MAC
	// or the timestamp. Those ids stay closed unless the run is waiting
	// on that exact checkpoint. ledgerSuspicious means this load was
	// missing or invalid; a sweep does not rewrite an empty bad file.
	deadAt           map[string]time.Time
	corruptIDs       map[string]struct{}
	ledgerSuspicious bool
	lastSweep        time.Time
	// hookPin is the hook binary recorded at the first pin or an admin repin.
	// hookBin is the path the current armed launch checked.
	// hookRepinRequired stays set until an admin repin.
	// hookCopy is the per-launch copy for a bot. cliCancel ends that bot's CLI.
	hookMu            sync.Mutex
	hookPin           *permbroker.HookPin
	hookBin           string
	hookRepinRequired bool
	hookCopy          map[string]string
	cliCancel         map[string]context.CancelFunc
	hookAbort         map[string]bool
	// permBase is the HTTP origin the CLI calls back, such as http://127.0.0.1:8787.
	// Empty means there is no permission host. A headless prompt still fails closed.
	// The permission callback listener does not replace this except when the
	// main listener is TLS: then MCP uses permCallbackBase.
	permBase         string
	permSrv          *http.Server
	permLn           net.Listener
	permCallbackBase string
	permCbMu         sync.Mutex
	permMu           sync.Mutex
	permTokens       map[string]permBind
	// lgbLive holds per-run lgb tokens until that run's spool stops.
	// They are not the admin token and cannot decide a permission card.
	// The value is the bot and run the token was issued for.
	lgbMu   sync.Mutex
	lgbLive map[string]lgbCred
	// authTokens is the named set from AUTH_TOKENS_FILE.
	// cfg.AuthToken, when set, is the additional name "default".
	// Reload replaces the pointer; readers load it.
	authTokens atomic.Pointer[authTokenSet]
	// protectByBot is the path deny list written for the bot's current turn.
	// The broker will not use a credential home that is absent from it.
	protectMu    sync.Mutex
	protectByBot map[string][]string
	// protectSnap is the startup inode snapshot. A successful token reload
	// appends paths that were not already recorded and does not replace
	// device or inode values. protectTrip latches the first failure until
	// the process exits.
	protectSnap atomic.Pointer[protectSnap]
	protectTrip atomic.Pointer[protectTripState]
	// coiCap counts brokered host-CLI calls per bot.
	coiOnce sync.Once
	coiCap  *coi.HourCap
	// noGrokProxy skips the Grok CLI credential proxy. Tests set it so they
	// do not read the host login. Production leaves it false.
	noGrokProxy bool
	grokMu      sync.Mutex
	grokProxy   *coi.Egress
	// grokGates are live loopback secrets for each bot. credMu is held while
	// a gate is added and while a bot's gates are released.
	grokGates map[string][]*gateHold
	// grokTrip, when set, replaces the loopback proxy's outbound transport.
	// Tests use it. Production leaves it nil.
	grokTrip http.RoundTripper
	// credMu serializes a Grok placeholder write with deletion of that file.
	credMu sync.Mutex
	// goneBots are ids that must not get a new Grok login file.
	goneBots sync.Map
	// runner, when set, replaces the real CLI exec. Tests use it.
	runner clisession.Runner
	// cliTTY, when set, overrides /dev/tty detection for permission prompts.
	cliTTY func() bool
	audit  *audit.Logger
	// clampSeen records each bot limit clamp already logged in this process.
	clampMu   sync.Mutex
	clampSeen map[string]struct{}
	// shellDial, when set, is the sandbox proxy's outbound dial. Tests use it.
	shellDial func(context.Context, string, string) (net.Conn, error)
	// toolExec, when set, replaces execTool for the run loop. Tests set it
	// before a run starts. Production leaves it nil.
	toolExec func(ctx context.Context, bot store.Bot, name string, args map[string]any) (string, error)
	// eventClk is the quiet-window clock. Nil uses the process clock.
	// Tests set it before a run starts.
	eventClk windowClock
	// eventLoopMaxInterim, when > 0, overrides the per-run cap on interim
	// model calls. Tests set it before a run starts. Production leaves it 0,
	// which uses defaultEventLoopMaxInterim. This is not a policy key.
	eventLoopMaxInterim int
	// interimCapSeen, when set, runs after a quiet window that is already
	// past the interim cap. The capped and suppressed counters for that
	// window are already updated. Tests set it before the run starts.
	// Production leaves it nil.
	interimCapSeen func(uncovered int)
	// githubGitBase and githubAPIBase replace the GitHub upstreams. Tests set them.
	githubGitBase string
	githubAPIBase string
	// githubReadSock is the jail read-proxy socket for a bot's live shell.
	// githubWriteUp is true only while a post-approval write proxy is listening.
	githubReadSock map[string]string
	githubWriteUp  atomic.Bool
	ctx            context.Context
	cancel         context.CancelFunc

	rtMu sync.Mutex
	// turns counts bot- and timer-started turns per bot (turncap.go).
	turnsOnce sync.Once
	turns     *botTurns
	// permSeen is each live run's stored permission decisions, so a CLI
	// denial report for a request the broker already decided adds nothing.
	seenMu   sync.Mutex
	permSeen map[string]*runPerms
	// loginChecked holds bot ids whose Claude login source was recorded.
	loginChecked sync.Map
	loops        map[string]*loopState
	// resumeWait is the run whose hook wait was cleared and whose next
	// git_push or create_pr card should take that wait. Empty otherwise.
	resumeWait map[string]string
	resume     map[string]resumeHold
	pending    map[string][]model.Message
	activity   map[string]time.Time
	closing    bool
	wg         sync.WaitGroup
	// jobs are live background shells. jobWait unblocks a mid-job approval.
	// jobEarly is a decision that arrived before the waiter was published.
	jobsMu   sync.Mutex
	jobs     map[string]*liveJob
	jobWait  map[string]chan error
	jobEarly map[string]error
	// jobHalt is set while a bot's jobs are being stopped. addLive refuses
	// a job that arrives during that window.
	jobHalt map[string]string
	// jobStopGen counts stops for one bot. jobStopAll counts a flag-off
	// that applies to every bot. A shell records both when it starts and
	// is killed instead of adopted when either value has changed.
	jobStopGen map[string]uint64
	jobStopAll uint64

	stt STT
	// sttSlot is a capacity-1 semaphore. Sending takes the one transcription.
	// The buffer starts empty. sttSlotOnce builds it if New did not.
	sttSlot     chan struct{}
	sttSlotOnce sync.Once
	// sttBusyTimer replaces the busy-wait clock when non-nil. Tests return
	// an already-fired channel, or a channel the test closes. The stop
	// function may be nil. A nil field uses time.NewTimer(sttBusyWait).
	sttBusyTimer func(time.Duration) (<-chan time.Time, func())
	// sttTranscribeTimeout and sttReadTimeout replace the transcription
	// and body-read limits when non-zero. Tests set a short value.
	sttTranscribeTimeout time.Duration
	sttReadTimeout       time.Duration
	// sttBody bounds how many requests read a body at once.
	sttBody     chan struct{}
	sttBodyOnce sync.Once
	// sttBodyHold, when set, runs after a body-read slot is taken and
	// before the body is read. Tests use it to observe that bound.
	sttBodyHold func()
	// voiceBlock is set when voice is on but a whisper path cannot be used.
	// The policy flag stays as configured. Requests are refused while this
	// is non-empty.
	voiceBlock string
	voiceHits  voiceGate
}

// logOut is copied onto each App as the startup writer. Nil means stderr.
var logOut io.Writer

func New(cfg config.Config, m model.Client) (*App, error) {
	policy.UseShellSignal(sandbox.SafeSignalSupported)
	pol, err := policy.Load(loadPolicyOptions(cfg.PolicyPath))
	if err != nil {
		return nil, err
	}
	if w := brokerHookWarning(pol, cleanRoots(cfg.Workspace())); w != "" {
		pol.Warnings = append(pol.Warnings, w)
	}
	for _, w := range pol.Warnings {
		fmt.Fprintf(os.Stderr, "local-grok-bots: %s\n", w)
	}
	if w := sandbox.RootJailWarning(); w != "" {
		fmt.Fprintf(os.Stderr, "local-grok-bots: %s\n", w)
	}
	if pol.HasBind {
		cfg.BindAddr = pol.Bind
	}
	if pol.HasOllamaHost {
		cfg.OllamaURL = pol.OllamaHost
	}
	if pol.HasOllamaModel {
		cfg.Model = pol.OllamaModel
	}
	if pol.HasTLS {
		cfg.TLSCert = pol.TLSCert
		cfg.TLSKey = pol.TLSKey
		cfg.TLSSelfSigned = pol.TLSSelfSigned
	}
	envWhisper := !pol.HasWhisper && (strings.TrimSpace(cfg.WhisperBin) != "" || strings.TrimSpace(cfg.WhisperModel) != "")
	if pol.HasWhisper {
		cfg.WhisperBin = pol.WhisperBin
		cfg.WhisperModel = pol.WhisperModel
	}
	if pol.HasPermCallback {
		cfg.PermCallbackAddr = pol.PermCallbackAddr
	}
	stt, err := sttFromConfig(cfg.WhisperBin, cfg.WhisperModel)
	if err != nil {
		return nil, err
	}
	// Every start checks DATA_DIR before the admin token file is read.
	// Symlink ancestors are resolved once so later paths use that directory.
	if err := prepareAdminDir(cfg.DataDir); err != nil {
		return nil, err
	}
	dataDir, err := resolveDataDir(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	given, givenOK := cleanProtectPath(cfg.DataDir)
	cfg.DataDir = dataDir
	if err := sandbox.SetCacheDir(filepath.Join(cfg.DataDir, "cache", "sandbox")); err != nil {
		return nil, err
	}
	tok, tokPath, err := ensureAdminToken(cfg.DataDir, cfg.AuthToken, pol.UsesCLI())
	if err != nil {
		return nil, err
	}
	if tokPath != "" {
		cfg.AuthToken = tok
		if pol.UsesCLI() {
			fmt.Fprintf(os.Stderr, "local-grok-bots: a CLI backend is enabled, so the API requires a token; it is in %s. Open /login?token=<token> once per browser.\n", tokPath)
		}
	}
	fileTokens, err := readAuthTokenSet(cfg, cfg.AuthToken)
	if err != nil {
		return nil, err
	}
	if err := checkPathOverlaps(cfg, pol); err != nil {
		return nil, err
	}
	logw := logOut
	if logw == nil {
		logw = os.Stderr
	}
	if err := refuseNonLoopback(cfg, pol, len(fileTokens) > 0); err != nil {
		return nil, err
	}
	insecureLAN := !loopbackBind(cfg.BindAddr) && !tlsReady(cfg) && pol.AllowInsecureLAN
	if insecureLAN {
		fmt.Fprint(logw, insecureLANWarn)
	}
	aud, err := audit.Open(pol.AuditLog)
	if err != nil {
		return nil, err
	}
	if insecureLAN {
		aud.Write(map[string]any{"action": "insecure_lan_start"})
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		_ = aud.Close()
		return nil, err
	}
	procs, err := st.ReconcileOnBoot(cfg.Version, pol.UsesCLI())
	if err != nil {
		st.Close()
		_ = aud.Close()
		return nil, err
	}
	for _, proc := range procs {
		clisession.KillStoredCLI(clisession.StoredCLI{
			PID: proc.PID, PGID: proc.PGID, Start: proc.Start, Exe: proc.Exe, Marker: proc.Marker,
		})
		_ = st.ClearCLIProc(proc.BotID)
	}
	if m == nil {
		m = model.NewOllama(cfg.OllamaURL)
	}
	ctx, cancel := context.WithCancel(context.Background())
	br, err := permbroker.Open(filepath.Join(cfg.DataDir, "permbroker"), pol.BrokerRisks, nil)
	if err != nil {
		st.Close()
		_ = aud.Close()
		cancel()
		return nil, err
	}
	if pol.ClassifierEnabled {
		timeout := pol.ClassifierTimeout
		if timeout <= 0 {
			timeout = 4 * time.Second
		}
		clf, cerr := permbroker.NewLocalClassifier(pol.ClassifierEndpoint, pol.ClassifierModel, timeout)
		if cerr != nil {
			_ = br.Close()
			st.Close()
			_ = aud.Close()
			cancel()
			return nil, cerr
		}
		br.SetClassifier(clf)
	}
	if pol.DecisionEnabled {
		timeout := pol.DecisionTimeout
		if timeout <= 0 {
			timeout = permbroker.DecisionDefaultTimeout
		} else if timeout > permbroker.DecisionManagedMaxTimeout {
			timeout = permbroker.DecisionManagedMaxTimeout
		}
		dm, derr := permbroker.NewDecisionModel(pol.DecisionEndpoint, pol.DecisionModel, timeout)
		if derr != nil {
			_ = br.Close()
			st.Close()
			_ = aud.Close()
			cancel()
			return nil, derr
		}
		opts, oerr := pol.EffectiveDecisionOptions()
		if oerr != nil {
			_ = br.Close()
			st.Close()
			_ = aud.Close()
			cancel()
			return nil, oerr
		}
		if uerr := dm.UseOptions(opts); uerr != nil {
			_ = br.Close()
			st.Close()
			_ = aud.Close()
			cancel()
			return nil, uerr
		}
		dm.LoadTimeout = pol.DecisionLoadTimeout
		dm.Explain = pol.DecisionExplain
	}
	a := &App{
		cfg:        cfg,
		logw:       logw,
		st:         st,
		model:      m,
		ws:         cfg.Workspace(),
		bus:        NewBus(),
		startPol:   pol,
		envWhisper: envWhisper,
		audit:      aud,
		ctx:        ctx,
		cancel:     cancel,
		loops:      map[string]*loopState{},
		resume:     map[string]resumeHold{},
		pending:    map[string][]model.Message{},
		activity:   map[string]time.Time{},
		jobs:       map[string]*liveJob{},
		jobWait:    map[string]chan error{},
		jobEarly:   map[string]error{},
		permTokens: map[string]permBind{},
		permBase:   httpBase(cfg.BindAddr),
		stt:        stt,
		sttSlot:    make(chan struct{}, 1),
		broker:     br,
	}
	if givenOK && given != dataDir {
		a.dataDirGiven = given
	}
	br.SetAuditor(brokerAudit{a})
	br.SetHookGuard(func(bot string) error {
		return a.verifyLaunchHook(bot)
	})
	a.setPol(pol)
	a.logAllowCeilings(pol)
	if len(fileTokens) > 0 {
		a.authTokens.Store(&authTokenSet{toks: fileTokens})
	}
	a.perm = permission.New(permission.Options{
		Publish: func(runID, event string, payload any) {
			switch event {
			case "permission_request":
				a.retargetForceAsk(payload)
			case "permission_decision":
				a.releaseForceAsk(payload)
				a.recordPermission(payload)
			}
			a.bus.Publish(runID, event, payload)
		},
		Audit: func(fields map[string]any) {
			if a.audit != nil && a.audit.Enabled() {
				a.audit.Write(fields)
			}
		},
	})
	coi.CleanStaleHomes(cfg.DataDir)
	if err := a.scrubHostGrokLogins(); err != nil {
		st.Close()
		_ = aud.Close()
		cancel()
		return nil, err
	}
	if err := mkdirWorkspace(a.ws); err != nil {
		st.Close()
		_ = aud.Close()
		cancel()
		return nil, err
	}
	a.applyVoiceRuntime()
	a.RefreshProtectSnapshot()
	a.wg.Add(1)
	go a.timerLoop()
	bots, err := st.ListBots()
	if err != nil {
		a.Shutdown()
		return nil, err
	}
	a.seedBrokerBots(bots)
	a.loadApprovalCheckpoints()
	if err := a.reconcileLostJobs(); err != nil {
		a.Shutdown()
		return nil, err
	}
	for _, b := range bots {
		if b.Status != "paused" {
			a.kick(b.ID)
		}
	}
	if err := a.syncPermCallback(); err != nil {
		a.Shutdown()
		return nil, err
	}
	return a, nil
}

func mkdirWorkspace(path string) error {
	return mkdir(path)
}

// Shutdown stops timers and runs, records daemon_stop, and closes the database.
func (a *App) Shutdown() {
	a.rtMu.Lock()
	if a.closing {
		a.rtMu.Unlock()
		return
	}
	a.closing = true
	a.rtMu.Unlock()
	a.cancel()
	a.wg.Wait()
	a.stopPermCallback()
	a.closeGrokProxy()
	a.closeBroker()
	_ = a.st.FailRunning("shutdown")
	_ = a.st.AddLog("", "daemon_stop", map[string]any{})
	_ = a.st.Close()
	if a.audit != nil {
		_ = a.audit.Close()
	}
}

// Run serves HTTP until ctx is cancelled, then shuts down cleanly.
func (a *App) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", a.cfg.BindAddr)
	if err != nil {
		a.Shutdown()
		return err
	}
	srv := &http.Server{
		Handler:           a.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	cert, key, terr := a.tlsFiles()
	if terr != nil {
		_ = ln.Close()
		a.Shutdown()
		return terr
	}
	a.writeStartup("local-grok-bots %s listening on %s\n", a.cfg.Version, ln.Addr().String())
	errCh := make(chan error, 1)
	go func() {
		err := serveOnListener(srv, ln, cert, key)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()
	select {
	case <-ctx.Done():
		sh, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sh)
		a.Shutdown()
		return nil
	case err := <-errCh:
		a.Shutdown()
		return err
	}
}

// logAllowCeilings prints each configured bot id and its ceiling.
// It is a startup log only. The page does not show it.
func (a *App) logAllowCeilings(p policy.Policy) {
	if a == nil || len(p.AllowCeilings) == 0 {
		return
	}
	ids := make([]string, 0, len(p.AllowCeilings))
	for id := range p.AllowCeilings {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		a.writeStartup("local-grok-bots: dangerouslyAllowAllPermissionRequestsUpThrough %s %s\n", id, p.AllowCeilings[id])
		if p.AllowCeilings[id] == permbroker.LevelCritical {
			a.writeStartup("local-grok-bots: WARNING: bot %s auto-approves credential-printing commands and hook-path git operations\n", id)
		}
	}
	if p.Broker != "hook" {
		a.writeStartup("local-grok-bots: dangerouslyAllowAllPermissionRequestsUpThrough ignored; broker is not hook\n")
	}
}

func (a *App) writeStartup(format string, args ...any) {
	w := io.Writer(os.Stderr)
	if a != nil && a.logw != nil {
		w = a.logw
	}
	fmt.Fprintf(w, format, args...)
}

// insecureLANWarn is the startup line when a non-loopback listener is plain HTTP
// because allow_insecure_lan is set.
const insecureLANWarn = "local-grok-bots: WARN: plain HTTP on a non-loopback address because allow_insecure_lan is set\n"

// refuseNonLoopback rejects a bind that is not loopback when no token is
// configured, and when TLS is not configured unless allow_insecure_lan is set.
func refuseNonLoopback(cfg config.Config, pol policy.Policy, fileTokens bool) error {
	if loopbackBind(cfg.BindAddr) {
		return nil
	}
	if cfg.AuthToken == "" && !fileTokens {
		return fmt.Errorf("refusing to start: BIND_ADDR is not loopback and no token is configured; set AUTH_TOKEN or AUTH_TOKENS_FILE, or use a loopback BIND_ADDR")
	}
	if cfg.AuthToken != "" && !printableToken(cfg.AuthToken) {
		return fmt.Errorf("refusing to start: BIND_ADDR is not loopback and AUTH_TOKEN is shorter than 32 printable characters")
	}
	if !tlsReady(cfg) && !pol.AllowInsecureLAN {
		return fmt.Errorf("refusing to start: BIND_ADDR is not loopback and TLS is not configured; set TLS_CERT and TLS_KEY or tls_self_signed, or allow_insecure_lan, or use a loopback BIND_ADDR")
	}
	return nil
}

func tlsReady(cfg config.Config) bool {
	if cfg.TLSSelfSigned {
		return true
	}
	return cfg.TLSCert != "" && cfg.TLSKey != ""
}

// loopbackBind reports whether addr's host is 127.0.0.0/8, ::1, or localhost.
// An empty host is not loopback.
func loopbackBind(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		host = strings.TrimSpace(addr)
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (a *App) timerLoop() {
	defer a.wg.Done()
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-t.C:
			a.fireDue()
			a.killIdle()
			a.maybeSweepApprovals(time.Now())
		}
	}
}

func (a *App) fireDue() {
	if a.ctx.Err() != nil {
		return
	}
	a.rtMu.Lock()
	enabled := a.pol().TimersEnabled
	a.rtMu.Unlock()
	if !enabled {
		return
	}
	due, err := a.st.ClaimDueTimers(time.Now().UTC())
	if err != nil {
		return
	}
	for _, tm := range due {
		a.log(tm.BotID, "timer_fired", map[string]any{
			"timer_id": tm.ID, "scheduled_for": tm.NextFireAt,
		})
		if _, err := a.st.AddMessage(store.Message{
			BotID: tm.BotID, Thread: "user", Role: "system", Content: tm.Prompt,
		}); err != nil {
			continue
		}
		a.noteScheduledTurn(tm.BotID)
		a.kick(tm.BotID)
	}
}

func (a *App) log(botID, kind string, detail any) {
	// Clip first so a sandbox_block row keeps today's length limit. AddLog and
	// the audit mirror then both see that same clipped value, with every
	// secret-shaped string removed. RedactDetail copies; the caller value is
	// not modified. The store redacts again at insert, and a second pass does
	// not change this output.
	if kind == "sandbox_block" {
		detail = clipSandboxDetail(detail)
	}
	detail = audit.RedactDetail(detail)
	_ = a.st.AddLog(botID, kind, detail)
	if kind == "sandbox_block" {
		a.auditSandboxBlock(botID, detail)
	}
	if kind == "jail_go_env" {
		a.auditJailGoEnv(botID, detail)
	}
}

// clipASCII keeps bytes in 0x20–0x7E and then cuts to 256 bytes.
func clipASCII(s string) string {
	const max = 256
	var b strings.Builder
	n := 0
	for i := 0; i < len(s) && n < max; i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			continue
		}
		b.WriteByte(c)
		n++
	}
	return b.String()
}

func clipSandboxDetail(detail any) any {
	switch v := detail.(type) {
	case string:
		return clipASCII(v)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, val := range v {
			out[k] = val
		}
		if s, ok := out["detail"].(string); ok {
			out["detail"] = clipASCII(s)
		}
		if s, ok := out["path"].(string); ok {
			out["path"] = clipASCII(s)
		}
		return out
	default:
		return detail
	}
}

// auditSandboxBlock mirrors a sandbox_block row into the audit log when
// audit is enabled. detail is the path text already logged, never file bytes.
func (a *App) auditSandboxBlock(botID string, detail any) {
	if a == nil || a.audit == nil || !a.audit.Enabled() {
		return
	}
	rec := map[string]any{"action": "sandbox_block"}
	if botID != "" {
		rec["bot_id"] = botID
	}
	if d := sandboxBlockDetail(detail); d != "" {
		rec["detail"] = d
	}
	a.audit.Write(rec)
}

// auditJailGoEnv mirrors the toolchain environment into the audit log.
// The row is the effective values only. It has no notice text.
func (a *App) auditJailGoEnv(botID string, detail any) {
	if a == nil || a.audit == nil || !a.audit.Enabled() {
		return
	}
	text := sandboxBlockDetail(detail)
	if text == "" {
		return
	}
	rec := map[string]any{"action": "jail_go_env", "detail": text}
	if botID != "" {
		rec["bot_id"] = botID
	}
	a.audit.Write(rec)
}

func sandboxBlockDetail(detail any) string {
	switch v := detail.(type) {
	case string:
		return v
	case map[string]any:
		if s, ok := v["detail"].(string); ok && s != "" {
			return s
		}
		if s, ok := v["path"].(string); ok {
			return s
		}
	}
	return ""
}

// kick starts a run if the bot is idle and has pending messages.
// If a run is already going, the message stays queued and the current run id
// is returned. Empty means no run was started.
func (a *App) kick(botID string) string {
	a.rtMu.Lock()
	defer a.rtMu.Unlock()
	return a.kickLocked(botID)
}

func (a *App) kickLocked(botID string) string {
	if a.closing {
		return ""
	}
	bot, err := a.st.GetBot(botID)
	// An archived bot keeps its queue; restoring it kicks a run.
	if err != nil || bot.Status == "paused" || bot.Archived {
		return ""
	}
	st := a.loops[botID]
	if st == nil {
		st = &loopState{}
		a.loops[botID] = st
	}
	if st.running {
		st.again = true
		if st.wake != nil {
			st.wake(st.runID, st.gen)
		}
		return st.runID
	}
	// A suspended run stays the latest run until a person decides or
	// the checkpoint is cancelled. Do not start a second one on top.
	if run, lerr := a.st.LatestRun(botID); lerr == nil && run.Status == "waiting" {
		return ""
	}
	need, err := a.st.NeedsRun(botID)
	if err != nil || !need {
		return ""
	}
	run, err := a.st.CreateRun(botID)
	if err != nil {
		return ""
	}
	if err := a.st.SetStatus(botID, "running"); err != nil {
		_, _ = a.st.FinishRun(run.ID, "error", audit.RedactText(err.Error()))
		return ""
	}
	st.running = true
	st.runID = run.ID
	st.again = false
	st.released = make(chan struct{})
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		a.loop(botID, run.ID)
	}()
	return run.ID
}

// continueRun starts a new run on a capped transcript. It does not go through
// NeedsRun: there is no new user message, and the capped run stays finished.
// Running is checked before the offer is taken, so a second continue cannot
// discard the transcript the first one is already using.
func (a *App) continueRun(botID, fromRun string) (string, int, error) {
	a.rtMu.Lock()
	defer a.rtMu.Unlock()
	if a.closing {
		return "", http.StatusConflict, errors.New("shutting down")
	}
	bot, err := a.st.GetBot(botID)
	if err != nil {
		return "", http.StatusNotFound, errors.New("not found")
	}
	if bot.Status == "paused" {
		return "", http.StatusConflict, errors.New("bot is paused")
	}
	st := a.loops[botID]
	if st != nil && st.running {
		return "", http.StatusConflict, errors.New("bot is running")
	}
	offer, ok := a.resume[botID]
	if !ok || offer.runID != fromRun || fromRun == "" {
		return "", http.StatusNotFound, errors.New("not found")
	}
	delete(a.resume, botID)
	run, err := a.st.CreateRun(botID)
	if err != nil {
		a.resume[botID] = offer
		return "", http.StatusInternalServerError, err
	}
	if err := a.st.SetStatus(botID, "running"); err != nil {
		_, _ = a.st.FinishRun(run.ID, "error", audit.RedactText(err.Error()))
		a.resume[botID] = offer
		return "", http.StatusInternalServerError, err
	}
	a.pending[run.ID] = offer.msgs
	if st == nil {
		st = &loopState{}
		a.loops[botID] = st
	}
	st.running = true
	st.runID = run.ID
	st.again = false
	st.released = make(chan struct{})
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		a.loop(botID, run.ID)
	}()
	return run.ID, http.StatusOK, nil
}

// retryRun starts a new run of the latest timed-out turn without the partial
// reply or its notice. The user message stays, so the same turn is answered
// again. The resume offer is dropped.
func (a *App) retryRun(botID, fromRun string) (string, int, error) {
	a.rtMu.Lock()
	defer a.rtMu.Unlock()
	if a.closing {
		return "", http.StatusConflict, errors.New("shutting down")
	}
	bot, err := a.st.GetBot(botID)
	if err != nil {
		return "", http.StatusNotFound, errors.New("not found")
	}
	if bot.Status == "paused" {
		return "", http.StatusConflict, errors.New("bot is paused")
	}
	if bot.Status == "running" {
		return "", http.StatusConflict, errors.New("bot is running")
	}
	st := a.loops[botID]
	if st != nil && st.running {
		return "", http.StatusConflict, errors.New("bot is running")
	}
	run, err := a.st.GetRun(fromRun)
	if err != nil || run.BotID != botID {
		return "", http.StatusNotFound, errors.New("not found")
	}
	latest, err := a.st.LatestRun(botID)
	if err != nil || latest.ID != fromRun {
		return "", http.StatusNotFound, errors.New("not found")
	}
	if run.Status != "timeout" {
		return "", http.StatusNotFound, errors.New("not found")
	}
	offer, hadOffer := a.resume[botID]
	delete(a.resume, botID)
	newRun, err := a.st.CreateRun(botID)
	if err != nil {
		if hadOffer {
			a.resume[botID] = offer
		}
		return "", http.StatusInternalServerError, err
	}
	if err := a.st.SetStatus(botID, "running"); err != nil {
		_, _ = a.st.FinishRun(newRun.ID, "error", audit.RedactText(err.Error()))
		if hadOffer {
			a.resume[botID] = offer
		}
		return "", http.StatusInternalServerError, err
	}
	if err := a.st.DeleteRunOutput(botID, fromRun); err != nil {
		_, _ = a.st.FinishRun(newRun.ID, "error", audit.RedactText(err.Error()))
		_ = a.st.SetStatus(botID, "idle")
		if hadOffer {
			a.resume[botID] = offer
		}
		return "", http.StatusInternalServerError, err
	}
	if st == nil {
		st = &loopState{}
		a.loops[botID] = st
	}
	st.running = true
	st.runID = newRun.ID
	st.again = false
	st.released = make(chan struct{})
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		a.loop(botID, newRun.ID)
	}()
	return newRun.ID, http.StatusOK, nil
}

func (a *App) holdResume(botID, runID string, msgs []model.Message) {
	a.rtMu.Lock()
	defer a.rtMu.Unlock()
	a.resume[botID] = resumeHold{runID: runID, msgs: cloneMsgs(msgs)}
}

func (a *App) dropResume(botID string) {
	a.rtMu.Lock()
	delete(a.resume, botID)
	a.rtMu.Unlock()
}

func (a *App) takePending(runID string) ([]model.Message, bool) {
	a.rtMu.Lock()
	defer a.rtMu.Unlock()
	msgs, ok := a.pending[runID]
	if ok {
		delete(a.pending, runID)
	}
	return msgs, ok
}

func cloneMsgs(in []model.Message) []model.Message {
	out := make([]model.Message, len(in))
	copy(out, in)
	return out
}

func (a *App) decorateBot(b store.Bot) store.Bot {
	b.PendingPermissions = a.perm.PendingCounts()[b.ID]
	b.Warnings = a.botWarnings(b)
	b.Limits = a.botLimits(b)
	a.rtMu.Lock()
	defer a.rtMu.Unlock()
	if h, ok := a.resume[b.ID]; ok {
		b.ContinueRunID = h.runID
	}
	if b.LastRunStatus == "waiting" {
		b.WaitingTool = a.waitingTool(b.ID)
	}
	return b
}

func (a *App) decorateBots(bots []store.Bot) []store.Bot {
	counts := a.perm.PendingCounts()
	warnings := make([][]store.Warning, len(bots))
	limits := make([]*store.BotLimits, len(bots))
	for i := range bots {
		// ListBots omits the standing prompt. Warnings are computed from it
		// anyway, matching GET /api/bots/{id}, and the list body still omits it.
		src := bots[i]
		if a != nil && a.st != nil {
			if full, err := a.st.GetBot(src.ID); err == nil {
				src.Description = full.Description
			}
		}
		warnings[i] = a.botWarnings(src)
		limits[i] = a.botLimits(bots[i])
	}
	a.rtMu.Lock()
	defer a.rtMu.Unlock()
	for i := range bots {
		bots[i].PendingPermissions = counts[bots[i].ID]
		bots[i].Warnings = warnings[i]
		bots[i].Limits = limits[i]
		if h, ok := a.resume[bots[i].ID]; ok {
			bots[i].ContinueRunID = h.runID
		}
		if bots[i].LastRunStatus == "waiting" {
			bots[i].WaitingTool = a.waitingTool(bots[i].ID)
		}
	}
	return bots
}

// askSlotLocked returns the queue slot for runID. The caller holds a.askMu.
func (a *App) askSlotLocked(runID string) *askQueueState {
	if a.askQueue == nil {
		a.askQueue = map[string]*askQueueState{}
	}
	if a.askCond == nil {
		a.askCond = sync.NewCond(&a.askMu)
	}
	slot := a.askQueue[runID]
	if slot == nil {
		slot = &askQueueState{}
		a.askQueue[runID] = slot
	}
	return slot
}

func (a *App) loop(botID, runID string) {
	a.rtMu.Lock()
	st := a.loops[botID]
	gen := uint64(1)
	var released chan struct{}
	if st != nil {
		if st.gen == 0 {
			st.gen = 1
		}
		gen = st.gen
		released = st.released
	}
	a.rtMu.Unlock()
	current := runID
	for {
		a.execute(botID, current)
		if a.ctx.Err() != nil {
			break
		}
		bot, err := a.st.GetBot(botID)
		if err != nil || bot.Status == "paused" {
			break
		}
		again := a.consumeAgain(botID)
		need, err := a.st.NeedsRun(botID)
		if err != nil || !need {
			if again {
				// A message may have landed between the check and the flag.
				need, _ = a.st.NeedsRun(botID)
			}
			if !need {
				break
			}
		}
		run, err := a.st.CreateRun(botID)
		if err != nil {
			break
		}
		a.rtMu.Lock()
		if st := a.loops[botID]; st != nil {
			st.runID = run.ID
		}
		a.rtMu.Unlock()
		current = run.ID
	}
	a.endLoop(botID, gen, released)
}

// startLoopLocked runs the same run id again. The caller holds a.rtMu.
// The previous generation's endLoop does not clear this one.
func (a *App) startLoopLocked(botID, runID string) {
	if a.closing {
		return
	}
	st := a.loops[botID]
	if st == nil {
		st = &loopState{}
		a.loops[botID] = st
	}
	st.gen++
	if st.gen == 0 {
		st.gen = 1
	}
	st.running = true
	st.runID = runID
	st.again = false
	st.cancel = nil
	st.released = make(chan struct{})
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		a.loop(botID, runID)
	}()
}

func (a *App) consumeAgain(botID string) bool {
	a.rtMu.Lock()
	defer a.rtMu.Unlock()
	st := a.loops[botID]
	if st == nil {
		return false
	}
	v := st.again
	st.again = false
	return v
}

func (a *App) endLoop(botID string, gen uint64, released chan struct{}) {
	a.rtMu.Lock()
	st := a.loops[botID]
	if st == nil || st.gen != gen {
		a.rtMu.Unlock()
		if released != nil {
			close(released)
		}
		return
	}
	waiting := false
	if run, err := a.st.LatestRun(botID); err == nil && run.Status == "waiting" {
		waiting = true
	}
	if !waiting {
		if b, err := a.st.GetBot(botID); err == nil && b.Status == "running" {
			_ = a.st.SetStatus(botID, "idle")
		}
	}
	again := st.again
	st.running = false
	st.again = false
	st.runID = ""
	st.cancel = nil
	if st.released == released && st.released != nil {
		close(st.released)
		st.released = nil
	}
	a.rtMu.Unlock()
	if again && a.ctx.Err() == nil {
		a.kick(botID)
	}
}

func (a *App) cancelBot(botID string) {
	a.rtMu.Lock()
	defer a.rtMu.Unlock()
	if st := a.loops[botID]; st != nil && st.cancel != nil {
		st.cancel()
	}
}
