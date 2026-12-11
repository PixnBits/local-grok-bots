// Package policy loads the daemon policy file.
//
// Precedence, highest wins: managed settings, then policy.toml, then built-in
// defaults. A missing or unparseable policy file fail-closes to daemon jail ON
// and CLI backends OFF. A valid managed file still applies over that fallback.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/PixnBits/local-grok-bots/internal/permbroker"
)

const maxPolicyBytes = 64 * 1024

// Pin is an optional supply-chain check for one CLI binary.
// An empty pin list keeps PATH launch. Prefer path plus SHA-256.
type Pin struct {
	Backend string `toml:"backend" json:"backend"`
	Path    string `toml:"path" json:"path"`
	SHA256  string `toml:"sha256" json:"sha256"`
	Version string `toml:"version" json:"version"`
}

// Policy is the resolved daemon policy.
type Policy struct {
	Backend      string
	CLIPermitted bool
	DaemonJail   bool
	Loaded       bool

	Bind           string
	HasBind        bool
	OllamaHost     string
	HasOllamaHost  bool
	OllamaModel    string
	HasOllamaModel bool
	// OllamaModels empty allows any local model.
	OllamaModels []string
	// Allow empty allows ollama, claude, and grok.
	Allow []string

	Idle           time.Duration
	Imminent       time.Duration
	TurnTimeout    time.Duration
	PermissionMode string
	// ToolAllow, ToolDeny, and ToolAsk are Claude-style tool rules
	// such as "Bash(cat *)".
	ToolAllow []string
	ToolDeny  []string
	ToolAsk   []string
	// UIPrompts lets a connected UI answer a tool check. Off denies
	// the check when no earlier rule resolves it.
	UIPrompts bool
	// PromptTimeout is the reminder interval for a still-pending permission
	// card, and how long a question waits before it resolves as no answer.
	// It does not deny a permission card. Zero means DefaultPromptTimeout.
	PromptTimeout time.Duration
	// OllamaRunTimeout bounds a whole Ollama run. Zero means the default.
	// OllamaModelTimeout is an optional hard cap on one model call. Zero
	// means the effective run timeout, still capped by max_model_timeout.
	// When it is set and first-output or stall is not, each unset one
	// defaults to this explicit value before its own ceiling.
	OllamaRunTimeout         time.Duration
	OllamaModelTimeout       time.Duration
	OllamaFirstOutputTimeout time.Duration
	OllamaStallTimeout       time.Duration
	// OllamaToolRounds is how many model rounds one Ollama run may use.
	// Zero means DefaultOllamaToolRounds.
	OllamaToolRounds int
	// OllamaThink and OllamaNumCtx are the default chat options after
	// managed and local policy are combined. A nil think or a zero num_ctx
	// means unset. ModelOptions overrides them for one model name.
	// For each key the order is managed per-model, managed default, local
	// per-model, local default. Those beat bot and CLI settings.
	OllamaThink        *bool
	OllamaNumCtx       int
	OllamaModelOptions map[string]OllamaModelOption
	// ollamaManaged and ollamaLocal are the two files. finishOllamaOptions
	// copies the winner into the fields above.
	ollamaManaged ollamaOptSet
	ollamaLocal   ollamaOptSet
	// OllamaShellTimeout bounds one run_shell call. Zero means the default.
	OllamaShellTimeout time.Duration
	// OllamaJobLifetime bounds one background shell after it is adopted.
	// Zero means DefaultJobLifetime. It is clamped to MaxJobLifetime.
	OllamaJobLifetime time.Duration
	// OllamaJobs enables background shells. Default false. Only host or
	// managed policy sets it. A bot cannot turn it on.
	OllamaJobs bool
	// OllamaStallRetriesSet is false when stall_retries was not set. Zero
	// retries is a real setting and is distinct from the default.
	OllamaStallRetries    int
	OllamaStallRetriesSet bool
	// local* is a value set in policy.toml. managed*Set means managed
	// policy replaced that key. A ceiling warns only for a local value
	// managed policy did not replace. Silence defaults use either set flag.
	localRun, localModel, localFirst, localStall time.Duration
	localTurn, localPrompt, localShell, localJob time.Duration
	localRetries, localToolRounds                int
	localRunSet, localModelSet                   bool
	localFirstSet, localStallSet                 bool
	localTurnSet, localPromptSet                 bool
	localRetriesSet, localToolRoundsSet          bool
	localShellSet, localJobSet                   bool
	managedRunSet, managedModelSet               bool
	managedFirstSet, managedStallSet             bool
	managedTurnSet, managedPromptSet             bool
	managedRetriesSet, managedToolRoundsSet      bool
	managedShellSet, managedJobSet               bool
	// OllamaKeepAlive is a duration string or an integer number of seconds.
	// Unset means DefaultOllamaKeepAlive.
	OllamaKeepAlive    any
	OllamaKeepAliveSet bool
	// EventLoop, when true, lets a user message that arrives during run_shell
	// wake one tool-less interim model call. Default false. The reply is
	// streamed and not stored. EventLoopQuiet is the quiet window and
	// EventLoopMaxWait is the cap from the first wake-up in a batch.
	// Zero durations mean the defaults. eventQuietSet and eventMaxSet
	// record that a file set the key, so a zero is not stored.
	EventLoop        bool
	EventLoopQuiet   time.Duration
	EventLoopMaxWait time.Duration
	eventQuietSet    bool
	eventMaxSet      bool
	// Max* are ceilings only managed policy sets. Zero means no ceiling.
	// The effective timeout is min(setting or default, ceiling).
	MaxTurnTimeout time.Duration
	// MaxPromptTimeout caps the reminder interval. Managed policy only.
	// Zero means no ceiling. Existing configs keep this key.
	MaxPromptTimeout            time.Duration
	MaxOllamaRunTimeout         time.Duration
	MaxOllamaModelTimeout       time.Duration
	MaxOllamaFirstOutputTimeout time.Duration
	MaxOllamaStallTimeout       time.Duration
	MaxOllamaStallRetries       int
	MaxOllamaStallRetriesSet    bool
	MaxOllamaToolRounds         int
	MaxOllamaShellTimeout       time.Duration
	MaxOllamaJobLifetime        time.Duration
	// AllowSessionGrants is true only when managed policy set it.
	AllowSessionGrants bool
	// ClaudeTransport is how Claude asks this daemon about a tool.
	// mcp (default) uses the HTTP permission tool. stream_control speaks
	// the stream-json control protocol on stdin. none passes
	// --permission-prompts none and attaches no prompt host.
	ClaudeTransport string
	// Broker is off (the default) or hook. hook arms the permission
	// broker for Claude and for run_shell.
	Broker string
	// AskMode is how a native ask affects the run: "block" (default)
	// suspends the run, "queue" returns a not-run tool result and
	// continues. Only managed policy may set it. A value in the user
	// policy file, or any other untrusted layer, is ignored. Managed-only
	// until CISO review decides whether local or bot policy may set it.
	// An invalid value is a startup error. It is not treated as queue.
	AskMode string
	// BrokerBots, when non-empty, limits Broker == hook to those bots.
	BrokerBots []string
	// AllowCeilings is dangerouslyAllowAllPermissionRequestsUpThrough.
	// Only managed policy may set it. A local file that contains the key
	// is a startup error. Each key is a bot UUID that must also be listed
	// in BrokerBots. The value is the highest final level that bot may
	// auto-approve while Broker is hook. Nil means the key was unset.
	AllowCeilings map[string]permbroker.Level
	// HookPath is the lgb-permhook binary. Empty uses the binary next
	// to this daemon.
	HookPath string
	// BrokerRisks are policy raises over the shipped level table.
	BrokerRisks []permbroker.RiskEntry
	// ApprovalTTL is how long a once-token stays valid. Zero means the
	// default. A task grant also ends at four hours, the next user
	// message, or the end of the session. Pending items do not use it.
	ApprovalTTL time.Duration
	// AutoAllowReadonly allows a fixed read-only set inside the bot
	// workspace. The local policy file may set it. The default is false.
	// It is not dangerouslyAllowAllPermissionRequestsUpThrough.
	AutoAllowReadonly bool
	// ClassifierEnabled turns on the local loopback classifier.
	// The default is off. Endpoint must be a loopback http(s) URL.
	// The model only sees a redacted argv. It can raise a level.
	// It cannot lower one and it cannot allow a call.
	ClassifierEnabled  bool
	ClassifierEndpoint string
	ClassifierModel    string
	ClassifierTimeout  time.Duration
	// DecisionEnabled turns on the loopback decision model. The default
	// is off. The model may allow, deny, or ask after the classifier
	// raise. Allow is an ask unless DecisionMayAllow is set, and only
	// managed policy can set that. A timeout or a bad reply asks.
	// The model does not replace the jail.
	DecisionEnabled  bool
	DecisionEndpoint string
	DecisionModel    string
	DecisionTimeout  time.Duration
	DecisionMayAllow bool
	// DecisionStaticAllowFirst runs a ceiling or read-only allow before
	// the model. Only managed policy can set it. The default is false,
	// so an enabled model stays terminal. A user or bot policy file
	// cannot turn it on.
	DecisionStaticAllowFirst bool
	// DecisionExplain asks for an optional reason string. Local or managed
	// policy may set it. Managed wins when the key is present. The string
	// is untrusted and is not a verdict.
	DecisionExplain bool
	// Decision request options are stored only from managed policy.
	// Unset keys use the broker defaults. A local value cannot change them.
	DecisionNumCtx         int
	DecisionNumCtxSet      bool
	DecisionTemperature    float64
	DecisionTemperatureSet bool
	DecisionNumPredict     int
	DecisionNumPredictSet  bool
	DecisionKeepAlive      any
	DecisionKeepAliveSet   bool
	// DecisionTimeoutCap clamps DecisionTimeout. Managed policy only.
	// Zero means there is no cap. A local timeout is at most
	// DecisionMaxTimeout. An enabled unset timeout is
	// DecisionDefaultTimeout. A managed timeout is at most
	// DecisionManagedMaxTimeout. The cap can only lower that result.
	DecisionTimeoutCap time.Duration
	// DecisionLoadTimeout is the cold-start wait for one Ollama chat
	// call when the model is not loaded, on the native path. It is
	// filled with the default only when managed policy has a
	// decision_model section. A local-only config stays 0. A managed
	// load_timeout still wins and is clamped to 120s. A local value is
	// ignored.
	DecisionLoadTimeout time.Duration
	// ManagedBypass is true only when managed policy set an always-allow mode.
	ManagedBypass bool
	Pins          []Pin
	// CLIOverrides is ignore (the CLI is told not to load workspace config)
	// or refuse (a workspace override file fails the turn).
	CLIOverrides string
	// CLIHome is isolated (a per-bot HOME and config dir under the data dir)
	// or user (the daemon user's own CLI home). Only managed policy sets user.
	CLIHome string
	// CLIClaudeHome is auto (macOS: the user's HOME so the Keychain login is
	// found; elsewhere: isolated), isolated, or user (managed policy only).
	// CLIHome = user still wins for every backend.
	CLIClaudeHome string
	// CLIClaudeSandbox is required (default: Claude's Bash sandbox on, fail
	// closed) or off (managed policy only; the daemon adds no sandbox block).
	CLIClaudeSandbox string
	// CLILGB puts the lgb command (daemon state tools) on a CLI bot's PATH.
	// Default on.
	CLILGB bool
	// CLILGBManageBots lets lgb create and update other bots. Default off.
	CLILGBManageBots bool
	// LGBMinTimerSet is true when policy set cli.lgb.min_timer_interval.
	// LGBMinTimer is that floor. Zero means no floor. When unset, CLI
	// backends use DefaultCLIMinTimer and Ollama uses no floor.
	LGBMinTimerSet bool
	LGBMinTimer    time.Duration
	// LGBMaxSchedSet is true when policy set cli.lgb.max_scheduled_per_hour.
	// LGBMaxSchedPerHour is that cap. Zero means no cap. When unset, CLI
	// backends use DefaultCLIScheduledPerHour and Ollama uses no cap.
	LGBMaxSchedSet     bool
	LGBMaxSchedPerHour int
	// CLIEnv is added to the scrubbed CLI environment. Only managed policy sets it.
	// GROK_* names that select permission or config are refused.
	CLIEnv map[string]string
	// CLITrustSystemConfig is true only when managed policy sets
	// cli.isolation.trust_system_config. Default false: a host file the CLI
	// still reads refuses the turn.
	CLITrustSystemConfig bool
	// NetPorts is the egress port list. Nil means 443 and 80. An empty
	// slice allows no egress port. Local policy can only narrow the list.
	NetPorts           []int
	netPortsAsked      []int
	netPortsAskedSet   bool
	netPortsManaged    []int
	netPortsManagedSet bool
	// ServerTools is the effective allow list of non-function model tool
	// types after managed and local policy. Empty strips every such type.
	// ServerToolsSource is managed, local, or default.
	ServerTools           []string
	ServerToolsSource     string
	serverToolsManaged    []string
	serverToolsManagedSet bool
	serverToolsLocal      []string
	serverToolsLocalSet   bool
	// CLITools are host CLIs the credential broker may run. Empty denies every coi call.
	CLITools []CLITool
	// cliLocal is the local file's CLI table before managed merge.
	cliLocal []cliEntry

	TimersEnabled     bool
	SandboxFailClosed bool
	ConflictPolicy    string

	DLPPatterns []string
	DLPFile     string
	DLPCommand  string
	AuditLog    string
	ManagedPath string

	Warnings []string

	// GitHub is the allowlist ceiling for Ollama GitHub operations.
	// An empty Repos list allows no repository.
	GitHub           GitHub
	githubLocal      githubLayer
	githubManaged    githubLayer
	githubLocalSet   bool
	githubManagedSet bool
	githubLocalBad   bool
	githubManagedBad bool

	// Voice is local speech-to-text. Off unless a policy file sets enabled.
	// Numeric limits of zero mean unset; Effective* applies the default, then
	// the managed ceiling. Ceilings are zero when managed policy set none.
	VoiceEnabled       bool
	VoiceMaxAudio      int
	VoiceMaxAudioSet   bool
	VoiceMaxBody       int64
	VoiceMaxBodySet    bool
	VoiceMaxPerHour    int
	VoiceMaxPerHourSet bool
	// local* is the policy.toml value. managed*Set means the managed file
	// replaced that key, so a ceiling warning is not repeated.
	localVoiceAudio, localVoiceBody int64
	localVoicePerHour               int
	localVoiceAudioSet              bool
	localVoiceBodySet               bool
	localVoicePerHourSet            bool
	managedVoiceAudioSet            bool
	managedVoiceBodySet             bool
	managedVoicePerHourSet          bool
	MaxVoiceAudio                   int
	MaxVoiceBody                    int64
	MaxVoicePerHour                 int
	// WhisperBin and WhisperModel are absolute paths. HasWhisper means
	// policy replaced WHISPER_BIN and WHISPER_MODEL.
	WhisperBin     string
	WhisperModel   string
	HasWhisper     bool
	managedWhisper bool
	// TLS is the daemon listener certificate. HasTLS means policy replaced
	// TLS_CERT, TLS_KEY, and TLS_SELF_SIGNED as one setting.
	TLSCert       string
	TLSKey        string
	TLSSelfSigned bool
	HasTLS        bool
	managedTLS    bool
	// PermCallbackAddr is the loopback plain-HTTP permission callback.
	// HasPermCallback means policy replaced PERM_CALLBACK_ADDR.
	PermCallbackAddr    string
	HasPermCallback     bool
	managedPermCallback bool
	// AllowedHosts are extra names accepted for the speech route.
	// Empty means only the built-in names. The list is fixed at startup.
	AllowedHosts []string
	// AllowInsecureLAN lets a non-loopback listener use plain HTTP.
	// It is fixed at startup. The default is false.
	AllowInsecureLAN bool
	// Go toolchain settings for the shell jail. Managed policy sets them.
	// Local policy can only narrow them. Cache paths are not policy keys.
	GoProxy     string
	GoToolchain string
	GoFlags     string
	GoSumDB     string
	// NodePath is the resolved [sandbox] node binary. Empty means the jail
	// shim tells the bot how to configure it. Managed policy wins over local.
	NodePath          string
	nodeManaged       string
	nodeLocal         string
	nodeManagedSet    bool
	nodeLocalSet      bool
	goProxyManaged    string
	goProxyLocal      string
	goProxyManagedSet bool
	goProxyLocalSet   bool
	goToolManaged     string
	goToolLocal       string
	goToolManagedSet  bool
	goToolLocalSet    bool
	goFlagsManaged    string
	goFlagsLocal      string
	goFlagsManagedSet bool
	goFlagsLocalSet   bool

	managedBind  bool
	managedHost  bool
	managedModel bool
}

// Options selects the files and the user-level environment to compare
// against managed settings.
type Options struct {
	Path             string
	ManagedPath      string
	EnvBind          string
	EnvOllamaURL     string
	EnvOllamaModel   string
	EnvTLSCert       string
	EnvTLSKey        string
	EnvTLSSelfSigned string
	EnvWhisperBin    string
	EnvWhisperModel  string
	EnvPermCallback  string
}

// Defaults is the built-in policy: Ollama, daemon jail on, CLI allowed only
// when a later layer selects it. Idle kill is 30 minutes with a 2 minute
// user-timer window.
func Defaults() Policy {
	return Policy{
		Backend:           "ollama",
		CLIPermitted:      true,
		DaemonJail:        true,
		Idle:              30 * time.Minute,
		Imminent:          2 * time.Minute,
		PromptTimeout:     DefaultPromptTimeout,
		ClaudeTransport:   TransportMCP,
		CLIOverrides:      OverridesIgnore,
		CLIHome:           HomeIsolated,
		AskMode:           "block",
		CLIClaudeHome:     HomeAuto,
		CLIClaudeSandbox:  SandboxRequired,
		CLILGB:            true,
		TimersEnabled:     true,
		SandboxFailClosed: true,
		ConflictPolicy:    "refuse",
	}
}

// Load reads policy and optional managed settings.
// A conflict with conflict_policy=refuse is the only returned error.
// Missing or unparseable input fail-closes and is reported in Warnings.
func Load(opts Options) (Policy, error) {
	fallback := func(msg string) Policy {
		p := Defaults()
		p.CLIPermitted = false
		p.DaemonJail = true
		p.Backend = "ollama"
		p.Warnings = []string{msg}
		return p
	}

	path := strings.TrimSpace(opts.Path)
	if path == "" {
		// No file was requested. Built-in defaults stay in force (Ollama, jail on).
		// A configured path that is missing still fail-closes below.
		return overlayManaged(Defaults(), opts, true)
	}
	body, err := readPolicy(path)
	if err != nil {
		msg := fmt.Sprintf("policy file %s is unreadable; fail-closed: daemon jail ON, CLI backends OFF", path)
		if os.IsNotExist(err) {
			msg = fmt.Sprintf("policy file %s is missing; fail-closed: daemon jail ON, CLI backends OFF", path)
		}
		return overlayManaged(fallback(msg), opts, false)
	}
	if ceilingKeyPresent(body, path) {
		return Policy{}, fmt.Errorf("%w: only managed policy can set it", errAllowCeiling)
	}
	doc, err := decode(body, path)
	if err != nil {
		if hardBrokerErr(err) {
			return Policy{}, err
		}
		p := fallback(fmt.Sprintf("policy file %s is unparseable (%s); fail-closed: daemon jail ON, CLI backends OFF", path, err.Error()))
		return overlayManaged(p, opts, false)
	}
	p := Defaults()
	p.Loaded = true
	p.CLIPermitted = true
	if err := p.apply(doc, false); err != nil {
		if hardBrokerErr(err) {
			return Policy{}, err
		}
		p = fallback(fmt.Sprintf("policy file %s is unparseable (%s); fail-closed: daemon jail ON, CLI backends OFF", path, err.Error()))
		return overlayManaged(p, opts, false)
	}
	p.noteEnvOverride(opts)
	return overlayManaged(p, opts, true)
}

func overlayManaged(p Policy, opts Options, fileOK bool) (Policy, error) {
	path := strings.TrimSpace(opts.ManagedPath)
	if path == "" {
		path = strings.TrimSpace(p.ManagedPath)
	}
	if path == "" {
		p.finishEgressPorts()
		p.finishServerTools()
		p.finishGitHub()
		p.finishGoEnv()
		p.finishNode()
		p.finishOllamaOptions()
		p.dropIncompleteCLI()
		p.warnClampedCeilings()
		return p, nil
	}
	body, err := readPolicy(path)
	if err != nil {
		fb := Defaults()
		fb.CLIPermitted = false
		fb.DaemonJail = true
		fb.Backend = "ollama"
		fb.Warnings = []string{fmt.Sprintf("managed policy %s is unreadable; fail-closed: daemon jail ON, CLI backends OFF", path)}
		return fb, nil
	}
	doc, err := decode(body, path)
	if err != nil {
		if hardBrokerErr(err) {
			return Policy{}, err
		}
		fb := Defaults()
		fb.CLIPermitted = false
		fb.DaemonJail = true
		fb.Backend = "ollama"
		fb.Warnings = []string{fmt.Sprintf("managed policy %s is unparseable (%s); fail-closed: daemon jail ON, CLI backends OFF", path, err.Error())}
		return fb, nil
	}
	base := p
	if !fileOK {
		base = Defaults()
		base.CLIPermitted = true
		base.Loaded = true
		base.Warnings = []string{"local policy was not applied; managed policy is in effect"}
	}
	if err := base.apply(doc, true); err != nil {
		if hardBrokerErr(err) {
			return Policy{}, err
		}
		fb := Defaults()
		fb.CLIPermitted = false
		fb.DaemonJail = true
		fb.Backend = "ollama"
		fb.Warnings = []string{fmt.Sprintf("managed policy %s is unparseable (%s); fail-closed: daemon jail ON, CLI backends OFF", path, err.Error())}
		return fb, nil
	}
	base.markManaged(doc)
	base.Loaded = true
	base.CLIPermitted = true
	if err := base.conflicts(opts); err != nil {
		return Policy{}, err
	}
	base.DaemonJail = !base.UsesCLI()
	base.finishEgressPorts()
	base.finishServerTools()
	base.finishGitHub()
	base.finishGoEnv()
	base.finishNode()
	base.finishOllamaOptions()
	base.dropIncompleteCLI()
	base.warnClampedCeilings()
	return base, nil
}

func (p *Policy) noteEnvOverride(opts Options) {
	if p.HasBind && opts.EnvBind != "" && opts.EnvBind != p.Bind {
		p.Warnings = append(p.Warnings, fmt.Sprintf("BIND_ADDR overridden by policy bind %s", p.Bind))
	}
	if p.HasOllamaHost && opts.EnvOllamaURL != "" && opts.EnvOllamaURL != p.OllamaHost {
		p.Warnings = append(p.Warnings, fmt.Sprintf("OLLAMA_URL overridden by policy host %s", p.OllamaHost))
	}
	if p.HasOllamaModel && opts.EnvOllamaModel != "" && opts.EnvOllamaModel != p.OllamaModel {
		p.Warnings = append(p.Warnings, fmt.Sprintf("OLLAMA_MODEL overridden by policy model %s", p.OllamaModel))
	}
	if p.HasTLS && tlsEnvDiffers(p, opts) {
		p.Warnings = append(p.Warnings, "TLS_CERT, TLS_KEY, and TLS_SELF_SIGNED overridden by policy")
	}
	if p.HasWhisper && opts.EnvWhisperBin != "" && opts.EnvWhisperBin != p.WhisperBin {
		p.Warnings = append(p.Warnings, fmt.Sprintf("WHISPER_BIN overridden by policy bin %s", p.WhisperBin))
	}
	if p.HasWhisper && opts.EnvWhisperModel != "" && opts.EnvWhisperModel != p.WhisperModel {
		p.Warnings = append(p.Warnings, fmt.Sprintf("WHISPER_MODEL overridden by policy model %s", p.WhisperModel))
	}
	if p.HasPermCallback && opts.EnvPermCallback != "" && opts.EnvPermCallback != p.PermCallbackAddr {
		p.Warnings = append(p.Warnings, fmt.Sprintf("PERM_CALLBACK_ADDR overridden by policy %s", p.PermCallbackAddr))
	}
}

func tlsEnvDiffers(p *Policy, opts Options) bool {
	if opts.EnvTLSCert != "" && opts.EnvTLSCert != p.TLSCert {
		return true
	}
	if opts.EnvTLSKey != "" && opts.EnvTLSKey != p.TLSKey {
		return true
	}
	if opts.EnvTLSSelfSigned != "" && (opts.EnvTLSSelfSigned == "1") != p.TLSSelfSigned {
		return true
	}
	return false
}

func (p *Policy) conflicts(opts Options) error {
	type item struct {
		name string
		env  string
		got  string
		set  bool
	}
	checks := []item{
		{"BIND_ADDR", opts.EnvBind, p.Bind, p.managedBind},
		{"OLLAMA_URL", opts.EnvOllamaURL, p.OllamaHost, p.managedHost},
		{"OLLAMA_MODEL", opts.EnvOllamaModel, p.OllamaModel, p.managedModel},
		{"TLS_CERT", opts.EnvTLSCert, p.TLSCert, p.managedTLS},
		{"TLS_KEY", opts.EnvTLSKey, p.TLSKey, p.managedTLS},
		{"WHISPER_BIN", opts.EnvWhisperBin, p.WhisperBin, p.managedWhisper},
		{"WHISPER_MODEL", opts.EnvWhisperModel, p.WhisperModel, p.managedWhisper},
		{"PERM_CALLBACK_ADDR", opts.EnvPermCallback, p.PermCallbackAddr, p.managedPermCallback},
	}
	if p.managedTLS && opts.EnvTLSSelfSigned != "" && (opts.EnvTLSSelfSigned == "1") != p.TLSSelfSigned {
		checks = append(checks, item{
			name: "TLS_SELF_SIGNED",
			env:  opts.EnvTLSSelfSigned,
			got:  strconv.FormatBool(p.TLSSelfSigned),
			set:  true,
		})
	}
	var msgs []string
	for _, c := range checks {
		if c.set && strings.TrimSpace(c.env) != "" && c.env != c.got {
			msgs = append(msgs, fmt.Sprintf("%s=%s conflicts with managed value %s", c.name, c.env, c.got))
		}
	}
	if len(msgs) == 0 {
		return nil
	}
	msg := strings.Join(msgs, "; ")
	switch p.ConflictPolicy {
	case "log":
		p.Warnings = append(p.Warnings, "managed policy conflict (log): "+msg)
		return nil
	case "refuse":
		return fmt.Errorf("managed policy conflict: %s", msg)
	default:
		return fmt.Errorf("managed policy conflict: %s", msg)
	}
}

// EffectiveBackend is the backend the daemon will use.
// Fail-closed forces ollama even if a rejected file asked for a CLI.
func (p Policy) EffectiveBackend() string {
	b := strings.ToLower(strings.TrimSpace(p.Backend))
	switch b {
	case "claude", "grok":
		if !p.CLIPermitted {
			return "ollama"
		}
		return b
	default:
		return "ollama"
	}
}

// BotTimerLimits is the floor and hourly cap for timers a bot creates.
// A zero duration or a zero cap means that check is off. Policy values
// apply on every backend. When a key is unset, a CLI backend uses the
// defaults and Ollama uses no limit.
func (p Policy) BotTimerLimits() (min time.Duration, perHour int) {
	if p.LGBMinTimerSet {
		min = p.LGBMinTimer
	} else if p.UsesCLI() {
		min = DefaultCLIMinTimer
	}
	if p.LGBMaxSchedSet {
		perHour = p.LGBMaxSchedPerHour
	} else if p.UsesCLI() {
		perHour = DefaultCLIScheduledPerHour
	}
	return min, perHour
}

// UsesCLI reports whether this turn is a headless CLI process.
// The daemon jail stays off on that path. The CLI's own sandbox, configured by
// the daemon's settings (docs/cli-isolation.md), is the boundary.
func (p Policy) UsesCLI() bool {
	switch p.EffectiveBackend() {
	case "claude", "grok":
		return true
	default:
		return false
	}
}

// AllowsBackend reports whether a turn on backend b is permitted.
func (p Policy) AllowsBackend(b string) bool {
	b = strings.ToLower(strings.TrimSpace(b))
	if b != "ollama" && b != "claude" && b != "grok" {
		return false
	}
	if (b == "claude" || b == "grok") && !p.CLIPermitted {
		return false
	}
	allowed := p.Allow
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		if a == b {
			return true
		}
	}
	return false
}

// AllowsModel checks the optional Ollama model allow-list.
// An empty list allows any model.
func (p Policy) AllowsModel(name string) error {
	if len(p.OllamaModels) == 0 {
		return nil
	}
	for _, m := range p.OllamaModels {
		if m == name {
			return nil
		}
	}
	return fmt.Errorf("ollama model %q is not allowed by policy", name)
}

// DLPEnabled reports whether a prompt scan is configured.
func (p Policy) DLPEnabled() bool {
	return len(p.DLPPatterns) > 0 || strings.TrimSpace(p.DLPFile) != "" || strings.TrimSpace(p.DLPCommand) != ""
}

// Permission is the tool-approval view of a policy.
type Permission struct {
	Mode               string
	Allow              []string
	Deny               []string
	Ask                []string
	UIPrompts          bool
	PromptTimeout      time.Duration
	AllowSessionGrants bool
}

// Default timeouts. Each one is a policy key; see docs/cli-isolation.md.
const (
	DefaultTurnTimeout              = 2 * time.Hour
	DefaultPromptTimeout            = 10 * time.Minute
	DefaultOllamaRunTimeout         = 10 * time.Minute
	DefaultOllamaFirstOutputTimeout = 5 * time.Minute
	DefaultOllamaStallTimeout       = 2 * time.Minute
	DefaultOllamaStallRetries       = 1
	DefaultOllamaKeepAlive          = "30m"
	DefaultOllamaToolRounds         = 8
	DefaultOllamaShellTimeout       = 30 * time.Second
	// DefaultJobLifetime is how long a background shell may run after it
	// is adopted. MaxJobLifetime is the hard ceiling.
	DefaultJobLifetime = 2 * time.Hour
	MaxJobLifetime     = 24 * time.Hour
	// DefaultEventLoopQuiet is the quiet window for ollama.event_loop.
	// DefaultEventLoopMaxWait is the longest a batch waits after its first wake-up.
	DefaultEventLoopQuiet   = 500 * time.Millisecond
	DefaultEventLoopMaxWait = 2 * time.Second
	// maxStallRetries is the fail-closed upper bound for stall_retries.
	maxStallRetries = 5
	minToolRounds   = 1
	maxToolRounds   = 100
	minShellTimeout = time.Second
)

func capped(v, def, ceiling time.Duration) time.Duration {
	if v <= 0 {
		v = def
	}
	if ceiling > 0 && v > ceiling {
		v = ceiling
	}
	return v
}

func cappedInt(v, def, ceiling int) int {
	if v <= 0 {
		v = def
	}
	if ceiling > 0 && v > ceiling {
		v = ceiling
	}
	return v
}

// EffectiveTurnTimeout is the wall clock for one CLI turn: cli.turn_timeout,
// else DefaultTurnTimeout, capped by managed cli.max_turn_timeout.
func (p Policy) EffectiveTurnTimeout() time.Duration {
	return capped(p.TurnTimeout, DefaultTurnTimeout, p.MaxTurnTimeout)
}

// EffectivePromptTimeout is the reminder interval for a permission card and
// the wait before an unanswered question resolves as no answer. It is
// cli.permission.prompt_timeout, else DefaultPromptTimeout, capped by
// managed max_prompt_timeout. It does not deny a permission card.
func (p Policy) EffectivePromptTimeout() time.Duration {
	return capped(p.PromptTimeout, DefaultPromptTimeout, p.MaxPromptTimeout)
}

// EffectiveOllamaRunTimeout bounds a whole Ollama run.
func (p Policy) EffectiveOllamaRunTimeout() time.Duration {
	return capped(p.OllamaRunTimeout, DefaultOllamaRunTimeout, p.MaxOllamaRunTimeout)
}

// EffectiveToolRounds is how many model rounds one Ollama run may use.
func (p Policy) EffectiveToolRounds() int {
	return cappedInt(p.OllamaToolRounds, DefaultOllamaToolRounds, p.MaxOllamaToolRounds)
}

// EffectiveShellTimeout bounds one run_shell call.
// Without pidfd signalling the result is at most 30s.
func (p Policy) EffectiveShellTimeout() time.Duration {
	d, _ := p.ShellTimeoutCeiling()
	return d
}

// JobsEnabled reports whether background shells are on. The default is off.
func (p Policy) JobsEnabled() bool {
	return p.OllamaJobs
}

// EffectiveJobLifetime is how long a background shell may run after it is
// adopted. An unset value is 2h. A managed max_job_lifetime lowers that.
// The result is never above 24h.
func (p Policy) EffectiveJobLifetime() time.Duration {
	d := p.OllamaJobLifetime
	if d <= 0 {
		d = DefaultJobLifetime
	}
	ceil := MaxJobLifetime
	if p.MaxOllamaJobLifetime > 0 && p.MaxOllamaJobLifetime < ceil {
		ceil = p.MaxOllamaJobLifetime
	}
	if d > ceil {
		d = ceil
	}
	return d
}

// ceilingRef is where a limit ceiling came from.
// name is the plain phrase shown to people.
// key is the config key for admins and audit rows, empty when there is none.
type ceilingRef struct {
	name string
	key  string
}

// RunTimeoutCeiling is the highest run_timeout a bot may set, and a plain
// name for where that ceiling came from. A CLI bot is capped by the effective
// turn timeout; an Ollama bot by the effective Ollama run timeout.
// The matching key is RunTimeoutCeilingKey.
func (p Policy) RunTimeoutCeiling(cli bool) (time.Duration, string) {
	d, ref := p.runTimeoutRef(cli)
	return d, ref.name
}

// RunTimeoutCeilingKey is the config key for RunTimeoutCeiling, or "" for a
// built-in default. cli.turn_timeout still reports the name "policy.toml".
func (p Policy) RunTimeoutCeilingKey(cli bool) string {
	_, ref := p.runTimeoutRef(cli)
	return ref.key
}

func (p Policy) runTimeoutRef(cli bool) (time.Duration, ceilingRef) {
	if cli {
		return p.EffectiveTurnTimeout(), durationCeilingRef(
			p.TurnTimeout, p.localTurnSet || p.managedTurnSet,
			DefaultTurnTimeout, p.MaxTurnTimeout,
			"cli.turn_timeout", "cli.max_turn_timeout",
		)
	}
	return p.EffectiveOllamaRunTimeout(), durationCeilingRef(
		p.OllamaRunTimeout, p.localRunSet || p.managedRunSet,
		DefaultOllamaRunTimeout, p.MaxOllamaRunTimeout,
		"ollama.run_timeout", "ollama.max_run_timeout",
	)
}

// ToolRoundsCeiling is the highest tool_rounds a bot may set, and a plain
// name for where that ceiling came from.
func (p Policy) ToolRoundsCeiling() (int, string) {
	n, ref := p.toolRoundsRef()
	return n, ref.name
}

// ToolRoundsCeilingKey is the config key for ToolRoundsCeiling, or "".
func (p Policy) ToolRoundsCeilingKey() string {
	_, ref := p.toolRoundsRef()
	return ref.key
}

func (p Policy) toolRoundsRef() (int, ceilingRef) {
	return p.EffectiveToolRounds(), intCeilingRef(
		p.OllamaToolRounds, p.localToolRoundsSet || p.managedToolRoundsSet,
		DefaultOllamaToolRounds, p.MaxOllamaToolRounds,
		"ollama.tool_rounds", "ollama.max_tool_rounds",
	)
}

// ShellTimeoutCeiling is the highest shell_timeout a bot may set, and a plain
// name for where that ceiling came from. Without pidfd signalling, a higher
// configured ceiling becomes 30s and the name is "this system".
func (p Policy) ShellTimeoutCeiling() (time.Duration, string) {
	d, ref := p.shellTimeoutRef()
	return d, ref.name
}

// ShellTimeoutCeilingKey is the config key for ShellTimeoutCeiling, or "".
// The system cap has no config key.
func (p Policy) ShellTimeoutCeilingKey() string {
	_, ref := p.shellTimeoutRef()
	return ref.key
}

func (p Policy) shellTimeoutRef() (time.Duration, ceilingRef) {
	uncapped := capped(p.OllamaShellTimeout, DefaultOllamaShellTimeout, p.MaxOllamaShellTimeout)
	ref := durationCeilingRef(
		p.OllamaShellTimeout, p.localShellSet || p.managedShellSet,
		DefaultOllamaShellTimeout, p.MaxOllamaShellTimeout,
		"ollama.shell_timeout", "ollama.max_shell_timeout",
	)
	if !shellSignalSupported() && uncapped > shellSignalCeiling {
		return shellSignalCeiling, ceilingRef{name: shellSignalSource}
	}
	return uncapped, ref
}

func durationCeilingRef(raw time.Duration, set bool, def, max time.Duration, key, maxKey string) ceilingRef {
	v := raw
	if !set || v <= 0 {
		v = def
	}
	if max > 0 && v > max {
		return ceilingRef{name: "your administrator", key: maxKey}
	}
	if set && raw > 0 {
		return ceilingRef{name: "policy.toml", key: key}
	}
	return ceilingRef{name: "the built-in default"}
}

func intCeilingRef(raw int, set bool, def, max int, key, maxKey string) ceilingRef {
	v := raw
	if !set || v <= 0 {
		v = def
	}
	if max > 0 && v > max {
		return ceilingRef{name: "your administrator", key: maxKey}
	}
	if set && raw > 0 {
		return ceilingRef{name: "policy.toml", key: key}
	}
	return ceilingRef{name: "the built-in default"}
}

// EffectiveOllamaModelTimeout is the optional hard cap on one model call.
// When model_timeout is unset, it equals the effective run timeout, then
// the managed max_model_timeout ceiling.
func (p Policy) EffectiveOllamaModelTimeout() time.Duration {
	v := p.OllamaModelTimeout
	if v <= 0 {
		v = p.EffectiveOllamaRunTimeout()
	}
	if p.MaxOllamaModelTimeout > 0 && v > p.MaxOllamaModelTimeout {
		v = p.MaxOllamaModelTimeout
	}
	return v
}

// EffectiveOllamaFirstOutputTimeout is the wait for the first output chunk.
// When model_timeout is set and this key is not, the wait is that explicit
// model_timeout, before managed ceilings. A max_first_output_timeout still
// caps the result. Otherwise the default is 5m.
func (p Policy) EffectiveOllamaFirstOutputTimeout() time.Duration {
	return p.effectiveSilence(p.OllamaFirstOutputTimeout, p.localFirstSet || p.managedFirstSet, DefaultOllamaFirstOutputTimeout, p.MaxOllamaFirstOutputTimeout)
}

// EffectiveOllamaStallTimeout is the max gap between output chunks.
// An unset stall_timeout follows an explicit model_timeout the same way
// first_output_timeout does. Otherwise the default is 2m.
func (p Policy) EffectiveOllamaStallTimeout() time.Duration {
	return p.effectiveSilence(p.OllamaStallTimeout, p.localStallSet || p.managedStallSet, DefaultOllamaStallTimeout, p.MaxOllamaStallTimeout)
}

// effectiveSilence uses an explicit key, else an explicit model_timeout,
// else fallback, then applies ceiling. model_timeout's own ceiling is not
// applied before it is copied: the silence ceiling is applied afterwards.
func (p Policy) effectiveSilence(explicit time.Duration, set bool, fallback, ceiling time.Duration) time.Duration {
	v := explicit
	if !set || v <= 0 {
		if (p.localModelSet || p.managedModelSet) && p.OllamaModelTimeout > 0 {
			v = p.OllamaModelTimeout
		} else {
			v = fallback
		}
	}
	if ceiling > 0 && v > ceiling {
		v = ceiling
	}
	return v
}

// EffectiveOllamaStallRetries is how many stall or first-output failures
// one run may retry. A managed max_stall_retries ceiling can only lower it.
func (p Policy) EffectiveOllamaStallRetries() int {
	n := DefaultOllamaStallRetries
	if p.OllamaStallRetriesSet {
		n = p.OllamaStallRetries
	}
	if p.MaxOllamaStallRetriesSet && n > p.MaxOllamaStallRetries {
		n = p.MaxOllamaStallRetries
	}
	return n
}

// EffectiveOllamaKeepAlive is the keep_alive value sent on every chat.
// A duration stays a string. An integer number of seconds stays an integer.
func (p Policy) EffectiveOllamaKeepAlive() any {
	if !p.OllamaKeepAliveSet || p.OllamaKeepAlive == nil || p.OllamaKeepAlive == "" {
		return DefaultOllamaKeepAlive
	}
	return p.OllamaKeepAlive
}

// EventLoopEnabled reports whether a run_shell call may make an interim
// model call when user input arrives. The default is off.
func (p Policy) EventLoopEnabled() bool {
	return p.EventLoop
}

// EffectiveEventLoopQuiet is the quiet window. Zero means DefaultEventLoopQuiet.
func (p Policy) EffectiveEventLoopQuiet() time.Duration {
	if p.EventLoopQuiet <= 0 {
		return DefaultEventLoopQuiet
	}
	return p.EventLoopQuiet
}

// EffectiveEventLoopMaxWait is the cap from the first un-fired wake-up.
// Zero means DefaultEventLoopMaxWait.
func (p Policy) EffectiveEventLoopMaxWait() time.Duration {
	if p.EventLoopMaxWait <= 0 {
		return DefaultEventLoopMaxWait
	}
	return p.EventLoopMaxWait
}

// Permission returns tool-approval settings. A non-positive prompt timeout
// is reported as DefaultPromptTimeout; a managed ceiling applies. The value
// is a reminder interval for permission cards and the question wait.
func (p Policy) Permission() Permission {
	d := p.EffectivePromptTimeout()
	return Permission{
		Mode:               p.PermissionMode,
		Allow:              append([]string(nil), p.ToolAllow...),
		Deny:               append([]string(nil), p.ToolDeny...),
		Ask:                append([]string(nil), p.ToolAsk...),
		UIPrompts:          p.UIPrompts,
		PromptTimeout:      d,
		AllowSessionGrants: p.AllowSessionGrants,
	}
}

const (
	// TransportMCP is Claude's HTTP permission-prompt tool. It is the default.
	TransportMCP = "mcp"
	// TransportStreamControl speaks can_use_tool on the CLI's stdin/stdout.
	TransportStreamControl = "stream_control"
	// TransportNone passes --permission-prompts none and attaches no host.
	TransportNone = "none"
	// TransportACP is the Grok stdio permission host. It is not a
	// claude_transport value.
	TransportACP = "acp"
)

const (
	// OverridesIgnore tells the CLI not to load workspace config. It is the default.
	OverridesIgnore = "ignore"
	// OverridesRefuse fails the turn when a workspace override file is present.
	OverridesRefuse = "refuse"
	// HomeIsolated gives each bot its own CLI HOME under the data dir. Default.
	HomeIsolated = "isolated"
	// HomeUser runs the CLI with the daemon user's HOME. Managed policy only.
	HomeUser = "user"
	// HomeAuto is the per-OS Claude default: user on darwin, isolated elsewhere.
	HomeAuto = "auto"
	// SandboxRequired turns on Claude's sandbox and fails the turn if it can't run.
	SandboxRequired = "required"
	// SandboxOff leaves Claude's sandbox to the user's managed settings.
	SandboxOff = "off"
	// DefaultCLIMinTimer is the repeating-timer floor for a CLI backend
	// when policy does not set cli.lgb.min_timer_interval.
	DefaultCLIMinTimer = 5 * time.Minute
	// DefaultCLIScheduledPerHour is the per-bot scheduled-turn cap for a
	// CLI backend when policy does not set cli.lgb.max_scheduled_per_hour.
	DefaultCLIScheduledPerHour = 12
)

func (p *Policy) applyIsolation(iso *cliIsoDoc, trusted bool) error {
	if iso.Overrides != nil {
		switch v := strings.ToLower(strings.TrimSpace(*iso.Overrides)); v {
		case "", OverridesIgnore:
			p.CLIOverrides = OverridesIgnore
		case OverridesRefuse:
			p.CLIOverrides = OverridesRefuse
		default:
			return fmt.Errorf("cli.isolation.overrides must be ignore or refuse")
		}
	}
	if iso.Home != nil {
		v := strings.ToLower(strings.TrimSpace(*iso.Home))
		switch v {
		case "", HomeIsolated:
			p.CLIHome = HomeIsolated
		case HomeUser:
			if trusted {
				p.CLIHome = HomeUser
			} else {
				p.Warnings = append(p.Warnings, "cli.isolation.home = \"user\" is ignored; only managed policy can share the user's CLI home")
			}
		default:
			return fmt.Errorf("cli.isolation.home must be isolated or user")
		}
	}
	if iso.ClaudeHome != nil {
		switch v := strings.ToLower(strings.TrimSpace(*iso.ClaudeHome)); v {
		case "", HomeAuto:
			p.CLIClaudeHome = HomeAuto
		case HomeIsolated:
			p.CLIClaudeHome = HomeIsolated
		case HomeUser:
			if trusted {
				p.CLIClaudeHome = HomeUser
			} else {
				p.Warnings = append(p.Warnings, "cli.isolation.claude_home = \"user\" is ignored; only managed policy can share the user's Claude home")
			}
		default:
			return fmt.Errorf("cli.isolation.claude_home must be auto, isolated, or user")
		}
	}
	if iso.ClaudeSandbox != nil {
		switch v := strings.ToLower(strings.TrimSpace(*iso.ClaudeSandbox)); v {
		case "", SandboxRequired:
			p.CLIClaudeSandbox = SandboxRequired
		case SandboxOff:
			if trusted {
				p.CLIClaudeSandbox = SandboxOff
			} else {
				p.Warnings = append(p.Warnings, "cli.isolation.claude_sandbox = \"off\" is ignored; only managed policy can turn off Claude's sandbox")
			}
		default:
			return fmt.Errorf("cli.isolation.claude_sandbox must be required or off")
		}
	}
	if iso.LGB != nil {
		p.CLILGB = *iso.LGB
	}
	if iso.LGBManageBots != nil {
		p.CLILGBManageBots = *iso.LGBManageBots
	}
	if iso.NetPorts != nil {
		ports, err := normPorts(*iso.NetPorts)
		if err != nil {
			return err
		}
		if trusted {
			p.netPortsManaged = ports
			p.netPortsManagedSet = true
		} else {
			p.netPortsAsked = ports
			p.netPortsAskedSet = true
		}
	}
	if iso.TrustSystemConfig != nil {
		if *iso.TrustSystemConfig {
			if trusted {
				p.CLITrustSystemConfig = true
			} else {
				p.Warnings = append(p.Warnings, "cli.isolation.trust_system_config is ignored; only managed policy can trust host CLI config")
			}
		} else {
			p.CLITrustSystemConfig = false
		}
	}
	if iso.Env != nil {
		if !trusted {
			p.Warnings = append(p.Warnings, "cli.isolation.env is ignored; only managed policy can set CLI environment")
			return nil
		}
		env := map[string]string{}
		for k, v := range *iso.Env {
			k = strings.TrimSpace(k)
			if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, 0) {
				return fmt.Errorf("cli.isolation.env has an invalid entry %q", k)
			}
			if BlockedCLIEnv(k) {
				return fmt.Errorf("cli.isolation.env cannot set %s", k)
			}
			env[k] = v
		}
		p.CLIEnv = env
	}
	return nil
}

// BlockedCLIEnv reports a managed environment name that selects CLI
// permission or config. GROK_CONFIG and GROK_CONFIG_* are always blocked.
func BlockedCLIEnv(key string) bool {
	k := strings.ToUpper(strings.TrimSpace(key))
	if k == "GROK_CONFIG" || strings.HasPrefix(k, "GROK_CONFIG_") || k == "GROK_DEFAULT_SELECTED_PERMISSION" {
		return true
	}
	if !strings.HasPrefix(k, "GROK_") {
		return false
	}
	for _, frag := range []string{
		"PERMISSION", "CONFIG", "MODE", "YOLO", "TRUST", "SANDBOX",
		"HOOK", "PLUGIN", "SKILL", "AGENT", "MANAGED", "ALWAYS",
		"REQUIREMENT", "APPROVE", "BYPASS", "HOME",
	} {
		if strings.Contains(k, frag) {
			return true
		}
	}
	return false
}

// DefaultEgressPorts is the built-in CONNECT and forward port list.
func DefaultEgressPorts() []int {
	return []int{443, 80}
}

// EgressPorts is the effective egress port list. Nil policy state means the
// default. An empty list allows no port.
func (p Policy) EgressPorts() []int {
	if p.NetPorts == nil {
		return DefaultEgressPorts()
	}
	out := make([]int, len(p.NetPorts))
	copy(out, p.NetPorts)
	return out
}

func (p *Policy) finishEgressPorts() {
	if p == nil {
		return
	}
	ceiling := DefaultEgressPorts()
	if p.netPortsManagedSet {
		ceiling = p.netPortsManaged
	}
	if !p.netPortsAskedSet {
		if p.netPortsManagedSet {
			p.NetPorts = append([]int(nil), ceiling...)
			if p.NetPorts == nil {
				p.NetPorts = []int{}
			}
		}
		return
	}
	kept, extra := narrowPorts(ceiling, p.netPortsAsked)
	p.NetPorts = kept
	if len(extra) == 0 {
		return
	}
	parts := make([]string, len(extra))
	for i, n := range extra {
		parts[i] = strconv.Itoa(n)
	}
	p.Warnings = append(p.Warnings, "cli.isolation.net_ports "+strings.Join(parts, ", ")+" ignored; local policy can only narrow egress ports")
}

func normPorts(in []int) ([]int, error) {
	out := []int{}
	seen := map[int]bool{}
	for _, n := range in {
		if n < 1 || n > 65535 {
			return nil, fmt.Errorf("cli.isolation.net_ports has an invalid port")
		}
		if seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out, nil
}

// EffectiveServerTools intersects the policy allow list with a per-bot list.
// botSet false inherits the policy list. A set bot list can only narrow it.
// The source is managed, local, bot, or default: the layer that last reduced
// the set. A lower layer that only tries to add types does not change it.
func (p Policy) EffectiveServerTools(bot []string, botSet bool) ([]string, string) {
	allow := append([]string(nil), p.ServerTools...)
	if allow == nil {
		allow = []string{}
	}
	source := p.ServerToolsSource
	switch source {
	case "managed", "local", "default":
	default:
		source = "default"
	}
	if !botSet {
		return allow, source
	}
	kept, _ := narrowNames(allow, bot)
	if !sameNames(kept, allow) {
		source = "bot"
	}
	return kept, source
}

func (p *Policy) finishServerTools() {
	if p == nil {
		return
	}
	switch {
	case !p.serverToolsManagedSet && !p.serverToolsLocalSet:
		p.ServerTools = []string{}
		p.ServerToolsSource = "default"
	case p.serverToolsManagedSet && !p.serverToolsLocalSet:
		p.ServerTools = append([]string(nil), p.serverToolsManaged...)
		if p.ServerTools == nil {
			p.ServerTools = []string{}
		}
		p.ServerToolsSource = "managed"
	case !p.serverToolsManagedSet && p.serverToolsLocalSet:
		p.ServerTools = append([]string(nil), p.serverToolsLocal...)
		if p.ServerTools == nil {
			p.ServerTools = []string{}
		}
		p.ServerToolsSource = "local"
	default:
		kept, extra := narrowNames(p.serverToolsManaged, p.serverToolsLocal)
		p.ServerTools = kept
		if len(extra) > 0 {
			p.Warnings = append(p.Warnings, "cli.server_tools "+strings.Join(extra, ", ")+" ignored; local policy can only narrow server tools")
		}
		if sameNames(kept, p.serverToolsManaged) {
			p.ServerToolsSource = "managed"
		} else {
			p.ServerToolsSource = "local"
		}
	}
}

// normServerTools checks non-function model tool types. function is rejected.
// Names are matched exactly, in lower case.
func normServerTools(in []string) ([]string, error) {
	if len(in) > 32 {
		return nil, fmt.Errorf("cli.server_tools lists too many names")
	}
	out := []string{}
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			return nil, fmt.Errorf("cli.server_tools contains an empty name")
		}
		if s == "function" {
			return nil, fmt.Errorf("cli.server_tools cannot list function")
		}
		if !serverToolName(s) {
			return nil, fmt.Errorf("cli.server_tools has an invalid name")
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, nil
}

func serverToolName(s string) bool {
	if s == "" || len(s) > 64 || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

func narrowNames(ceiling, asked []string) (kept, extra []string) {
	have := map[string]bool{}
	for _, n := range ceiling {
		have[n] = true
	}
	want := map[string]bool{}
	for _, n := range asked {
		if !have[n] {
			extra = append(extra, n)
			continue
		}
		want[n] = true
	}
	kept = []string{}
	for _, n := range ceiling {
		if want[n] {
			kept = append(kept, n)
		}
	}
	return kept, extra
}

func sameNames(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	have := map[string]int{}
	for _, n := range a {
		have[n]++
	}
	for _, n := range b {
		if have[n] == 0 {
			return false
		}
		have[n]--
	}
	return true
}

func narrowPorts(ceiling, asked []int) (kept, extra []int) {
	have := map[int]bool{}
	for _, n := range ceiling {
		have[n] = true
	}
	want := map[int]bool{}
	for _, n := range asked {
		if !have[n] {
			extra = append(extra, n)
			continue
		}
		want[n] = true
	}
	kept = []int{}
	for _, n := range ceiling {
		if want[n] {
			kept = append(kept, n)
		}
	}
	return kept, extra
}

func (p *Policy) applyLGB(doc *cliLGBDoc) error {
	if doc == nil {
		return nil
	}
	if doc.MinTimerInterval != nil {
		d, err := parseMinTimer(*doc.MinTimerInterval)
		if err != nil {
			return err
		}
		p.LGBMinTimerSet = true
		p.LGBMinTimer = d
	}
	if doc.MaxScheduledPerHour != nil {
		if *doc.MaxScheduledPerHour < 0 {
			return fmt.Errorf("cli.lgb.max_scheduled_per_hour must not be negative")
		}
		p.LGBMaxSchedSet = true
		p.LGBMaxSchedPerHour = *doc.MaxScheduledPerHour
	}
	return nil
}

// parseMinTimer accepts a duration such as 5m, 1h, or 1d. Zero (0, 0s, 0d)
// means no floor. Anything shorter than a second, other than zero, is refused.
func parseMinTimer(s string) (time.Duration, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return 0, fmt.Errorf("cli.lgb.min_timer_interval is empty")
	}
	if s == "0" {
		return 0, nil
	}
	if strings.HasSuffix(s, "d") && !strings.ContainsAny(strings.TrimSuffix(s, "d"), "hms.") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || n < 0 {
			return 0, fmt.Errorf("cli.lgb.min_timer_interval must be a duration like 5m, 1h, or 1d, or 0")
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("cli.lgb.min_timer_interval must be a duration like 5m, 1h, or 1d, or 0")
	}
	if d > 0 && d < time.Second {
		return 0, fmt.Errorf("cli.lgb.min_timer_interval must be at least 1s, or 0 for no minimum")
	}
	return d, nil
}

// ClaudeUsesUserHome reports whether a Claude turn keeps the user's HOME and
// default config dir on goos. auto picks the user home on darwin, where the
// login lives in the Keychain, and an isolated home elsewhere.
func (p Policy) ClaudeUsesUserHome(goos string) bool {
	if p.CLIHome == HomeUser {
		return true
	}
	switch p.CLIClaudeHome {
	case HomeUser:
		return true
	case HomeIsolated:
		return false
	default:
		return goos == "darwin"
	}
}

// NormClaudeTransport accepts mcp, stream_control, and none.
// An empty value is mcp. Anything else is a config error.
func NormClaudeTransport(v string) (string, error) {
	switch strings.TrimSpace(v) {
	case "", TransportMCP:
		return TransportMCP, nil
	case TransportStreamControl, TransportNone:
		return strings.TrimSpace(v), nil
	default:
		return "", fmt.Errorf("cli.permission.claude_transport must be mcp, stream_control, or none")
	}
}

// errBrokerConfig is a startup error. Other policy mistakes fail closed
// inside Load. A bad broker value or a lowered shipped level does not.
var errBrokerConfig = errors.New("cli.permission.broker must be off or hook")

// errAskMode rejects a value that is neither block nor queue.
// An empty value is unset and means block. It is not this error.
var errAskMode = errors.New("cli.permission.ask_mode must be block or queue")

func hardBrokerErr(err error) bool {
	return errors.Is(err, errBrokerConfig) || errors.Is(err, errAskMode) || errors.Is(err, errAllowCeiling) || errors.Is(err, errSandboxNode) || errors.Is(err, errOllamaNumCtx) || errors.Is(err, permbroker.ErrClassifierEndpoint) || errors.Is(err, permbroker.ErrDecisionEndpoint) || errors.Is(err, permbroker.ErrDecisionConfig) || errors.Is(err, permbroker.ErrLevelLowered) || errors.Is(err, permbroker.ErrBadLevel)
}

// EffectiveAskMode is block or queue. Anything else, including empty, is block.
func (p Policy) EffectiveAskMode() string {
	switch strings.ToLower(strings.TrimSpace(p.AskMode)) {
	case "queue":
		return "queue"
	default:
		return "block"
	}
}

// QueueAsks reports that a native ask should return a not-run tool result
// and let the run continue. The default is false.
func (p Policy) QueueAsks() bool {
	return p.EffectiveAskMode() == "queue"
}

// BrokerHook reports that this bot should use the permission broker.
// The default is off. An empty broker_bots list means every bot.
func (p Policy) BrokerHook(botID string) bool {
	if p.Broker != "hook" {
		return false
	}
	if len(p.BrokerBots) == 0 {
		return true
	}
	for _, id := range p.BrokerBots {
		if id == botID {
			return true
		}
	}
	return false
}

func (p *Policy) applyBroker(perm *cliPermDoc, trusted bool) error {
	if perm.Broker != nil {
		switch strings.ToLower(strings.TrimSpace(*perm.Broker)) {
		case "", "off":
			p.Broker = "off"
		case "hook":
			p.Broker = "hook"
		default:
			return errBrokerConfig
		}
	}
	if perm.AskMode != nil {
		mode := strings.ToLower(strings.TrimSpace(*perm.AskMode))
		switch mode {
		case "":
		case "block", "queue":
			// Managed-only until CISO review. A user or bot policy file
			// cannot turn queue mode on, and cannot clear a managed value.
			if trusted {
				p.AskMode = mode
			} else {
				p.Warnings = append(p.Warnings, "cli.permission.ask_mode is ignored; only managed policy can set it")
			}
		default:
			return errAskMode
		}
	}
	if perm.BrokerBots != nil {
		var ids []string
		for _, id := range *perm.BrokerBots {
			id = strings.TrimSpace(id)
			if id == "" {
				return fmt.Errorf("cli.permission.broker_bots contains an empty id")
			}
			ids = append(ids, id)
		}
		p.BrokerBots = ids
	}
	if perm.HookPath != nil {
		v := strings.TrimSpace(*perm.HookPath)
		if v != "" && !filepath.IsAbs(v) {
			return fmt.Errorf("cli.permission.hook_path must be absolute")
		}
		p.HookPath = v
	}
	if perm.Risk != nil {
		var entries []permbroker.RiskEntry
		for _, r := range *perm.Risk {
			entries = append(entries, permbroker.RiskEntry{
				Tool: r.Tool, Argv: append([]string(nil), r.Argv...), Level: permbroker.Level(strings.TrimSpace(r.Level)),
			})
		}
		if err := permbroker.ValidateRisk(entries); err != nil {
			return err
		}
		p.BrokerRisks = entries
	}
	if perm.ApprovalTTL.Set {
		d, err := parseApprovalTTL(perm.ApprovalTTL.Value)
		if err != nil {
			return err
		}
		p.ApprovalTTL = d
	}
	if perm.Classifier != nil {
		if err := p.applyClassifier(perm.Classifier); err != nil {
			return err
		}
	}
	if perm.DecisionModel != nil {
		if err := p.applyDecisionModel(perm.DecisionModel, trusted); err != nil {
			return err
		}
	}
	if perm.AutoAllowReadonly != nil {
		p.AutoAllowReadonly = *perm.AutoAllowReadonly
	}
	if perm.AllowThrough != nil {
		if !trusted {
			return fmt.Errorf("%w: only managed policy can set it", errAllowCeiling)
		}
		ceilings, err := parseAllowThrough(perm.AllowThrough)
		if err != nil {
			return err
		}
		p.AllowCeilings = ceilings
	}
	return checkCeilingBots(p.BrokerBots, p.AllowCeilings)
}

func (p *Policy) applyClassifier(doc *classifierDoc) error {
	enabled := false
	if doc.Enabled != nil {
		enabled = *doc.Enabled
	}
	endpoint := ""
	if doc.Endpoint != nil {
		endpoint = strings.TrimSpace(*doc.Endpoint)
	}
	if err := permbroker.CheckClassifierEndpoint(endpoint, enabled); err != nil {
		return err
	}
	if doc.Model != nil {
		p.ClassifierModel = strings.TrimSpace(*doc.Model)
	}
	if doc.Timeout.Set {
		d, err := time.ParseDuration(strings.TrimSpace(doc.Timeout.Value))
		if err != nil || d <= 0 {
			return fmt.Errorf("cli.permission.classifier.timeout must be a positive duration")
		}
		p.ClassifierTimeout = d
	} else if enabled {
		p.ClassifierTimeout = 4 * time.Second
	}
	p.ClassifierEnabled = enabled
	p.ClassifierEndpoint = endpoint
	return nil
}

// applyDecisionModel merges one file's decision-model keys onto p.
// A key that is present replaces that key. A managed file that sets
// only model_may_allow does not clear a local endpoint. model_may_allow
// is stored only from managed policy. The endpoint check uses the
// merged values, so a non-loopback URL is still a startup error.
func (p *Policy) applyDecisionModel(doc *decisionModelDoc, trusted bool) error {
	if doc.Enabled != nil {
		p.DecisionEnabled = *doc.Enabled
	}
	if doc.Endpoint != nil {
		p.DecisionEndpoint = strings.TrimSpace(*doc.Endpoint)
	}
	if doc.Model != nil {
		p.DecisionModel = strings.TrimSpace(*doc.Model)
	}
	if doc.Timeout.Set {
		d, err := time.ParseDuration(strings.TrimSpace(doc.Timeout.Value))
		if err != nil || d <= 0 {
			return fmt.Errorf("cli.permission.decision_model.timeout must be a positive duration")
		}
		p.DecisionTimeout = d
	}
	if doc.MayAllow != nil {
		if trusted {
			p.DecisionMayAllow = *doc.MayAllow
		} else if *doc.MayAllow {
			p.Warnings = append(p.Warnings, "cli.permission.decision_model.model_may_allow is ignored; only managed policy can let the model allow")
		}
	}
	if doc.StaticAllowFirst != nil {
		// Managed-only, default false. A user or bot policy file cannot
		// turn this on and cannot clear a managed value.
		if trusted {
			p.DecisionStaticAllowFirst = *doc.StaticAllowFirst
		} else if *doc.StaticAllowFirst {
			p.Warnings = append(p.Warnings, "cli.permission.decision_model.static_allow_first is ignored; only managed policy can set it")
		}
	}
	if err := p.takeDecisionOptions(doc, trusted); err != nil {
		return err
	}
	if p.DecisionEnabled && p.DecisionTimeout <= 0 {
		p.DecisionTimeout = permbroker.DecisionDefaultTimeout
	}
	max := permbroker.DecisionMaxTimeout
	if trusted {
		max = permbroker.DecisionManagedMaxTimeout
	}
	p.DecisionTimeout = clampDecisionTimeout(p.DecisionTimeout, p.DecisionTimeoutCap, max)
	// A local-only file gets no cold-load wait. The default is filled
	// only when this call is the managed decision_model section.
	if trusted && p.DecisionLoadTimeout <= 0 {
		p.DecisionLoadTimeout = permbroker.DecisionDefaultLoadTimeout
	}
	return permbroker.CheckDecisionEndpoint(p.DecisionEndpoint, p.DecisionEnabled)
}

// clampDecisionTimeout stores the minimum of the configured timeout, the
// caller's max, and the managed cap when the cap is set. A cap above the
// max does not raise it. Zero stays zero so a disabled, unset timeout is
// not filled here. A huge value such as 1h is clamped, not rejected.
// Local policy passes DecisionMaxTimeout. Managed policy passes
// DecisionManagedMaxTimeout.
func clampDecisionTimeout(d, cap, max time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	if max <= 0 {
		max = permbroker.DecisionMaxTimeout
	}
	if d > max {
		d = max
	}
	if cap > 0 && d > cap {
		d = cap
	}
	return d
}

// takeDecisionOptions validates num_ctx, temperature, num_predict,
// keep_alive, timeout_cap, explain, and load_timeout. An invalid value
// is a startup error. A valid local value of a managed-only key is
// ignored. explain may be set from either file. Managed wins when set.
func (p *Policy) takeDecisionOptions(doc *decisionModelDoc, trusted bool) error {
	if doc.Explain != nil {
		on, ok := doc.Explain.(bool)
		if !ok {
			return fmt.Errorf("%w: explain must be true or false", permbroker.ErrDecisionConfig)
		}
		p.DecisionExplain = on
	}
	if doc.NumCtx != nil {
		n := *doc.NumCtx
		if n < 1 || n > permbroker.DecisionMaxNumCtx {
			return fmt.Errorf("%w: num_ctx must be from 1 to %d", permbroker.ErrDecisionConfig, permbroker.DecisionMaxNumCtx)
		}
		if trusted {
			p.DecisionNumCtx = n
			p.DecisionNumCtxSet = true
		} else {
			p.Warnings = append(p.Warnings, "cli.permission.decision_model.num_ctx is ignored; only managed policy can set it")
		}
	}
	if doc.Temperature.Set {
		t, err := strconv.ParseFloat(strings.TrimSpace(doc.Temperature.Value), 64)
		if err != nil || t != 0 {
			return fmt.Errorf("%w: temperature must be 0", permbroker.ErrDecisionConfig)
		}
		if trusted {
			p.DecisionTemperature = 0
			p.DecisionTemperatureSet = true
		} else {
			p.Warnings = append(p.Warnings, "cli.permission.decision_model.temperature is ignored; only managed policy can set it")
		}
	}
	if doc.NumPredict != nil {
		n := *doc.NumPredict
		maxPredict := permbroker.DecisionMaxPredict
		if p.DecisionExplain {
			maxPredict = permbroker.DecisionExplainMaxPredict
		}
		if n < 1 || n > maxPredict {
			return fmt.Errorf("%w: num_predict must be from 1 to %d", permbroker.ErrDecisionConfig, maxPredict)
		}
		if trusted {
			p.DecisionNumPredict = n
			p.DecisionNumPredictSet = true
		} else {
			p.Warnings = append(p.Warnings, "cli.permission.decision_model.num_predict is ignored; only managed policy can set it")
		}
	}
	if doc.KeepAlive.Set {
		v, err := parseKeepAlive(doc.KeepAlive.Value)
		if err != nil {
			return fmt.Errorf("%w: keep_alive %s", permbroker.ErrDecisionConfig, err.Error())
		}
		if trusted {
			p.DecisionKeepAlive = v
			p.DecisionKeepAliveSet = true
		} else {
			p.Warnings = append(p.Warnings, "cli.permission.decision_model.keep_alive is ignored; only managed policy can set it")
		}
	}
	if doc.TimeoutCap.Set {
		d, err := time.ParseDuration(strings.TrimSpace(doc.TimeoutCap.Value))
		if err != nil || d <= 0 {
			return fmt.Errorf("%w: timeout_cap must be a positive duration", permbroker.ErrDecisionConfig)
		}
		if trusted {
			p.DecisionTimeoutCap = d
		} else {
			p.Warnings = append(p.Warnings, "cli.permission.decision_model.timeout_cap is ignored; only managed policy can set it")
		}
	}
	if doc.LoadTimeout.Set {
		d, err := time.ParseDuration(strings.TrimSpace(doc.LoadTimeout.Value))
		if err != nil || d <= 0 {
			return fmt.Errorf("%w: load_timeout must be a positive duration", permbroker.ErrDecisionConfig)
		}
		if d > permbroker.DecisionMaxLoadTimeout {
			d = permbroker.DecisionMaxLoadTimeout
		}
		if trusted {
			p.DecisionLoadTimeout = d
		} else {
			p.Warnings = append(p.Warnings, "cli.permission.decision_model.load_timeout is ignored; only managed policy can set it")
		}
	}
	return nil
}

// EffectiveDecisionOptions is the request shape for an installed decider.
// Unset keys use the broker defaults. The result is already validated.
func (p Policy) EffectiveDecisionOptions() (permbroker.DecisionOptions, error) {
	o := permbroker.DefaultDecisionOptions()
	if p.DecisionNumCtxSet {
		o.NumCtx = p.DecisionNumCtx
	}
	if p.DecisionTemperatureSet {
		o.Temperature = p.DecisionTemperature
	}
	o.Explain = p.DecisionExplain
	if p.DecisionNumPredictSet {
		o.NumPredict = p.DecisionNumPredict
	} else if p.DecisionExplain {
		o.NumPredict = permbroker.DecisionExplainNumPredict
	}
	if p.DecisionKeepAliveSet && p.DecisionKeepAlive != nil {
		o.KeepAlive = p.DecisionKeepAlive
	}
	if err := o.Validate(); err != nil {
		return permbroker.DecisionOptions{}, err
	}
	return o, nil
}

// EffectiveApprovalTTL is the once-token lifetime. Unset or out of range
// uses the broker default. The bounds are 1m..24h.
func (p Policy) EffectiveApprovalTTL() time.Duration {
	if p.ApprovalTTL < time.Minute || p.ApprovalTTL > 24*time.Hour {
		return permbroker.DefaultApprovalTTL
	}
	return p.ApprovalTTL
}

func parseApprovalTTL(s string) (time.Duration, error) {
	d, err := parseTurnTimeout("cli.permission.approval_ttl", s)
	if err != nil {
		return 0, err
	}
	if d < time.Minute {
		return 0, fmt.Errorf("cli.permission.approval_ttl must be at least 1m")
	}
	return d, nil
}

// IsBypassMode reports an always-allow mode. Those modes are honored only
// when managed policy set them.
func IsBypassMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "always", "always-allow", "always_allow", "always-approve",
		"bypass", "bypasspermissions", "dontask", "dont-ask":
		return true
	default:
		return false
	}
}

// CLIPinFor returns the pin that applies to backend, if one was set.
func (p Policy) CLIPinFor(backend string) (Pin, bool) {
	backend = strings.ToLower(strings.TrimSpace(backend))
	for _, pin := range p.Pins {
		if pinMatches(pin, backend) {
			return pin, true
		}
	}
	return Pin{}, false
}

func pinMatches(pin Pin, backend string) bool {
	name := strings.ToLower(strings.TrimSpace(pin.Backend))
	if name == "" && pin.Path != "" {
		name = strings.ToLower(filepath.Base(pin.Path))
	}
	if name == backend {
		return true
	}
	// "claude" matches a binary named "claude-code" only when the backend was set.
	if pin.Backend != "" && strings.HasPrefix(name, backend) {
		return true
	}
	return false
}

func readPolicy(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) > maxPolicyBytes {
		return nil, fmt.Errorf("policy file is too large")
	}
	return b, nil
}

func decode(body []byte, path string) (document, error) {
	if err := ceilingKeySpelling(body, path); err != nil {
		return document{}, err
	}
	var doc document
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".json" {
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&doc); err != nil {
			return document{}, err
		}
		return doc, nil
	}
	if err := rejectTOML11Inline(body); err != nil {
		return document{}, err
	}
	dec := toml.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return document{}, err
	}
	return doc, nil
}

type document struct {
	Daemon   daemonDoc   `toml:"daemon" json:"daemon"`
	Backend  backendDoc  `toml:"backend" json:"backend"`
	Ollama   ollamaDoc   `toml:"ollama" json:"ollama"`
	CLI      cliDoc      `toml:"cli" json:"cli"`
	Timers   timersDoc   `toml:"timers" json:"timers"`
	Security securityDoc `toml:"security" json:"security"`
	Managed  managedDoc  `toml:"managed" json:"managed"`
	Tools    toolsDoc    `toml:"tools" json:"tools"`
	GitHub   *githubDoc  `toml:"github" json:"github"`
	Voice    voiceDoc    `toml:"voice" json:"voice"`
	Sandbox  *sandboxDoc `toml:"sandbox" json:"sandbox"`
}

// sandboxDoc is [sandbox]. Cache directories are not keys.
// Local policy can only narrow goproxy, gotoolchain, and goflags.
type sandboxDoc struct {
	GoProxy     *string `toml:"goproxy" json:"goproxy"`
	GoToolchain *string `toml:"gotoolchain" json:"gotoolchain"`
	GoFlags     *string `toml:"goflags" json:"goflags"`
	// Node is an optional absolute path to a node binary for the shell jail.
	Node *string `toml:"node" json:"node"`
}

type daemonDoc struct {
	Bind             *string   `toml:"bind" json:"bind"`
	TLSCert          *string   `toml:"tls_cert" json:"tls_cert"`
	TLSKey           *string   `toml:"tls_key" json:"tls_key"`
	TLSSelfSigned    *bool     `toml:"tls_self_signed" json:"tls_self_signed"`
	PermCallbackAddr *string   `toml:"perm_callback_addr" json:"perm_callback_addr"`
	AllowedHosts     *[]string `toml:"allowed_hosts" json:"allowed_hosts"`
	AllowInsecureLAN *bool     `toml:"allow_insecure_lan" json:"allow_insecure_lan"`
}

type backendDoc struct {
	Backend *string   `toml:"backend" json:"backend"`
	Allow   *[]string `toml:"allow" json:"allow"`
}

type ollamaDoc struct {
	Host                  *string                      `toml:"host" json:"host"`
	Model                 *string                      `toml:"model" json:"model"`
	Models                *[]string                    `toml:"models" json:"models"`
	RunTimeout            flexText                     `toml:"run_timeout" json:"run_timeout"`
	ModelTimeout          flexText                     `toml:"model_timeout" json:"model_timeout"`
	FirstOutputTimeout    flexText                     `toml:"first_output_timeout" json:"first_output_timeout"`
	StallTimeout          flexText                     `toml:"stall_timeout" json:"stall_timeout"`
	StallRetries          flexText                     `toml:"stall_retries" json:"stall_retries"`
	KeepAlive             flexText                     `toml:"keep_alive" json:"keep_alive"`
	MaxRunTimeout         flexText                     `toml:"max_run_timeout" json:"max_run_timeout"`
	MaxModelTimeout       flexText                     `toml:"max_model_timeout" json:"max_model_timeout"`
	MaxFirstOutputTimeout flexText                     `toml:"max_first_output_timeout" json:"max_first_output_timeout"`
	MaxStallTimeout       flexText                     `toml:"max_stall_timeout" json:"max_stall_timeout"`
	MaxStallRetries       flexText                     `toml:"max_stall_retries" json:"max_stall_retries"`
	ToolRounds            flexText                     `toml:"tool_rounds" json:"tool_rounds"`
	MaxToolRounds         flexText                     `toml:"max_tool_rounds" json:"max_tool_rounds"`
	Think                 *bool                        `toml:"think" json:"think"`
	NumCtx                *int                         `toml:"num_ctx" json:"num_ctx"`
	ModelOptions          map[string]ollamaModelOptDoc `toml:"model_options" json:"model_options"`
	ShellTimeout          flexText                     `toml:"shell_timeout" json:"shell_timeout"`
	MaxShellTimeout       flexText                     `toml:"max_shell_timeout" json:"max_shell_timeout"`
	JobLifetime           flexText                     `toml:"job_lifetime" json:"job_lifetime"`
	MaxJobLifetime        flexText                     `toml:"max_job_lifetime" json:"max_job_lifetime"`
	// Jobs is the background-shell flag. Nil means the file did not set it.
	Jobs *bool `toml:"jobs" json:"jobs"`
	// EventLoop is the interim-reply flag. Quiet and MaxWait are durations.
	EventLoop        *bool    `toml:"event_loop" json:"event_loop"`
	EventLoopQuiet   flexText `toml:"event_loop_quiet" json:"event_loop_quiet"`
	EventLoopMaxWait flexText `toml:"event_loop_max_wait" json:"event_loop_max_wait"`
}

type cliDoc struct {
	Idle           *int64      `toml:"idle_timeout_minutes" json:"idle_timeout_minutes"`
	Imminent       *int64      `toml:"imminent_timer_minutes" json:"imminent_timer_minutes"`
	TurnTimeout    flexText    `toml:"turn_timeout" json:"turn_timeout"`
	MaxTurnTimeout flexText    `toml:"max_turn_timeout" json:"max_turn_timeout"`
	PermissionMode *string     `toml:"permission_mode" json:"permission_mode"`
	Permission     *cliPermDoc `toml:"permission" json:"permission"`
	Pins           *[]Pin      `toml:"pins" json:"pins"`
	Isolation      *cliIsoDoc  `toml:"isolation" json:"isolation"`
	LGB            *cliLGBDoc  `toml:"lgb" json:"lgb"`
	// ServerTools lists non-function model tool types a net-granted bot may
	// keep. Empty strips them. Local policy can only narrow a managed list.
	ServerTools *[]string `toml:"server_tools" json:"server_tools"`
}

// cliLGBDoc is [cli.lgb]. Both keys are optional. Zero turns the check off.
type cliLGBDoc struct {
	MinTimerInterval    *string `toml:"min_timer_interval" json:"min_timer_interval"`
	MaxScheduledPerHour *int    `toml:"max_scheduled_per_hour" json:"max_scheduled_per_hour"`
}

type cliIsoDoc struct {
	Overrides         *string            `toml:"overrides" json:"overrides"`
	Home              *string            `toml:"home" json:"home"`
	ClaudeHome        *string            `toml:"claude_home" json:"claude_home"`
	ClaudeSandbox     *string            `toml:"claude_sandbox" json:"claude_sandbox"`
	LGB               *bool              `toml:"lgb" json:"lgb"`
	LGBManageBots     *bool              `toml:"lgb_manage_bots" json:"lgb_manage_bots"`
	Env               *map[string]string `toml:"env" json:"env"`
	NetPorts          *[]int             `toml:"net_ports" json:"net_ports"`
	TrustSystemConfig *bool              `toml:"trust_system_config" json:"trust_system_config"`
}

type cliPermDoc struct {
	Mode               *string           `toml:"mode" json:"mode"`
	Allow              *[]string         `toml:"allow" json:"allow"`
	Deny               *[]string         `toml:"deny" json:"deny"`
	Ask                *[]string         `toml:"ask" json:"ask"`
	UIPrompts          *bool             `toml:"ui_prompts" json:"ui_prompts"`
	PromptTimeout      flexText          `toml:"prompt_timeout" json:"prompt_timeout"`
	MaxPromptTimeout   flexText          `toml:"max_prompt_timeout" json:"max_prompt_timeout"`
	AllowSessionGrants *bool             `toml:"allow_session_grants" json:"allow_session_grants"`
	ClaudeTransport    *string           `toml:"claude_transport" json:"claude_transport"`
	Broker             *string           `toml:"broker" json:"broker"`
	AskMode            *string           `toml:"ask_mode" json:"ask_mode"`
	BrokerBots         *[]string         `toml:"broker_bots" json:"broker_bots"`
	HookPath           *string           `toml:"hook_path" json:"hook_path"`
	Risk               *[]riskDoc        `toml:"risk" json:"risk"`
	ApprovalTTL        flexText          `toml:"approval_ttl" json:"approval_ttl"`
	AutoAllowReadonly  *bool             `toml:"auto_allow_readonly" json:"auto_allow_readonly"`
	Classifier         *classifierDoc    `toml:"classifier" json:"classifier"`
	DecisionModel      *decisionModelDoc `toml:"decision_model" json:"decision_model"`
	// AllowThrough is dangerouslyAllowAllPermissionRequestsUpThrough.
	// any keeps a non-map value reachable so load can reject it.
	// A map[string]string would fail the whole file at decode time.
	AllowThrough any `toml:"dangerouslyAllowAllPermissionRequestsUpThrough" json:"dangerouslyAllowAllPermissionRequestsUpThrough"`
}

type classifierDoc struct {
	Enabled  *bool    `toml:"enabled" json:"enabled"`
	Endpoint *string  `toml:"endpoint" json:"endpoint"`
	Model    *string  `toml:"model" json:"model"`
	Timeout  flexText `toml:"timeout" json:"timeout"`
}

type decisionModelDoc struct {
	Enabled          *bool    `toml:"enabled" json:"enabled"`
	Endpoint         *string  `toml:"endpoint" json:"endpoint"`
	Model            *string  `toml:"model" json:"model"`
	Timeout          flexText `toml:"timeout" json:"timeout"`
	MayAllow         *bool    `toml:"model_may_allow" json:"model_may_allow"`
	StaticAllowFirst *bool    `toml:"static_allow_first" json:"static_allow_first"`
	NumCtx           *int     `toml:"num_ctx" json:"num_ctx"`
	Temperature      flexText `toml:"temperature" json:"temperature"`
	NumPredict       *int     `toml:"num_predict" json:"num_predict"`
	KeepAlive        flexText `toml:"keep_alive" json:"keep_alive"`
	TimeoutCap       flexText `toml:"timeout_cap" json:"timeout_cap"`
	// Explain is any so a non-bool is a config error, not a decode error.
	Explain     any      `toml:"explain" json:"explain"`
	LoadTimeout flexText `toml:"load_timeout" json:"load_timeout"`
}

type riskDoc struct {
	Tool  string   `toml:"tool" json:"tool"`
	Argv  []string `toml:"argv" json:"argv"`
	Level string   `toml:"level" json:"level"`
}

type timersDoc struct {
	Enabled *bool `toml:"enabled" json:"enabled"`
}

type securityDoc struct {
	FailClosed  *bool     `toml:"fail_closed" json:"fail_closed"`
	Conflict    *string   `toml:"conflict_policy" json:"conflict_policy"`
	DLPPatterns *[]string `toml:"dlp_patterns" json:"dlp_patterns"`
	DLPFile     *string   `toml:"dlp_file" json:"dlp_file"`
	DLPCommand  *string   `toml:"dlp_command" json:"dlp_command"`
	AuditLog    *string   `toml:"audit_log" json:"audit_log"`
}

type managedDoc struct {
	Path                    *string `toml:"managed_path" json:"managed_path"`
	MaxVoiceAudioSeconds    *int    `toml:"max_voice_audio_seconds" json:"max_voice_audio_seconds"`
	MaxVoiceBodyBytes       *int64  `toml:"max_voice_body_bytes" json:"max_voice_body_bytes"`
	MaxVoiceRequestsPerHour *int    `toml:"max_voice_requests_per_hour" json:"max_voice_requests_per_hour"`
}

// flexText accepts a TOML/JSON string or number for turn_timeout.
type flexText struct {
	Set   bool
	Value string
}

func (f *flexText) UnmarshalText(b []byte) error {
	f.Set = true
	s := strings.TrimSpace(string(b))
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		u, err := strconv.Unquote(s)
		if err != nil {
			// TOML single quotes are literal. Strip them.
			if s[0] == '\'' {
				f.Value = s[1 : len(s)-1]
				return nil
			}
			return err
		}
		f.Value = u
		return nil
	}
	f.Value = s
	return nil
}

func (f *flexText) UnmarshalJSON(b []byte) error {
	f.Set = true
	if string(b) == "null" {
		f.Value = ""
		return nil
	}
	if len(b) > 0 && b[0] == '"' {
		return json.Unmarshal(b, &f.Value)
	}
	var n json.Number
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&n); err != nil {
		return fmt.Errorf("must be a duration or a number of seconds")
	}
	f.Value = n.String()
	return nil
}

func (p *Policy) apply(doc document, trusted bool) error {
	if doc.Daemon.Bind != nil {
		v := strings.TrimSpace(*doc.Daemon.Bind)
		if v == "" {
			return fmt.Errorf("daemon.bind is empty")
		}
		p.Bind = v
		p.HasBind = true
	}
	if doc.Backend.Backend != nil {
		b := strings.ToLower(strings.TrimSpace(*doc.Backend.Backend))
		switch b {
		case "ollama", "claude", "grok":
			p.Backend = b
		default:
			return fmt.Errorf("backend must be ollama, claude, or grok")
		}
	}
	if doc.Backend.Allow != nil {
		allow, err := normBackends(*doc.Backend.Allow)
		if err != nil {
			return err
		}
		p.Allow = allow
	}
	if doc.Ollama.Host != nil {
		v := strings.TrimSpace(*doc.Ollama.Host)
		if v == "" || !strings.Contains(v, "://") {
			return fmt.Errorf("ollama.host must be an absolute URL")
		}
		p.OllamaHost = v
		p.HasOllamaHost = true
	}
	if doc.Ollama.Model != nil {
		v := strings.TrimSpace(*doc.Ollama.Model)
		if v == "" {
			return fmt.Errorf("ollama.model is empty")
		}
		p.OllamaModel = v
		p.HasOllamaModel = true
	}
	if doc.Ollama.Models != nil {
		var models []string
		for _, m := range *doc.Ollama.Models {
			m = strings.TrimSpace(m)
			if m == "" {
				return fmt.Errorf("ollama.models contains an empty name")
			}
			models = append(models, m)
		}
		p.OllamaModels = models
	}
	if doc.CLI.Idle != nil {
		if *doc.CLI.Idle <= 0 {
			return fmt.Errorf("idle_timeout_minutes must be positive")
		}
		p.Idle = time.Duration(*doc.CLI.Idle) * time.Minute
	}
	if doc.CLI.Imminent != nil {
		if *doc.CLI.Imminent < 0 {
			return fmt.Errorf("imminent_timer_minutes must not be negative")
		}
		p.Imminent = time.Duration(*doc.CLI.Imminent) * time.Minute
	}
	if doc.CLI.TurnTimeout.Set {
		d, err := parseTurnTimeout("cli.turn_timeout", doc.CLI.TurnTimeout.Value)
		if err != nil {
			return err
		}
		p.TurnTimeout = d
		p.recordTimeout("cli.turn_timeout", d, trusted)
	}
	timeouts := []struct {
		key     string
		f       flexText
		dst     *time.Duration
		managed bool
	}{
		{"ollama.run_timeout", doc.Ollama.RunTimeout, &p.OllamaRunTimeout, false},
		{"ollama.model_timeout", doc.Ollama.ModelTimeout, &p.OllamaModelTimeout, false},
		{"ollama.first_output_timeout", doc.Ollama.FirstOutputTimeout, &p.OllamaFirstOutputTimeout, false},
		{"ollama.stall_timeout", doc.Ollama.StallTimeout, &p.OllamaStallTimeout, false},
		{"ollama.max_run_timeout", doc.Ollama.MaxRunTimeout, &p.MaxOllamaRunTimeout, true},
		{"ollama.max_model_timeout", doc.Ollama.MaxModelTimeout, &p.MaxOllamaModelTimeout, true},
		{"ollama.max_first_output_timeout", doc.Ollama.MaxFirstOutputTimeout, &p.MaxOllamaFirstOutputTimeout, true},
		{"ollama.max_stall_timeout", doc.Ollama.MaxStallTimeout, &p.MaxOllamaStallTimeout, true},
		{"cli.max_turn_timeout", doc.CLI.MaxTurnTimeout, &p.MaxTurnTimeout, true},
		{"ollama.shell_timeout", doc.Ollama.ShellTimeout, &p.OllamaShellTimeout, false},
		{"ollama.max_shell_timeout", doc.Ollama.MaxShellTimeout, &p.MaxOllamaShellTimeout, true},
		{"ollama.job_lifetime", doc.Ollama.JobLifetime, &p.OllamaJobLifetime, false},
		{"ollama.max_job_lifetime", doc.Ollama.MaxJobLifetime, &p.MaxOllamaJobLifetime, true},
	}
	if doc.CLI.Permission != nil {
		timeouts = append(timeouts, struct {
			key     string
			f       flexText
			dst     *time.Duration
			managed bool
		}{"cli.permission.max_prompt_timeout", doc.CLI.Permission.MaxPromptTimeout, &p.MaxPromptTimeout, true})
	}
	for _, t := range timeouts {
		if !t.f.Set {
			continue
		}
		var d time.Duration
		var err error
		if t.key == "ollama.shell_timeout" || t.key == "ollama.max_shell_timeout" || t.key == "ollama.job_lifetime" || t.key == "ollama.max_job_lifetime" {
			d, err = parseShellTimeout(t.key, t.f.Value)
		} else {
			d, err = parseTurnTimeout(t.key, t.f.Value)
		}
		if err != nil {
			return err
		}
		if t.managed && !trusted {
			p.Warnings = append(p.Warnings, t.key+" is ignored; only managed policy can set a timeout ceiling")
			continue
		}
		*t.dst = d
		if !t.managed {
			p.recordTimeout(t.key, d, trusted)
		}
	}
	if doc.Ollama.StallRetries.Set {
		n, err := parseStallRetries(doc.Ollama.StallRetries.Value)
		if err != nil {
			return fmt.Errorf("ollama.stall_retries: %w", err)
		}
		p.OllamaStallRetries = n
		p.OllamaStallRetriesSet = true
		p.recordRetries(n, trusted)
	}
	if doc.Ollama.MaxStallRetries.Set {
		n, err := parseStallRetries(doc.Ollama.MaxStallRetries.Value)
		if err != nil {
			return fmt.Errorf("ollama.max_stall_retries: %w", err)
		}
		if !trusted {
			p.Warnings = append(p.Warnings, "ollama.max_stall_retries is ignored; only managed policy can set a timeout ceiling")
		} else {
			p.MaxOllamaStallRetries = n
			p.MaxOllamaStallRetriesSet = true
		}
	}
	if doc.Ollama.ToolRounds.Set {
		n, err := parseToolRounds("ollama.tool_rounds", doc.Ollama.ToolRounds.Value)
		if err != nil {
			return err
		}
		p.OllamaToolRounds = n
		p.recordToolRounds(n, trusted)
	}
	if doc.Ollama.MaxToolRounds.Set {
		n, err := parseToolRounds("ollama.max_tool_rounds", doc.Ollama.MaxToolRounds.Value)
		if err != nil {
			return err
		}
		if !trusted {
			p.Warnings = append(p.Warnings, "ollama.max_tool_rounds is ignored; only managed policy can set a timeout ceiling")
		} else {
			p.MaxOllamaToolRounds = n
		}
	}
	if err := p.applyOllamaOptions(doc.Ollama, trusted); err != nil {
		return err
	}
	if doc.Ollama.KeepAlive.Set {
		v, err := parseKeepAlive(doc.Ollama.KeepAlive.Value)
		if err != nil {
			return fmt.Errorf("ollama.keep_alive: %w", err)
		}
		p.OllamaKeepAlive = v
		p.OllamaKeepAliveSet = true
	}
	if doc.Ollama.EventLoop != nil {
		p.EventLoop = *doc.Ollama.EventLoop
	}
	if doc.Ollama.Jobs != nil {
		p.OllamaJobs = *doc.Ollama.Jobs
	}
	if doc.Ollama.EventLoopQuiet.Set {
		d, err := parseEventLoopDuration("ollama.event_loop_quiet", doc.Ollama.EventLoopQuiet.Value)
		if err != nil {
			return err
		}
		p.EventLoopQuiet = d
		p.eventQuietSet = true
	}
	if doc.Ollama.EventLoopMaxWait.Set {
		d, err := parseEventLoopDuration("ollama.event_loop_max_wait", doc.Ollama.EventLoopMaxWait.Value)
		if err != nil {
			return err
		}
		p.EventLoopMaxWait = d
		p.eventMaxSet = true
	}
	if err := p.checkEventLoopWindows(); err != nil {
		return err
	}
	if doc.CLI.PermissionMode != nil {
		p.setMode(*doc.CLI.PermissionMode, trusted)
	}
	if perm := doc.CLI.Permission; perm != nil {
		if perm.Mode != nil {
			p.setMode(*perm.Mode, trusted)
		}
		if perm.Allow != nil {
			rules, err := normRules(*perm.Allow)
			if err != nil {
				return err
			}
			p.ToolAllow = rules
		}
		if perm.Deny != nil {
			rules, err := normRules(*perm.Deny)
			if err != nil {
				return err
			}
			p.ToolDeny = rules
		}
		if perm.Ask != nil {
			rules, err := normRules(*perm.Ask)
			if err != nil {
				return err
			}
			p.ToolAsk = rules
		}
		if perm.UIPrompts != nil {
			p.UIPrompts = *perm.UIPrompts
		}
		if perm.PromptTimeout.Set {
			d, err := parseTurnTimeout("cli.permission.prompt_timeout", perm.PromptTimeout.Value)
			if err != nil {
				return err
			}
			p.PromptTimeout = d
			p.recordTimeout("cli.permission.prompt_timeout", d, trusted)
		}
		if perm.AllowSessionGrants != nil {
			if trusted {
				p.AllowSessionGrants = *perm.AllowSessionGrants
			} else if *perm.AllowSessionGrants {
				p.Warnings = append(p.Warnings, "allow_session_grants is ignored; only managed policy can enable session grants")
			}
		}
		if perm.ClaudeTransport != nil {
			v, err := NormClaudeTransport(*perm.ClaudeTransport)
			if err != nil {
				return err
			}
			p.ClaudeTransport = v
		}
		if err := p.applyBroker(perm, trusted); err != nil {
			return err
		}
	}
	if iso := doc.CLI.Isolation; iso != nil {
		if err := p.applyIsolation(iso, trusted); err != nil {
			return err
		}
	}
	if err := p.applyLGB(doc.CLI.LGB); err != nil {
		return err
	}
	if doc.CLI.Pins != nil {
		pins, err := normPins(*doc.CLI.Pins)
		if err != nil {
			return err
		}
		p.Pins = pins
	}
	if doc.CLI.ServerTools != nil {
		names, err := normServerTools(*doc.CLI.ServerTools)
		if err != nil {
			return err
		}
		if trusted {
			p.serverToolsManaged = names
			p.serverToolsManagedSet = true
		} else {
			p.serverToolsLocal = names
			p.serverToolsLocalSet = true
		}
	}
	if doc.Timers.Enabled != nil {
		p.TimersEnabled = *doc.Timers.Enabled
	}
	if doc.Security.FailClosed != nil {
		p.SandboxFailClosed = *doc.Security.FailClosed
	}
	if doc.Security.Conflict != nil {
		v := strings.ToLower(strings.TrimSpace(*doc.Security.Conflict))
		switch v {
		case "refuse", "log":
			p.ConflictPolicy = v
		default:
			return fmt.Errorf("conflict_policy must be refuse or log")
		}
	}
	if doc.Security.DLPPatterns != nil {
		for _, pat := range *doc.Security.DLPPatterns {
			if strings.TrimSpace(pat) == "" {
				return fmt.Errorf("dlp_patterns contains an empty pattern")
			}
		}
		p.DLPPatterns = append([]string(nil), (*doc.Security.DLPPatterns)...)
	}
	if doc.Security.DLPFile != nil {
		v := strings.TrimSpace(*doc.Security.DLPFile)
		if v != "" && !filepath.IsAbs(v) {
			return fmt.Errorf("dlp_file must be an absolute path")
		}
		p.DLPFile = v
	}
	if doc.Security.DLPCommand != nil {
		v := strings.TrimSpace(*doc.Security.DLPCommand)
		if v != "" && !filepath.IsAbs(v) {
			return fmt.Errorf("dlp_command must be an absolute path")
		}
		p.DLPCommand = v
	}
	if doc.Security.AuditLog != nil {
		v := strings.TrimSpace(*doc.Security.AuditLog)
		switch v {
		case "", "stderr", "syslog":
		default:
			if !filepath.IsAbs(v) {
				return fmt.Errorf("audit_log must be stderr, syslog, or an absolute path")
			}
		}
		p.AuditLog = v
	}
	if err := p.applyCLITools(doc.Tools, trusted); err != nil {
		return err
	}
	p.takeGitHub(doc.GitHub, trusted)
	if err := p.applyDaemonExtra(doc.Daemon, trusted); err != nil {
		return err
	}
	if err := p.applyVoice(doc.Voice, trusted); err != nil {
		return err
	}
	if err := p.applyVoiceCeilings(doc.Managed, trusted); err != nil {
		return err
	}
	if err := p.applySandbox(doc.Sandbox, trusted); err != nil {
		return err
	}
	if doc.Managed.Path != nil {
		v := strings.TrimSpace(*doc.Managed.Path)
		if v != "" && !filepath.IsAbs(v) {
			return fmt.Errorf("managed_path must be an absolute path")
		}
		p.ManagedPath = v
	}
	p.DaemonJail = !p.UsesCLI()
	return nil
}

// markManaged records which identity fields the managed document set.
// apply clears the flags when a value is copied; the caller sets them after.
func (p *Policy) setMode(mode string, trusted bool) {
	mode = strings.TrimSpace(mode)
	if mode == "" {
		p.PermissionMode = ""
		if trusted {
			p.ManagedBypass = false
		}
		return
	}
	if IsBypassMode(mode) {
		if !trusted {
			p.Warnings = append(p.Warnings, fmt.Sprintf("permission mode %q is ignored; only managed policy can set an always-allow mode", mode))
			return
		}
		p.PermissionMode = mode
		p.ManagedBypass = true
		return
	}
	p.PermissionMode = mode
	p.ManagedBypass = false
}

func (p *Policy) markManaged(doc document) {
	if doc.Daemon.Bind != nil {
		p.managedBind = true
	}
	if doc.Ollama.Host != nil {
		p.managedHost = true
	}
	if doc.Ollama.Model != nil {
		p.managedModel = true
	}
}

func normBackends(in []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, b := range in {
		b = strings.ToLower(strings.TrimSpace(b))
		switch b {
		case "ollama", "claude", "grok":
		default:
			return nil, fmt.Errorf("backend allow-list has %q", b)
		}
		if seen[b] {
			continue
		}
		seen[b] = true
		out = append(out, b)
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}

// CanonicalRule collapses runs of whitespace and trims a permission pattern.
// "Bash(cat  *)" is the same rule as "Bash(cat *)". A newline or a NUL is
// rejected rather than folded into the pattern. The result is what is stored,
// compared, and matched.
func CanonicalRule(s string) (string, error) {
	if strings.ContainsAny(s, "\r\n\x00") {
		return "", fmt.Errorf("permission rule contains a newline")
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("permission rule is empty")
	}
	s = strings.Join(strings.Fields(s), " ")
	s = strings.ReplaceAll(s, "( ", "(")
	s = strings.ReplaceAll(s, " )", ")")
	if s == "" {
		return "", fmt.Errorf("permission rule is empty")
	}
	return s, nil
}

func normRules(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	for _, rule := range in {
		rule, err := CanonicalRule(rule)
		if err != nil {
			return nil, err
		}
		out = append(out, rule)
	}
	return out, nil
}

func normPins(in []Pin) ([]Pin, error) {
	var out []Pin
	for _, pin := range in {
		pin.Backend = strings.ToLower(strings.TrimSpace(pin.Backend))
		pin.Path = strings.TrimSpace(pin.Path)
		pin.SHA256 = strings.ToLower(strings.TrimSpace(pin.SHA256))
		pin.Version = strings.TrimSpace(pin.Version)
		if pin.Backend != "" {
			switch pin.Backend {
			case "claude", "grok", "ollama":
			default:
				return nil, fmt.Errorf("cli pin backend %q is unknown", pin.Backend)
			}
		}
		if pin.Path != "" && !filepath.IsAbs(pin.Path) {
			return nil, fmt.Errorf("cli pin path must be absolute")
		}
		if pin.SHA256 != "" && !hex64(pin.SHA256) {
			return nil, fmt.Errorf("cli pin sha256 must be 64 hex characters")
		}
		if pin.Path == "" && pin.SHA256 == "" && pin.Version == "" {
			return nil, fmt.Errorf("cli pin is empty")
		}
		out = append(out, pin)
	}
	return out, nil
}

func hex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f':
		default:
			return false
		}
	}
	return true
}

func parseToolRounds(key, s string) (int, error) {
	s = strings.TrimSpace(s)
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || strconv.FormatInt(n, 10) != s {
		return 0, fmt.Errorf("%s must be an integer from %d to %d", key, minToolRounds, maxToolRounds)
	}
	if n < int64(minToolRounds) || n > int64(maxToolRounds) {
		return 0, fmt.Errorf("%s must be an integer from %d to %d", key, minToolRounds, maxToolRounds)
	}
	return int(n), nil
}

func parseShellTimeout(key, s string) (time.Duration, error) {
	d, err := parseTurnTimeout(key, s)
	if err != nil {
		return 0, err
	}
	if d > 0 && d < minShellTimeout {
		return 0, fmt.Errorf("%s must be at least 1s", key)
	}
	if d >= minShellTimeout && d%time.Second != 0 {
		return 0, fmt.Errorf("%s must be a whole number of seconds, at least 1s", key)
	}
	return d, nil
}

func parseStallRetries(s string) (int, error) {
	s = strings.TrimSpace(s)
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || strconv.FormatInt(n, 10) != s {
		return 0, fmt.Errorf("must be an integer from 0 to %d", maxStallRetries)
	}
	if n < 0 || n > maxStallRetries {
		return 0, fmt.Errorf("must be an integer from 0 to %d", maxStallRetries)
	}
	return int(n), nil
}

// parseKeepAlive accepts the forms Ollama accepts: a Go duration, an integer
// number of seconds, or -1. Durations stay strings. Integers stay integers.
func parseKeepAlive(s string) (any, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("must be -1, a number of seconds, or a Go duration")
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && strconv.FormatInt(n, 10) == s {
		if n < -1 {
			return nil, fmt.Errorf("must be -1, a number of seconds, or a Go duration")
		}
		return n, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return nil, fmt.Errorf("must be -1, a number of seconds, or a Go duration")
	}
	return s, nil
}

// parseEventLoopDuration accepts the same forms as the other Ollama
// durations. Empty and non-positive values are rejected: the quiet window
// has to be a real wait, and the max wait is checked against it.
func parseEventLoopDuration(key, s string) (time.Duration, error) {
	d, err := parseTurnTimeout(key, s)
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s must be positive", key)
	}
	return d, nil
}

// checkEventLoopWindows rejects a max wait shorter than the quiet window.
// Unset keys use their defaults, so a file that sets only one side is
// still checked against the other side's default.
func (p *Policy) checkEventLoopWindows() error {
	if p == nil || (!p.eventQuietSet && !p.eventMaxSet) {
		return nil
	}
	q := p.EffectiveEventLoopQuiet()
	m := p.EffectiveEventLoopMaxWait()
	if m < q {
		return fmt.Errorf("ollama.event_loop_max_wait must be >= ollama.event_loop_quiet")
	}
	return nil
}

func parseTurnTimeout(key, s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	if n, err := strconv.Atoi(s); err == nil {
		if n <= 0 {
			return 0, fmt.Errorf("%s must be positive", key)
		}
		d := time.Duration(n) * time.Second
		if d > 24*time.Hour {
			return 0, fmt.Errorf("%s exceeds 24h", key)
		}
		return d, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%s must be seconds or a Go duration", key)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s must be positive", key)
	}
	if d > 24*time.Hour {
		return 0, fmt.Errorf("%s exceeds 24h", key)
	}
	return d, nil
}

// recordTimeout remembers which file set a non-ceiling timeout.
func (p *Policy) recordTimeout(key string, d time.Duration, trusted bool) {
	if trusted {
		switch key {
		case "ollama.run_timeout":
			p.managedRunSet = true
		case "ollama.model_timeout":
			p.managedModelSet = true
		case "ollama.first_output_timeout":
			p.managedFirstSet = true
		case "ollama.stall_timeout":
			p.managedStallSet = true
		case "cli.turn_timeout":
			p.managedTurnSet = true
		case "cli.permission.prompt_timeout":
			p.managedPromptSet = true
		case "ollama.shell_timeout":
			p.managedShellSet = true
		case "ollama.job_lifetime":
			p.managedJobSet = true
		}
		return
	}
	switch key {
	case "ollama.run_timeout":
		p.localRun, p.localRunSet = d, true
	case "ollama.model_timeout":
		p.localModel, p.localModelSet = d, true
	case "ollama.first_output_timeout":
		p.localFirst, p.localFirstSet = d, true
	case "ollama.stall_timeout":
		p.localStall, p.localStallSet = d, true
	case "cli.turn_timeout":
		p.localTurn, p.localTurnSet = d, true
	case "cli.permission.prompt_timeout":
		p.localPrompt, p.localPromptSet = d, true
	case "ollama.shell_timeout":
		p.localShell, p.localShellSet = d, true
	case "ollama.job_lifetime":
		p.localJob, p.localJobSet = d, true
	}
}

func (p *Policy) recordRetries(n int, trusted bool) {
	if trusted {
		p.managedRetriesSet = true
		return
	}
	p.localRetries = n
	p.localRetriesSet = true
}

func (p *Policy) recordToolRounds(n int, trusted bool) {
	if trusted {
		p.managedToolRoundsSet = true
		return
	}
	p.localToolRounds = n
	p.localToolRoundsSet = true
}

// warnClampedCeilings warns when a value set in policy.toml is above a
// managed max_* ceiling. A value managed policy replaced is not warned.
// A clamped built-in default is not warned: only an explicit local value is.
func (p *Policy) warnClampedCeilings() {
	type item struct {
		localSet, managedSet bool
		v, ceiling           time.Duration
		key, maxKey          string
	}
	items := []item{
		{p.localRunSet, p.managedRunSet, p.localRun, p.MaxOllamaRunTimeout, "ollama.run_timeout", "max_run_timeout"},
		{p.localModelSet, p.managedModelSet, p.localModel, p.MaxOllamaModelTimeout, "ollama.model_timeout", "max_model_timeout"},
		{p.localFirstSet, p.managedFirstSet, p.localFirst, p.MaxOllamaFirstOutputTimeout, "ollama.first_output_timeout", "max_first_output_timeout"},
		{p.localStallSet, p.managedStallSet, p.localStall, p.MaxOllamaStallTimeout, "ollama.stall_timeout", "max_stall_timeout"},
		{p.localTurnSet, p.managedTurnSet, p.localTurn, p.MaxTurnTimeout, "cli.turn_timeout", "max_turn_timeout"},
		{p.localPromptSet, p.managedPromptSet, p.localPrompt, p.MaxPromptTimeout, "cli.permission.prompt_timeout", "max_prompt_timeout"},
		{p.localShellSet, p.managedShellSet, p.localShell, p.MaxOllamaShellTimeout, "ollama.shell_timeout", "max_shell_timeout"},
		{p.localJobSet, p.managedJobSet, p.localJob, p.MaxOllamaJobLifetime, "ollama.job_lifetime", "max_job_lifetime"},
	}
	for _, it := range items {
		if !it.localSet || it.managedSet || it.ceiling <= 0 || it.v <= it.ceiling {
			continue
		}
		p.Warnings = append(p.Warnings, fmt.Sprintf("%s %s lowered to managed %s %s", it.key, shortDuration(it.v), it.maxKey, shortDuration(it.ceiling)))
	}
	if p.localRetriesSet && !p.managedRetriesSet && p.MaxOllamaStallRetriesSet && p.localRetries > p.MaxOllamaStallRetries {
		p.Warnings = append(p.Warnings, fmt.Sprintf("ollama.stall_retries %d lowered to managed max_stall_retries %d", p.localRetries, p.MaxOllamaStallRetries))
	}
	if p.localToolRoundsSet && !p.managedToolRoundsSet && p.MaxOllamaToolRounds > 0 && p.localToolRounds > p.MaxOllamaToolRounds {
		p.Warnings = append(p.Warnings, fmt.Sprintf("ollama.tool_rounds %d lowered to managed max_tool_rounds %d", p.localToolRounds, p.MaxOllamaToolRounds))
	}
	p.NoteShellSignalWarning()
	p.warnVoiceCeilings()
}

// shortDuration is the warning form: 5m, 1h30m, 45s.
func shortDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	if d == 0 {
		return "0s"
	}
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	d = d.Truncate(time.Second)
	h := d / time.Hour
	d -= h * time.Hour
	m := d / time.Minute
	d -= m * time.Minute
	s := d / time.Second
	var b strings.Builder
	if h > 0 {
		fmt.Fprintf(&b, "%dh", h)
	}
	if m > 0 {
		fmt.Fprintf(&b, "%dm", m)
	}
	if s > 0 {
		fmt.Fprintf(&b, "%ds", s)
	}
	if b.Len() == 0 {
		return "0s"
	}
	return b.String()
}
