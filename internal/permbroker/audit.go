package permbroker

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// AuditRow is one daemon decision. The hook does not write this file.
// Argv and Input are redacted before they are stored.
type AuditRow struct {
	Time      time.Time `json:"time"`
	BotID     string    `json:"bot_id"`
	SessionID string    `json:"session_id"`
	RunID     string    `json:"run_id"`
	TaskID    string    `json:"task_id"`
	Tool      string    `json:"tool"`
	Argv      []string  `json:"argv,omitempty"`
	Input     string    `json:"input,omitempty"`
	InputHash string    `json:"input_hash"`
	Cwd       string    `json:"cwd"`
	Decision  string    `json:"decision"`
	Scope     string    `json:"scope,omitempty"`
	PendingID string    `json:"pending_id,omitempty"`
	Actor     string    `json:"actor"`
	RuleID    string    `json:"rule_id,omitempty"`
	Level     Level     `json:"level"`
	// Source and Ceiling are set on a ceiling auto-approval.
	// Source is dangerously_allow_all_up_through. Level is the final
	// effective level. Ceiling is the bot's configured cap.
	Source  string `json:"source,omitempty"`
	Ceiling Level  `json:"ceiling,omitempty"`
	// Severity is set on a hard deny. The word is critical.
	Severity       string `json:"severity,omitempty"`
	TableVersion   string `json:"table_version"`
	RulesetVersion int    `json:"ruleset_version"`
	Classifier     string `json:"classifier"`
	PeerUID        int    `json:"peer_uid,omitempty"`
	PeerPID        int    `json:"peer_pid,omitempty"`
	// Parts is one guard result per split piece. ModelDecision is the
	// raw model verdict, or the closed reason, when a call happened.
	// PromptHash and LatencyMS are that same call. Empty values stay
	// off the row so older rows keep their hash shape.
	Parts         []AuditPart `json:"parts,omitempty"`
	ModelDecision string      `json:"model_decision,omitempty"`
	// ModelDowngrade is set when a model deny was turned into an ask.
	// ModelDecision stays the raw verdict.
	ModelDowngrade string `json:"model_downgrade,omitempty"`
	PromptHash     string `json:"prompt_hash,omitempty"`
	LatencyMS      *int64 `json:"latency_ms,omitempty"`
	// ModelReason is the optional explain string. It is untrusted,
	// redacted, and not a verdict. FilesRead records files a need_info
	// round actually read. Content is not stored.
	ModelReason string      `json:"model_reason_untrusted,omitempty"`
	FilesRead   []AuditFile `json:"files_read,omitempty"`
	PrevHash    string      `json:"prev_hash"`
	Hash        string      `json:"hash"`
}

// AuditFile is one file read for need_info. Path is redacted.
// SHA256 is the hex digest of the bytes. Bytes is the length.
type AuditFile struct {
	Path   string `json:"path,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Bytes  int    `json:"bytes,omitempty"`
}

// AuditPart is one piece of a split command and the guard that ran on it.
type AuditPart struct {
	Argv  []string `json:"argv,omitempty"`
	Raw   string   `json:"raw,omitempty"`
	Guard string   `json:"guard,omitempty"`
}

func copyAuditParts(parts []AuditPart) []AuditPart {
	if len(parts) == 0 {
		return nil
	}
	out := make([]AuditPart, len(parts))
	for i, p := range parts {
		raw := ""
		if p.Raw != "" {
			raw = clip(Redact(p.Raw), 200)
		}
		out[i] = AuditPart{Argv: redactArgv(p.Argv), Raw: raw, Guard: p.Guard}
	}
	return out
}

func copyAuditFiles(files []AuditFile) []AuditFile {
	if len(files) == 0 {
		return nil
	}
	out := make([]AuditFile, len(files))
	copy(out, files)
	return out
}

func copyLatency(ms *int64) *int64 {
	if ms == nil {
		return nil
	}
	v := *ms
	return &v
}

// Auditor receives a copy of each row after it is appended. The daemon
// uses it to mirror a short record into the shared audit log.
type Auditor interface {
	Record(AuditRow)
}

type fileAudit struct {
	mu   sync.Mutex
	f    *os.File
	prev string
}

func openAudit(path string) (*fileAudit, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	prev, err := lastAuditHash(path)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &fileAudit{f: f, prev: prev}, nil
}

func lastAuditHash(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var row AuditRow
		if err := json.Unmarshal([]byte(line), &row); err != nil || row.Hash == "" {
			return "", errBadAudit
		}
		return row.Hash, nil
	}
	return "", nil
}

// errAuditWrite is a failed or missing audit append. A ceiling
// auto-approval denies when this happens. Other decisions ignore it.
var errAuditWrite = errors.New("permission broker audit write failed")

func (a *fileAudit) append(row AuditRow) (AuditRow, error) {
	if a == nil || a.f == nil {
		row.TableVersion = TableVersion
		return row, errAuditWrite
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	row.PrevHash = a.prev
	row.Hash = ""
	body, err := json.Marshal(row)
	if err != nil {
		return row, err
	}
	sum := sha256.Sum256(append([]byte(a.prev), body...))
	row.Hash = hex.EncodeToString(sum[:])
	body, err = json.Marshal(row)
	if err != nil {
		row.Hash = ""
		return row, err
	}
	line := append(body, '\n')
	n, err := a.f.Write(line)
	if err != nil || n != len(line) {
		row.Hash = ""
		if err == nil {
			err = io.ErrShortWrite
		}
		return row, err
	}
	a.prev = row.Hash
	return row, nil
}

func (a *fileAudit) close() {
	if a == nil || a.f == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = a.f.Close()
	a.f = nil
}

var redactRes = []*regexp.Regexp{
	regexp.MustCompile(`ghp_[A-Za-z0-9]+`),
	regexp.MustCompile(`github_pat_[A-Za-z0-9_]+`),
	regexp.MustCompile(`gho_[A-Za-z0-9]+`),
	regexp.MustCompile(`(?i)authorization:\s*\S+`),
	regexp.MustCompile(`(?i)bearer\s+\S+`),
	regexp.MustCompile(`sk-[A-Za-z0-9_\-]+`),
	regexp.MustCompile(`xai-[A-Za-z0-9_\-]+`),
	regexp.MustCompile(`lgbr_[A-Za-z0-9_\-]+`),
	regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`),
}

// AllowThroughSource is the audit source for a ceiling auto-approval.
const AllowThroughSource = "dangerously_allow_all_up_through"

// AuditWriteFailedSource marks a deny or ask row mirrored after the
// audit file write failed.
const AuditWriteFailedSource = "audit_write_failed"

// Redact hides credentials in text the audit file would otherwise keep.
// password= and --token= keep the key and replace the value.
func Redact(s string) string {
	if s == "" {
		return s
	}
	s = passwordRE.ReplaceAllString(s, "${1}[redacted]")
	s = tokenFlagRE.ReplaceAllString(s, "${1}[redacted]")
	s = tokenWordRE.ReplaceAllString(s, "${1}[redacted]")
	for _, re := range redactRes {
		s = re.ReplaceAllString(s, "[redacted]")
	}
	return s
}

var (
	passwordRE  = regexp.MustCompile(`(?i)(password=)[^\s]+`)
	tokenFlagRE = regexp.MustCompile(`(?i)(--token=)\S+`)
	tokenWordRE = regexp.MustCompile(`(?i)(--token\s+)\S+`)
)

func redactArgv(argv []string) []string {
	if len(argv) == 0 {
		return nil
	}
	out := make([]string, len(argv))
	for i, a := range argv {
		out[i] = Redact(a)
	}
	return out
}
