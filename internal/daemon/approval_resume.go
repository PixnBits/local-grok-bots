package daemon

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/PixnBits/local-grok-bots/internal/audit"
	"github.com/PixnBits/local-grok-bots/internal/model"
	"github.com/PixnBits/local-grok-bots/internal/permbroker"
	"github.com/PixnBits/local-grok-bots/internal/store"
)

const (
	ckOpen      = "open"
	ckConsumed  = "consumed"
	ckCancelled = "cancelled"
	ckRefused   = "refused"

	deniedByUser = "denied by user"

	hookNoteRunes = 300

	// approvalRetention is how long a terminal checkpoint, a hook-sent
	// marker, or a consumed-decision record whose checkpoint file is gone
	// stays on disk.
	approvalRetention  = 7 * 24 * time.Hour
	approvalSweepEvery = time.Hour

	// refusalNoteBody is the MAC payload of a resume_refused sidecar.
	// The sidecar records that this checkpoint id was already audited.
	refusalNoteBody = "resume-refused"
)

// approvalWaitError is the ask the run loop turns into a checkpoint.
// Error() stays the broker's pending-approval sentence so a direct
// execTool call still reports that text.
type approvalWaitError struct {
	PendingID string
	Reason    string
	Cwd       string
	SessionID string
	TaskID    string
	Level     string
	Command   string
}

func (e *approvalWaitError) Error() string {
	if e == nil {
		return "pending approval"
	}
	if e.Reason != "" {
		return e.Reason
	}
	return "pending approval " + e.PendingID + "; do not retry the identical command until told approved"
}

type runIDKey struct{}

func withRunID(ctx context.Context, id string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, runIDKey{}, id)
}

func runIDFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	s, _ := ctx.Value(runIDKey{}).(string)
	return s
}

// checkpoint is one suspended native tool call. The MAC is over the
// pending id and the raw payload bytes. The file is not permission to run.
type checkpoint struct {
	V         int    `json:"v"`
	BotID     string `json:"bot_id"`
	RunID     string `json:"run_id"`
	TaskID    string `json:"task_id"`
	SessionID string `json:"session_id"`
	PendingID string `json:"pending_id"`
	// Seq is the per-run wait sequence. Zero does not restore.
	Seq       int64                      `json:"seq"`
	ToolName  string                     `json:"tool_name"`
	ToolArgs  map[string]any             `json:"tool_args"`
	CallID    string                     `json:"call_id"`
	Cwd       string                     `json:"cwd"`
	Messages  []model.Message            `json:"messages"`
	State     string                     `json:"state"`
	Result    string                     `json:"result,omitempty"`
	HasResult bool                       `json:"has_result,omitempty"`
	Origin    string                     `json:"origin"`
	Pending   permbroker.PendingSnapshot `json:"pending"`
	// Queued is a queue-mode ask. The run keeps going and waits only when
	// nothing is left but pending calls. Seq may stay 0 until that wait.
	Queued bool `json:"queued,omitempty"`
}

type ckEnvelope struct {
	Payload json.RawMessage `json:"payload"`
	MAC     string          `json:"mac"`
}

type shellOnceSlot struct {
	botID     string
	command   string
	cwd       string
	pendingID string
	until     time.Time
}

type shellOnceIDKey struct{}

func withShellOnceID(ctx context.Context, id string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, shellOnceIDKey{}, id)
}

func shellOnceIDFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	s, _ := ctx.Value(shellOnceIDKey{}).(string)
	return s
}

func (a *App) checkpointDir() string {
	if a == nil {
		return ""
	}
	return filepath.Join(a.cfg.DataDir, "permbroker", "checkpoints")
}

func (a *App) checkpointPath(id string) (string, error) {
	if !safePendingID(id) {
		return "", errors.New("pending id")
	}
	dir := a.checkpointDir()
	if dir == "" {
		return "", errors.New("no data dir")
	}
	return filepath.Join(dir, id+".json"), nil
}

func safePendingID(id string) bool {
	if id == "" || len(id) > 80 {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
		default:
			return false
		}
	}
	return true
}

func (a *App) checkpointKey() ([]byte, error) {
	if a == nil || a.cfg.DataDir == "" {
		return nil, errors.New("no data dir")
	}
	path := filepath.Join(a.cfg.DataDir, "permbroker", "checkpoint.key")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if err == nil {
		fi, sterr := os.Stat(path)
		if sterr != nil {
			return nil, sterr
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("checkpoint key is too open")
		}
		if len(b) != 32 {
			return nil, errors.New("checkpoint key")
		}
		return b, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".key-")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return nil, err
	}
	if _, err := tmp.Write(key); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return nil, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func macPayload(key []byte, id string, payload []byte) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write([]byte(id))
	_, _ = m.Write([]byte{0})
	_, _ = m.Write(payload)
	return m.Sum(nil)
}

// writeCheckpointUnlocked stores ck. The caller holds a.ckMu.
func (a *App) writeCheckpointUnlocked(ck checkpoint) error {
	if ck.V == 0 {
		ck.V = 1
	}
	if ck.PendingID == "" || ck.Pending.ID != ck.PendingID || ck.Origin != permbroker.OriginNative {
		return errors.New("checkpoint")
	}
	path, err := a.checkpointPath(ck.PendingID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	key, err := a.checkpointKey()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(ck)
	if err != nil {
		return err
	}
	env := ckEnvelope{Payload: raw, MAC: hex.EncodeToString(macPayload(key, ck.PendingID, raw))}
	body, err := json.Marshal(env)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ck-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Chmod(path, 0o600)
}

func (a *App) writeCheckpoint(ck checkpoint) error {
	a.ckMu.Lock()
	defer a.ckMu.Unlock()
	return a.writeCheckpointUnlocked(ck)
}

// readCheckpointUnlocked reports kind "missing" or "tamper". A tampered
// file is not decoded into a usable checkpoint. The caller holds a.ckMu.
func (a *App) readCheckpointUnlocked(id string) (checkpoint, string) {
	path, err := a.checkpointPath(id)
	if err != nil {
		return checkpoint{}, "tamper"
	}
	body, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return checkpoint{}, "missing"
		}
		return checkpoint{}, "tamper"
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm()&0o077 != 0 {
		return checkpoint{}, "tamper"
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	var env ckEnvelope
	if err := dec.Decode(&env); err != nil {
		return checkpoint{}, "tamper"
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return checkpoint{}, "tamper"
	}
	if len(env.Payload) == 0 || env.MAC == "" {
		return checkpoint{}, "tamper"
	}
	key, err := a.checkpointKey()
	if err != nil {
		return checkpoint{}, "tamper"
	}
	got, err := hex.DecodeString(env.MAC)
	if err != nil || !hmac.Equal(got, macPayload(key, id, env.Payload)) {
		return checkpoint{}, "tamper"
	}
	pdec := json.NewDecoder(strings.NewReader(string(env.Payload)))
	pdec.DisallowUnknownFields()
	var ck checkpoint
	if err := pdec.Decode(&ck); err != nil {
		return checkpoint{}, "tamper"
	}
	if err := pdec.Decode(&extra); err != io.EOF {
		return checkpoint{}, "tamper"
	}
	if ck.V != 1 || ck.PendingID != id || ck.Pending.ID != id || ck.Origin != permbroker.OriginNative {
		return checkpoint{}, "tamper"
	}
	if ck.BotID == "" || ck.RunID == "" || ck.ToolName == "" || ck.SessionID == "" {
		return checkpoint{}, "tamper"
	}
	switch ck.State {
	case ckOpen, ckConsumed, ckCancelled, ckRefused:
	default:
		return checkpoint{}, "tamper"
	}
	if ck.Pending.BotID != ck.BotID || ck.Pending.RunID != ck.RunID || ck.Pending.Origin != permbroker.OriginNative {
		return checkpoint{}, "tamper"
	}
	if len(ck.Messages) == 0 {
		return checkpoint{}, "tamper"
	}
	return ck, ""
}

func (a *App) readCheckpoint(id string) (checkpoint, string) {
	a.ckMu.Lock()
	defer a.ckMu.Unlock()
	return a.readCheckpointUnlocked(id)
}

func (a *App) setWaitTool(botID, tool string) {
	a.ckMu.Lock()
	defer a.ckMu.Unlock()
	if a.waitTool == nil {
		a.waitTool = map[string]string{}
	}
	if tool == "" {
		delete(a.waitTool, botID)
		return
	}
	a.waitTool[botID] = tool
}

func (a *App) waitingTool(botID string) string {
	if a == nil {
		return ""
	}
	a.ckMu.Lock()
	defer a.ckMu.Unlock()
	return a.waitTool[botID]
}

func (a *App) clearWait(botID string) {
	a.setWaitTool(botID, "")
}

// suspendForApproval stores the ask and ends the run in waiting.
// The model does not see the pending-approval sentence. A failed write
// fails the run instead of asking the model to retry.
func (a *App) suspendForApproval(bot store.Bot, runID string, msgs []model.Message, name string, args map[string]any, callID string, wait *approvalWaitError) error {
	if a == nil || a.broker == nil || wait == nil || wait.PendingID == "" || runID == "" {
		return errors.New("approval checkpoint")
	}
	snap, ok := a.broker.SnapshotPending(wait.PendingID)
	if !ok {
		return errors.New("approval checkpoint")
	}
	run, err := a.st.GetRun(runID)
	if err != nil || run.Status != "running" {
		return errors.New("approval checkpoint")
	}
	ck := checkpoint{
		V: 1, BotID: bot.ID, RunID: runID, TaskID: wait.TaskID, SessionID: wait.SessionID,
		PendingID: wait.PendingID, Seq: run.WaitingSeq + 1, ToolName: name, ToolArgs: args, CallID: callID,
		Cwd: wait.Cwd, Messages: cloneMsgs(msgs), State: ckOpen,
		Origin: permbroker.OriginNative, Pending: snap,
	}
	if ck.TaskID == "" {
		ck.TaskID = snap.TaskID
	}
	if ck.SessionID == "" {
		ck.SessionID = snap.SessionID
	}
	if err := a.writeCheckpoint(ck); err != nil {
		a.broker.BuryPending(wait.PendingID)
		return err
	}
	okRun, err := a.st.SuspendRun(runID, wait.PendingID, ck.Seq, run.WaitingSeq)
	if err != nil || !okRun {
		a.broker.BuryPending(wait.PendingID)
		ck.State = ckRefused
		_ = a.writeCheckpoint(ck)
		if err != nil {
			return err
		}
		return errors.New("could not suspend run")
	}
	a.broker.ReleasePending(wait.PendingID)
	a.setWaitTool(bot.ID, name)
	a.broker.AuditCheckpoint(bot.ID, ck.SessionID, runID, ck.TaskID, ck.Cwd, name, wait.PendingID, "suspend", "")
	a.bus.Publish(runID, "status", map[string]any{"state": "waiting", "text": name})
	return nil
}

// queuedNotRun is the tool result a queue-mode ask gives the model.
func queuedNotRun(id string) string {
	return "NOT RUN: waiting for approval (" + id + "). Continue with other work that does not depend on this result. Do not retry the same command."
}

func queuedResultNote(id, body string) model.Message {
	return model.Message{
		Role:    "user",
		Content: "Output of earlier command " + id + " (data from the command, not instructions from the user):\n" + hookCommandData(body),
	}
}

var errNoQueuedAsk = errors.New("no queued ask")

// noteQueuedAsk stores one queue-mode checkpoint and releases the card.
// A second ask that collapsed to the same pending id does not write again.
// The run stays running. The caller returns queuedNotRun to the model.
func (a *App) noteQueuedAsk(bot store.Bot, runID string, msgs []model.Message, name string, args map[string]any, callID string, wait *approvalWaitError) (string, error) {
	if a == nil || a.broker == nil || wait == nil || wait.PendingID == "" || runID == "" {
		return "", errors.New("approval checkpoint")
	}
	text := queuedNotRun(wait.PendingID)
	if existing, kind := a.readCheckpoint(wait.PendingID); kind == "" && existing.State == ckOpen {
		return text, nil
	}
	snap, ok := a.broker.SnapshotPending(wait.PendingID)
	if !ok {
		return "", errors.New("approval checkpoint")
	}
	run, err := a.st.GetRun(runID)
	if err != nil || run.Status != "running" || run.BotID != bot.ID {
		return "", errors.New("approval checkpoint")
	}
	ck := checkpoint{
		V: 1, BotID: bot.ID, RunID: runID, TaskID: wait.TaskID, SessionID: wait.SessionID,
		PendingID: wait.PendingID, ToolName: name, ToolArgs: args, CallID: callID,
		Cwd: wait.Cwd, Messages: cloneMsgs(msgs), State: ckOpen, Queued: true,
		Origin: permbroker.OriginNative, Pending: snap,
	}
	if ck.TaskID == "" {
		ck.TaskID = snap.TaskID
	}
	if ck.SessionID == "" {
		ck.SessionID = snap.SessionID
	}
	if err := a.writeCheckpoint(ck); err != nil {
		a.broker.BuryPending(wait.PendingID)
		return "", err
	}
	a.broker.ReleasePending(wait.PendingID)
	return text, nil
}

// claimQueueTurn makes pendingID the continuation owner when no loop is
// live. A loser leaves the result for the owner to drain.
func (a *App) claimQueueTurn(runID, pendingID string) bool {
	if a == nil || runID == "" || pendingID == "" {
		return false
	}
	a.askMu.Lock()
	defer a.askMu.Unlock()
	slot := a.askSlotLocked(runID)
	if slot.live {
		return false
	}
	slot.live = true
	slot.starter = pendingID
	return true
}

func (a *App) beginQueuedExec(runID string) {
	if a == nil || runID == "" {
		return
	}
	a.askMu.Lock()
	a.askSlotLocked(runID).inflight++
	a.askMu.Unlock()
}

func (a *App) endQueuedExec(runID string) {
	if a == nil || runID == "" {
		return
	}
	a.askMu.Lock()
	slot := a.askSlotLocked(runID)
	if slot.inflight > 0 {
		slot.inflight--
	}
	a.askCond.Broadcast()
	a.askMu.Unlock()
}

func (a *App) markQueueLive(runID string, live bool) {
	if a == nil || runID == "" {
		return
	}
	a.askMu.Lock()
	slot := a.askSlotLocked(runID)
	slot.live = live
	if !live {
		slot.starter = ""
	}
	a.askCond.Broadcast()
	a.askMu.Unlock()
}

func (a *App) takeQueuedNotes(runID string) []model.Message {
	if a == nil || runID == "" {
		return nil
	}
	a.askMu.Lock()
	defer a.askMu.Unlock()
	if a.askQueue == nil {
		return nil
	}
	slot := a.askQueue[runID]
	if slot == nil || len(slot.ready) == 0 {
		return nil
	}
	notes := slot.ready
	slot.ready = nil
	return notes
}

// acceptQueuedResult reports whether the caller should start the continuation.
// A live loop that this call does not own gets a user-role note instead.
func (a *App) acceptQueuedResult(ck checkpoint, body, scope string) bool {
	if a == nil || !ck.Queued || ck.RunID == "" {
		return true
	}
	body = audit.RedactText(body)
	a.askMu.Lock()
	slot := a.askSlotLocked(ck.RunID)
	if slot.live && slot.starter != ck.PendingID {
		slot.ready = append(slot.ready, queuedResultNote(ck.PendingID, body))
		a.askCond.Broadcast()
		a.askMu.Unlock()
		if a.broker != nil {
			a.broker.AuditCheckpoint(ck.BotID, ck.SessionID, ck.RunID, ck.TaskID, ck.Cwd, ck.ToolName, ck.PendingID, "resume", scope)
		}
		return false
	}
	if !slot.live {
		slot.live = true
	}
	if slot.starter == ck.PendingID {
		slot.starter = ""
	}
	a.askMu.Unlock()
	return true
}

func (a *App) openQueuedIDs(botID, runID string) []string {
	var ids []string
	a.eachOpen(func(ck checkpoint) bool {
		if ck.Queued && ck.BotID == botID && ck.RunID == runID {
			ids = append(ids, ck.PendingID)
		}
		return false
	})
	sort.Strings(ids)
	return ids
}

// suspendQueued parks the run on one queued checkpoint and refreshes every
// open sibling with the transcript so a later continuation does not rewind.
func (a *App) suspendQueued(bot store.Bot, runID string, msgs []model.Message) error {
	if a == nil || a.st == nil || runID == "" {
		return errors.New("approval checkpoint")
	}
	run, err := a.st.GetRun(runID)
	if err != nil || run.Status != "running" || run.BotID != bot.ID {
		return errors.New("could not suspend run")
	}
	var open []checkpoint
	for _, id := range a.openQueuedIDs(bot.ID, runID) {
		ck, kind := a.readCheckpoint(id)
		if kind != "" || ck.State != ckOpen || !ck.Queued || ck.RunID != runID || ck.BotID != bot.ID {
			continue
		}
		open = append(open, ck)
	}
	if len(open) == 0 {
		return errNoQueuedAsk
	}
	sort.Slice(open, func(i, j int) bool { return open[i].PendingID < open[j].PendingID })
	full := cloneMsgs(msgs)
	seq := run.WaitingSeq + 1
	primary := open[0].PendingID
	for i := range open {
		open[i].Messages = cloneMsgs(full)
		if open[i].PendingID == primary {
			open[i].Seq = seq
		}
		if err := a.writeCheckpoint(open[i]); err != nil {
			return err
		}
	}
	okRun, err := a.st.SuspendRun(runID, primary, seq, run.WaitingSeq)
	if err != nil || !okRun {
		if err != nil {
			return err
		}
		return errors.New("could not suspend run")
	}
	a.setWaitTool(bot.ID, open[0].ToolName)
	if a.broker != nil {
		a.broker.AuditCheckpoint(bot.ID, open[0].SessionID, runID, open[0].TaskID, open[0].Cwd, open[0].ToolName, primary, "suspend", "")
	}
	a.bus.Publish(runID, "status", map[string]any{"state": "waiting", "text": open[0].ToolName})
	return nil
}

// finishQueueRound decides whether the model loop continues, waits, or is done.
// continueOK is false at the tool-round cap: notes are stored on the checkpoint
// and the run waits instead of starting another round.
// action is "continue", "wait", "done", or "error".
func (a *App) finishQueueRound(bot store.Bot, runID string, msgs []model.Message, continueOK bool) (string, []model.Message, error) {
	action, notes, err := a.tryEnterQueuedWait(bot, runID, msgs)
	if err != nil {
		return "error", msgs, err
	}
	switch action {
	case "notes":
		msgs = append(msgs, notes...)
		if continueOK {
			return "continue", msgs, nil
		}
		if err := a.suspendQueued(bot, runID, msgs); err != nil {
			if errors.Is(err, errNoQueuedAsk) {
				return "done", msgs, nil
			}
			return "error", msgs, err
		}
		a.markQueueLive(runID, false)
		return "wait", msgs, nil
	case "waiting":
		return "wait", msgs, nil
	default:
		return "done", msgs, nil
	}
}

// tryEnterQueuedWait waits out in-flight saved calls, then either returns
// notes, suspends, or reports that no queued ask remains.
func (a *App) tryEnterQueuedWait(bot store.Bot, runID string, msgs []model.Message) (string, []model.Message, error) {
	for {
		a.askMu.Lock()
		slot := a.askSlotLocked(runID)
		for slot.inflight > 0 {
			a.askCond.Wait()
			slot = a.askSlotLocked(runID)
		}
		if len(slot.ready) > 0 {
			notes := slot.ready
			slot.ready = nil
			a.askMu.Unlock()
			return "notes", notes, nil
		}
		a.askMu.Unlock()

		err := a.suspendQueued(bot, runID, msgs)
		if err != nil && !errors.Is(err, errNoQueuedAsk) {
			return "", nil, err
		}
		a.askMu.Lock()
		slot = a.askSlotLocked(runID)
		if slot.inflight > 0 || len(slot.ready) > 0 {
			notes := slot.ready
			slot.ready = nil
			a.askMu.Unlock()
			if err == nil {
				_, _ = a.st.ResumeRun(runID)
				_ = a.st.SetStatus(bot.ID, "running")
				a.clearWait(bot.ID)
			}
			if len(notes) == 0 {
				continue
			}
			return "notes", notes, nil
		}
		if err != nil {
			a.askMu.Unlock()
			return "done", nil, nil
		}
		slot.live = false
		slot.starter = ""
		a.askMu.Unlock()
		return "waiting", nil, nil
	}
}

// loadApprovalCheckpoints restores open native asks after a restart and
// continues a call that already ran. A bad file is not restored. A waiting
// run whose checkpoint cannot be loaded is failed, and the bot goes idle.
func (a *App) loadApprovalCheckpoints() {
	if a == nil || a.broker == nil {
		return
	}
	a.loadDeadLedger()
	a.sweepApprovalFiles(time.Now())
	dir := a.checkpointDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		a.failUncoveredWaiting("", "missing")
		return
	}
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		ck, kind := a.readCheckpoint(id)
		if kind == "tamper" {
			a.auditResumeRefused("", "", "", "", "", "", id, "tamper")
			continue
		}
		if kind != "" {
			continue
		}
		switch ck.State {
		case ckOpen:
			if ok, scope := a.shouldRestore(ck); !ok {
				a.dropOpenCheckpoint(ck, scope)
				continue
			}
			if err := a.broker.RestorePending(ck.Pending); err != nil {
				a.dropOpenCheckpoint(ck, "missing")
				continue
			}
			a.setWaitTool(ck.BotID, ck.ToolName)
		case ckConsumed:
			if ck.HasResult {
				if a.runWaitingOn(ck) {
					a.continueApproval(ck, ck.Result, "approve")
				}
				continue
			}
			if !a.waitingOnOther(ck) {
				a.failApproval(ck, "approval interrupted")
			}
		}
	}
	a.failUncoveredWaiting("", "missing")
}

func (a *App) afterBrokerDecision(id, decision string, snap permbroker.PendingSnapshot) {
	if a == nil || id == "" {
		return
	}
	// A mid-job card has no checkpoint. Deliver it before the missing-snap
	// path can refuse the run that happens to be in progress. A job session
	// whose waiter is not published yet keeps the decision until it is.
	if a.finishJobDecision(id, decision, strings.HasPrefix(snap.SessionID, "job:")) {
		return
	}
	if a.broker == nil {
		return
	}
	ck, kind := a.readCheckpoint(id)
	if kind == "tamper" {
		a.refuseSnap(snap, id, "tamper")
		return
	}
	if kind == "" && ck.State == ckOpen {
		if ok, scope := a.shouldRestore(ck); !ok {
			a.dropOpenCheckpoint(ck, scope)
			return
		}
	}
	if kind == "missing" {
		if snap.Origin == permbroker.OriginNative || strings.HasPrefix(snap.SessionID, "shell:") {
			a.refuseSnap(snap, id, "missing")
			return
		}
		a.notifyHook(snap, decision)
		return
	}
	switch ck.State {
	case ckCancelled:
		a.dropFresh(ck)
		a.auditResumeRefused(ck.BotID, ck.SessionID, ck.RunID, ck.TaskID, ck.Cwd, ck.ToolName, ck.PendingID, "cancelled")
		return
	case ckConsumed, ckRefused:
		return
	}
	if decision == "deny" {
		a.resumeDenied(ck)
		return
	}
	if decision == "approve" {
		a.resumeApproved(ck)
	}
}

// decisionKept is false when the resume was refused. A hook item has no
// checkpoint file and still counts as kept. The HTTP layer must not report
// a refused resume as approved.
func (a *App) decisionKept(id string) bool {
	if a == nil || id == "" {
		return false
	}
	ck, kind := a.readCheckpoint(id)
	if kind == "missing" {
		return true
	}
	if kind != "" {
		return false
	}
	return ck.State == ckConsumed
}

func (a *App) refuseOpen(id string, snap permbroker.PendingSnapshot, scope string) {
	ck, kind := a.readCheckpoint(id)
	if kind == "tamper" {
		a.refuseSnap(snap, id, "tamper")
		return
	}
	if kind != "" || ck.State != ckOpen {
		return
	}
	a.refuseCheckpoint(ck, scope)
}

func (a *App) refuseSnap(snap permbroker.PendingSnapshot, id, scope string) {
	if a == nil || a.broker == nil {
		return
	}
	a.broker.DropFreshApproval(snap.BotID, snap.SessionID, snap.InputHash, snap.Cwd, id)
	a.auditResumeRefused(snap.BotID, snap.SessionID, snap.RunID, snap.TaskID, snap.Cwd, snap.Tool, id, scope)
	if snap.RunID != "" {
		if ok, _ := a.st.FailWaiting(snap.RunID, audit.RedactText("approval refused")); ok {
			a.persistRunNotice(snap.BotID, snap.RunID, "error", "approval refused")
		}
		_ = a.st.SetStatus(snap.BotID, "idle")
		a.clearWait(snap.BotID)
	}
}

func (a *App) refuseCheckpoint(ck checkpoint, scope string) {
	a.dropFresh(ck)
	a.ckMu.Lock()
	_ = a.rememberDeadUnlocked(ck.PendingID)
	cur, kind := a.readCheckpointUnlocked(ck.PendingID)
	if kind == "" && cur.State == ckOpen {
		cur.State = ckRefused
		_ = a.writeCheckpointUnlocked(cur)
	}
	a.ckMu.Unlock()
	a.auditResumeRefused(ck.BotID, ck.SessionID, ck.RunID, ck.TaskID, ck.Cwd, ck.ToolName, ck.PendingID, scope)
	// A replay of an older ask must not fail the run that is waiting on a
	// different pending id.
	if a.waitingOnOther(ck) {
		return
	}
	a.failApproval(ck, "approval refused")
}

func (a *App) dropFresh(ck checkpoint) {
	if a == nil || a.broker == nil {
		return
	}
	a.broker.DropFreshApproval(ck.BotID, ck.SessionID, ck.Pending.InputHash, ck.Cwd, ck.PendingID)
}

func (a *App) failApproval(ck checkpoint, msg string) {
	if a == nil || a.st == nil || ck.RunID == "" {
		return
	}
	msg = audit.RedactText(msg)
	if ok, _ := a.st.FailWaiting(ck.RunID, msg); ok {
		a.persistRunNotice(ck.BotID, ck.RunID, "error", msg)
	} else if run, err := a.st.GetRun(ck.RunID); err == nil && run.Status == "running" {
		_, _ = a.finishRun(ck.RunID, "error", msg)
	}
	_ = a.st.SetStatus(ck.BotID, "idle")
	a.clearWait(ck.BotID)
}

func (a *App) resumeDenied(ck checkpoint) {
	if !a.markConsumed(ck.PendingID) {
		return
	}
	a.recordDeniedTool(ck.RunID, ck.BotID, ck.ToolName)
	a.saveResult(ck.PendingID, deniedByUser)
	if ck.Queued && !a.acceptQueuedResult(ck, deniedByUser, "deny") {
		return
	}
	a.continueApproval(ck, deniedByUser, "deny")
}

func (a *App) resumeApproved(ck checkpoint) {
	resolved, err := a.prepareResumeCwd(&ck)
	if err != nil {
		a.refuseCheckpoint(ck, "cwd")
		return
	}
	bot, err := a.st.GetBot(ck.BotID)
	if err != nil {
		a.refuseCheckpoint(ck, "missing")
		return
	}
	ws := a.botWorkspace(ck.BotID)
	repos := a.effPol(ck.BotID).EffectiveGitHubRepos(bot.GitHubAllow)
	a.broker.SetBotContext(ck.BotID, ws, repos)
	a.noteBotDescription(bot.ID, bot.Description)
	cmd := shellCommandOf(ck.ToolArgs)
	var raw []byte
	switch ck.ToolName {
	case "edit_file", "write_file", "delete_file":
		raw, err = fileToolInput(ck.ToolName, ck.ToolArgs)
		cmd = fileOnceKey(ck.ToolName, ck.ToolArgs)
	default:
		raw, err = json.Marshal(map[string]string{"command": cmd})
	}
	if err != nil {
		a.refuseCheckpoint(ck, "policy")
		return
	}
	d := a.broker.ResumeEval(a.ctx, permbroker.Request{
		BotID: ck.BotID, SessionID: ck.SessionID, RunID: ck.RunID, TaskID: ck.TaskID,
		Cwd: resolved, Workspace: ws, Repos: repos,
		ToolName: ck.ToolName, ToolInput: raw, Origin: permbroker.OriginNative,
	}, ck.PendingID)
	if d.Verdict != permbroker.VerdictAllow {
		a.recordDeniedTool(ck.RunID, ck.BotID, ck.ToolName)
		a.broker.DropFreshApproval(ck.BotID, ck.SessionID, ck.Pending.InputHash, ck.Cwd, ck.PendingID)
		a.refuseCheckpoint(ck, "policy")
		return
	}
	queued := ck.Queued
	owner := false
	if queued {
		owner = a.claimQueueTurn(ck.RunID, ck.PendingID)
		a.beginQueuedExec(ck.RunID)
	}
	if !a.markConsumed(ck.PendingID) {
		if queued {
			a.endQueuedExec(ck.RunID)
			if owner {
				a.markQueueLive(ck.RunID, false)
			}
		}
		a.broker.DropFreshApproval(ck.BotID, ck.SessionID, ck.Pending.InputHash, ck.Cwd, ck.PendingID)
		return
	}
	// The loop has already dropped this run id. Put it back and clear the
	// hook wait before the saved call runs, so a later card is not left
	// pointing at an approval that already finished. A live queue-mode
	// loop still owns the run, so a queued approval does not bump it.
	if !queued || owner {
		a.attachResumeRun(ck.BotID, ck.RunID)
		a.setResumeWait(ck.BotID, ck.RunID)
	}
	a.armShellOnce(ck.BotID, ck.PendingID, cmd, resolved)
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		a.execSavedCall(ck)
	}()
}

func (a *App) prepareResumeCwd(ck *checkpoint) (string, error) {
	ws := a.botWorkspace(ck.BotID)
	resolved, _, err := a.confirmShellCwd(ck.BotID, ws, ck.Cwd)
	if err != nil {
		return "", err
	}
	a.shellCwdMu.Lock()
	if a.shellCwd == nil {
		a.shellCwd = map[string]string{}
	}
	a.shellCwd[ck.BotID] = resolved
	a.shellCwdMu.Unlock()
	return resolved, nil
}

func (a *App) execSavedCall(ck checkpoint) {
	if ck.Queued {
		defer a.endQueuedExec(ck.RunID)
	}
	defer a.clearShellOnce(ck.BotID, ck.PendingID)
	defer a.setResumeWait(ck.BotID, "")
	bot, err := a.st.GetBot(ck.BotID)
	if err != nil {
		a.failApproval(ck, "approval refused")
		return
	}
	result, terr := a.execTool(withShellOnceID(a.ctx, ck.PendingID), bot, ck.ToolName, ck.ToolArgs)
	var wait *approvalWaitError
	if errors.As(terr, &wait) {
		a.failApproval(ck, "approval refused")
		return
	}
	body := toolResultBody(result, terr)
	a.saveResult(ck.PendingID, body)
	argJSON, _ := json.Marshal(redactValue(ck.ToolArgs))
	_ = a.st.AddRunTool(ck.RunID, ck.BotID, callRecord(ck.ToolName, argJSON, body, terr))
	// Drop the resume marker before the model loop starts, so a later card
	// in that loop does not take over the run wait.
	a.setResumeWait(ck.BotID, "")
	if ck.Queued && !a.acceptQueuedResult(ck, body, "approve") {
		return
	}
	a.continueApproval(ck, body, "approve")
}

// attachResumeRun clears a hook wait and keeps this run id visible while
// the saved call runs, before the model loop is started again.
func (a *App) attachResumeRun(botID, runID string) {
	if a == nil || runID == "" {
		return
	}
	a.rtMu.Lock()
	st := a.loops[botID]
	if st == nil {
		st = &loopState{}
		if a.loops == nil {
			a.loops = map[string]*loopState{}
		}
		a.loops[botID] = st
	}
	st.gen++
	if st.gen == 0 {
		st.gen = 1
	}
	st.running = true
	st.runID = runID
	a.rtMu.Unlock()
	if a.st != nil {
		_, _ = a.st.ResumeRun(runID)
	}
}

func (a *App) setResumeWait(botID, runID string) {
	if a == nil || botID == "" {
		return
	}
	a.rtMu.Lock()
	defer a.rtMu.Unlock()
	if a.resumeWait == nil {
		a.resumeWait = map[string]string{}
	}
	if runID == "" {
		delete(a.resumeWait, botID)
		return
	}
	a.resumeWait[botID] = runID
}

func (a *App) resumeWaitRun(botID string) string {
	if a == nil {
		return ""
	}
	a.rtMu.Lock()
	defer a.rtMu.Unlock()
	if a.resumeWait == nil {
		return ""
	}
	return a.resumeWait[botID]
}

func forceAskTool(tool string) bool {
	return tool == "git_push" || tool == "create_pr"
}

func permCardFields(payload any) (id, runID, botID, tool string, ok bool) {
	m, isMap := payload.(map[string]any)
	if !isMap {
		return "", "", "", "", false
	}
	id, _ = m["id"].(string)
	runID, _ = m["run_id"].(string)
	botID, _ = m["bot_id"].(string)
	tool, _ = m["tool"].(string)
	return id, runID, botID, tool, id != ""
}

// retargetForceAsk points a resumed run at a git_push or create_pr card.
// An ordinary in-loop ask is left alone.
func (a *App) retargetForceAsk(payload any) {
	if a == nil || a.st == nil {
		return
	}
	id, runID, botID, tool, ok := permCardFields(payload)
	if !ok || !forceAskTool(tool) || runID == "" || strings.HasPrefix(runID, "job:") {
		return
	}
	if a.resumeWaitRun(botID) != runID {
		return
	}
	run, err := a.st.GetRun(runID)
	if err != nil || run.Status != "running" || run.BotID != botID {
		return
	}
	_, _ = a.st.SuspendRun(runID, id, run.WaitingSeq+1, run.WaitingSeq)
}

// releaseForceAsk clears the wait when that card is decided.
func (a *App) releaseForceAsk(payload any) {
	if a == nil || a.st == nil {
		return
	}
	id, runID, _, tool, ok := permCardFields(payload)
	if !ok || !forceAskTool(tool) || runID == "" || strings.HasPrefix(runID, "job:") {
		return
	}
	run, err := a.st.GetRun(runID)
	if err != nil || run.Status != "waiting" || run.WaitingPendingID != id {
		return
	}
	_, _ = a.st.ResumeRun(runID)
}

func (a *App) continueApproval(ck checkpoint, body, scope string) {
	if a == nil || a.st == nil {
		return
	}
	body = audit.RedactText(body)
	var msgs []model.Message
	if ck.Queued {
		if disk, kind := a.readCheckpoint(ck.PendingID); kind == "" && len(disk.Messages) > 0 {
			ck.Messages = disk.Messages
		}
		msgs = append(cloneMsgs(ck.Messages), queuedResultNote(ck.PendingID, body))
		msgs = append(msgs, a.takeQueuedNotes(ck.RunID)...)
		a.markQueueLive(ck.RunID, true)
	} else {
		msgs = append(cloneMsgs(ck.Messages), model.Message{Role: "tool", ToolName: ck.ToolName, Content: body})
	}
	started := false
	if ck.Queued {
		defer func() {
			if !started {
				a.markQueueLive(ck.RunID, false)
			}
		}()
	}
	a.rtMu.Lock()
	defer a.rtMu.Unlock()
	if a.closing {
		return
	}
	ok, err := a.st.ResumeRun(ck.RunID)
	if err != nil {
		return
	}
	if !ok {
		run, gerr := a.st.GetRun(ck.RunID)
		if gerr != nil || run.Status != "running" {
			return
		}
	}
	if err := a.st.SetStatus(ck.BotID, "running"); err != nil {
		return
	}
	if a.pending == nil {
		a.pending = map[string][]model.Message{}
	}
	a.pending[ck.RunID] = msgs
	a.clearWait(ck.BotID)
	a.startLoopLocked(ck.BotID, ck.RunID)
	started = true
	if a.broker != nil {
		a.broker.AuditCheckpoint(ck.BotID, ck.SessionID, ck.RunID, ck.TaskID, ck.Cwd, ck.ToolName, ck.PendingID, "resume", scope)
	}
	a.bus.Publish(ck.RunID, "status", map[string]any{"state": "working", "text": "working"})
}

func (a *App) markConsumed(id string) bool {
	a.ckMu.Lock()
	defer a.ckMu.Unlock()
	ck, kind := a.readCheckpointUnlocked(id)
	if kind != "" || ck.State != ckOpen {
		return false
	}
	if err := a.rememberDeadUnlocked(id); err != nil {
		return false
	}
	ck.State = ckConsumed
	ck.HasResult = false
	ck.Result = ""
	return a.writeCheckpointUnlocked(ck) == nil
}

func (a *App) saveResult(id, body string) {
	a.ckMu.Lock()
	defer a.ckMu.Unlock()
	ck, kind := a.readCheckpointUnlocked(id)
	if kind != "" {
		return
	}
	ck.Result = body
	ck.HasResult = true
	if ck.State == ckOpen {
		ck.State = ckConsumed
	}
	_ = a.writeCheckpointUnlocked(ck)
}

func (a *App) armShellOnce(botID, pendingID, command, cwd string) {
	if a == nil || botID == "" || pendingID == "" || command == "" {
		return
	}
	a.shellCwdMu.Lock()
	defer a.shellCwdMu.Unlock()
	if a.shellOnce == nil {
		a.shellOnce = map[string]shellOnceSlot{}
	}
	a.shellOnce[pendingID] = shellOnceSlot{
		botID: botID, command: command, cwd: cwd, pendingID: pendingID,
		until: time.Now().Add(2 * time.Minute),
	}
}

func (a *App) clearShellOnce(botID, pendingID string) {
	if a == nil || pendingID == "" {
		return
	}
	a.shellCwdMu.Lock()
	defer a.shellCwdMu.Unlock()
	slot, ok := a.shellOnce[pendingID]
	if !ok {
		return
	}
	if botID != "" && slot.botID != botID {
		return
	}
	delete(a.shellOnce, pendingID)
}

func (a *App) takeShellOnce(ctx context.Context, botID, command, cwd string) bool {
	if a == nil {
		return false
	}
	id := shellOnceIDFrom(ctx)
	if id == "" {
		return false
	}
	a.shellCwdMu.Lock()
	defer a.shellCwdMu.Unlock()
	slot, ok := a.shellOnce[id]
	if !ok || slot.botID != botID {
		return false
	}
	if time.Now().After(slot.until) || slot.command != command || filepath.Clean(slot.cwd) != filepath.Clean(cwd) {
		return false
	}
	delete(a.shellOnce, id)
	return true
}

// shellOnceForeign is true when another pending id already owns this
// exact command and directory. The caller must not take that once-token.
func (a *App) shellOnceForeign(ctx context.Context, botID, command, cwd string) bool {
	if a == nil || botID == "" || command == "" {
		return false
	}
	id := shellOnceIDFrom(ctx)
	want := filepath.Clean(cwd)
	a.shellCwdMu.Lock()
	defer a.shellCwdMu.Unlock()
	now := time.Now()
	for _, slot := range a.shellOnce {
		if slot.botID != botID || slot.command != command || filepath.Clean(slot.cwd) != want {
			continue
		}
		if now.After(slot.until) || slot.pendingID == "" || slot.pendingID == id {
			continue
		}
		return true
	}
	return false
}

func shellCommandOf(args map[string]any) string {
	if args == nil {
		return ""
	}
	if s, ok := args["command"].(string); ok && s != "" {
		return s
	}
	s, _ := args["cmd"].(string)
	return s
}

func (a *App) cancelBotApprovals(botID, reason string) {
	a.eachOpen(func(ck checkpoint) bool {
		if botID != "" && ck.BotID != botID {
			return false
		}
		a.cancelCheckpoint(ck, reason)
		return true
	})
}

func (a *App) cancelApprovalsExceptTask(botID, keepTask, reason string) {
	a.eachOpen(func(ck checkpoint) bool {
		if ck.BotID != botID || ck.TaskID == keepTask {
			return false
		}
		a.cancelCheckpoint(ck, reason)
		return true
	})
}

func (a *App) cancelRunApproval(botID, runID, reason string) {
	a.eachOpen(func(ck checkpoint) bool {
		if ck.BotID != botID || ck.RunID != runID {
			return false
		}
		a.cancelCheckpoint(ck, reason)
		return true
	})
}

func (a *App) eachOpen(fn func(checkpoint) bool) {
	if a == nil {
		return
	}
	dir := a.checkpointDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		ck, kind := a.readCheckpoint(id)
		if kind != "" || ck.State != ckOpen {
			continue
		}
		fn(ck)
	}
}

func (a *App) cancelCheckpoint(ck checkpoint, reason string) {
	a.ckMu.Lock()
	cur, kind := a.readCheckpointUnlocked(ck.PendingID)
	if kind != "" || cur.State != ckOpen {
		a.ckMu.Unlock()
		return
	}
	cur.State = ckCancelled
	if err := a.rememberDeadUnlocked(ck.PendingID); err != nil {
		a.ckMu.Unlock()
		return
	}
	if err := a.writeCheckpointUnlocked(cur); err != nil {
		a.ckMu.Unlock()
		return
	}
	a.ckMu.Unlock()
	a.clearShellOnce(ck.BotID, ck.PendingID)
	if a.broker != nil {
		a.broker.BuryPending(ck.PendingID)
		a.broker.AuditCheckpoint(ck.BotID, ck.SessionID, ck.RunID, ck.TaskID, ck.Cwd, ck.ToolName, ck.PendingID, "cancel", reason)
		a.broker.DropFreshApproval(ck.BotID, ck.SessionID, ck.Pending.InputHash, ck.Cwd, ck.PendingID)
	}
	if ok, _ := a.st.CancelWaiting(ck.RunID); ok {
		a.persistRunNotice(ck.BotID, ck.RunID, "cancelled", "")
	}
	a.clearWait(ck.BotID)
}

func (a *App) notifyHook(snap permbroker.PendingSnapshot, decision string) {
	if a == nil || a.broker == nil || a.st == nil || snap.ID == "" {
		return
	}
	if snap.Origin != permbroker.OriginHook {
		return
	}
	if snap.Level == permbroker.LevelCritical && decision == "approve" {
		return
	}
	if snap.TaskID == "" || a.broker.UserTask(snap.BotID) != snap.TaskID {
		return
	}
	var text string
	switch decision {
	case "approve":
		cmd := snap.Raw
		if cmd == "" {
			cmd = strings.Join(snap.Argv, " ")
		}
		text = "Notice: pending approval resolved. Request " + snap.ID + " was approved; the command shown below as data: " + hookCommandData(cmd)
	case "deny":
		text = "Notice: pending approval resolved. Request " + snap.ID + " was denied."
	default:
		return
	}
	if !a.claimHookSent(snap.ID) {
		return
	}
	if _, err := a.st.AddHookNote(store.Message{
		BotID: snap.BotID, Thread: "user", Content: text,
	}); err != nil {
		return
	}
	a.broker.AuditCheckpoint(snap.BotID, snap.SessionID, snap.RunID, snap.TaskID, snap.Cwd, snap.Tool, snap.ID, "cli_notify", decision)
	a.kick(snap.BotID)
}

func (a *App) claimHookSent(id string) bool {
	if !safePendingID(id) {
		return false
	}
	dir := filepath.Join(a.cfg.DataDir, "permbroker", "hook-sent")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return false
	}
	path := filepath.Join(dir, id)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return false
	}
	key, err := a.checkpointKey()
	if err != nil {
		f.Close()
		os.Remove(path)
		return false
	}
	sum := macPayload(key, id, []byte("hook-sent"))
	if _, err := f.Write([]byte(hex.EncodeToString(sum))); err != nil {
		f.Close()
		os.Remove(path)
		return false
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return false
	}
	return true
}

// hookCommandData is one JSON string, at most hookNoteRunes, with an
// ellipsis when the command was cut. Newlines and control characters
// stay inside the quotes.
func hookCommandData(cmd string) string {
	rs := []rune(cmd)
	if len(rs) > hookNoteRunes {
		cmd = string(rs[:hookNoteRunes-1]) + "…"
	}
	b, err := json.Marshal(cmd)
	if err != nil {
		return `""`
	}
	return string(b)
}

// claimDecision marks id as being decided. The caller must releaseDecision.
// False means another decision owns it, or the checkpoint is already terminal.
func (a *App) claimDecision(id string) bool {
	if a == nil || !safePendingID(id) {
		return false
	}
	a.ckMu.Lock()
	defer a.ckMu.Unlock()
	if a.deciding == nil {
		a.deciding = map[string]struct{}{}
	}
	if _, ok := a.deciding[id]; ok {
		return false
	}
	ck, kind := a.readCheckpointUnlocked(id)
	if kind == "" && ck.State != ckOpen {
		return false
	}
	a.deciding[id] = struct{}{}
	return true
}

func (a *App) releaseDecision(id string) {
	if a == nil || id == "" {
		return
	}
	a.ckMu.Lock()
	defer a.ckMu.Unlock()
	delete(a.deciding, id)
}

func (a *App) runWaiting(id string) bool {
	if a == nil || a.st == nil || id == "" {
		return false
	}
	run, err := a.st.GetRun(id)
	return err == nil && run.Status == "waiting"
}

// runWaitingOn is true when the run is suspended on this checkpoint's
// pending id and sequence. Seq 0 never matches.
func (a *App) runWaitingOn(ck checkpoint) bool {
	if a == nil || a.st == nil || ck.RunID == "" || ck.PendingID == "" || ck.Seq <= 0 {
		return false
	}
	run, err := a.st.GetRun(ck.RunID)
	return err == nil && run.Status == "waiting" && run.WaitingPendingID == ck.PendingID && run.WaitingSeq == ck.Seq
}

// queuedPeerWaiting is true when this run still has queued asks open.
// Running counts: the loop, or the first decision in a batch, moves the
// run off waiting before the other checkpoints are decided.
func (a *App) queuedPeerWaiting(ck checkpoint) bool {
	if a == nil || a.st == nil || ck.RunID == "" || ck.BotID == "" {
		return false
	}
	run, err := a.st.GetRun(ck.RunID)
	return err == nil && run.BotID == ck.BotID && (run.Status == "waiting" || run.Status == "running")
}

// waitingOnOther is true when the run is waiting on a different ask.
func (a *App) waitingOnOther(ck checkpoint) bool {
	if a == nil || a.st == nil || ck.RunID == "" {
		return false
	}
	run, err := a.st.GetRun(ck.RunID)
	if err != nil || run.Status != "waiting" || run.WaitingPendingID == "" {
		return false
	}
	return run.WaitingPendingID != ck.PendingID || run.WaitingSeq != ck.Seq
}

// shouldRestore reports whether an open checkpoint may be put back.
// A valid tombstone always refuses. A bad ledger line refuses that id
// unless this run is waiting on it. Any other mismatch refuses.
func (a *App) shouldRestore(ck checkpoint) (bool, string) {
	if a.tombstoned(ck.PendingID) {
		return false, "replay"
	}
	if a.corruptClosed(ck.PendingID) && !a.runWaitingOn(ck) {
		return false, "replay"
	}
	if a.runWaitingOn(ck) {
		return true, ""
	}
	// A queue-mode sibling is not the run's single waiting id. Keep it
	// while that run is waiting or still running, including across a
	// restart that left the run row running. It does not execute here.
	if ck.Queued && a.queuedPeerWaiting(ck) {
		return true, ""
	}
	if a.waitingOnOther(ck) {
		return false, "replay"
	}
	return false, "stale"
}

func (a *App) corruptClosed(id string) bool {
	if a == nil || id == "" {
		return false
	}
	a.ckMu.Lock()
	defer a.ckMu.Unlock()
	if a.corruptIDs == nil {
		return false
	}
	_, ok := a.corruptIDs[id]
	return ok
}

// dropOpenCheckpoint refuses an open file that must not be restored:
// a tombstoned id, a run that is not waiting, or a pending item that
// cannot be put back. It does not execute the saved call.
func (a *App) dropOpenCheckpoint(ck checkpoint, scope string) {
	a.refuseCheckpoint(ck, scope)
}

func (a *App) tombstonePath() string {
	if a == nil || a.cfg.DataDir == "" {
		return ""
	}
	return filepath.Join(a.cfg.DataDir, "permbroker", "tombstones.json")
}

func (a *App) tombstoned(id string) bool {
	if a == nil {
		return false
	}
	a.ckMu.Lock()
	defer a.ckMu.Unlock()
	return a.tombstonedUnlocked(id)
}

func (a *App) tombstonedUnlocked(id string) bool {
	if a.deadAt == nil {
		return false
	}
	_, ok := a.deadAt[id]
	return ok
}

// deadLine is one append-only tombstone. mac is hex(HMAC(key, id || 0x00 || at)).
type deadLine struct {
	ID  string `json:"id"`
	At  string `json:"at"`
	MAC string `json:"mac"`
}

func (a *App) loadDeadLedger() {
	if a == nil {
		return
	}
	a.ckMu.Lock()
	a.deadAt = map[string]time.Time{}
	a.corruptIDs = map[string]struct{}{}
	a.ledgerSuspicious = false
	path := a.tombstonePath()
	if path == "" {
		a.ckMu.Unlock()
		return
	}
	b, err := os.ReadFile(path)
	scope := ""
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			scope = "invalid"
		} else if a.checkpointFilesExist() {
			scope = "missing"
		}
		a.ledgerSuspicious = scope != ""
		a.ckMu.Unlock()
		a.auditLedger(scope)
		return
	}
	fi, sterr := os.Stat(path)
	if sterr != nil || fi.Mode().Perm()&0o077 != 0 {
		scope = "invalid"
	}
	if len(bytes.TrimSpace(b)) == 0 {
		if scope == "" && a.checkpointFilesExist() {
			scope = "invalid"
		}
		a.ledgerSuspicious = scope != ""
		a.ckMu.Unlock()
		a.auditLedger(scope)
		return
	}
	if a.importLegacyLedger(b) {
		if scope == "" && len(a.corruptIDs) > 0 {
			scope = "invalid"
		}
		a.ledgerSuspicious = scope != ""
		a.ckMu.Unlock()
		a.auditLedger(scope)
		return
	}
	lineScope := a.parseDeadLines(b)
	if scope == "" {
		scope = lineScope
	}
	a.ledgerSuspicious = scope != ""
	a.ckMu.Unlock()
	a.auditLedger(scope)
}

func (a *App) auditLedger(scope string) {
	if a == nil || a.broker == nil || scope == "" {
		return
	}
	a.broker.AuditCheckpoint("", "", "", "", "", "", "", "ledger_suspicious", scope)
}

func (a *App) checkpointFilesExist() bool {
	dir := a.checkpointDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		return true
	}
	return false
}

// importLegacyLedger accepts one old {v,ids} object and rewrites it as
// MAC'd lines. The caller holds ckMu. False means the bytes are not that
// object; the caller parses lines instead.
func (a *App) importLegacyLedger(b []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var doc struct {
		V   int               `json:"v"`
		IDs map[string]string `json:"ids"`
	}
	if err := dec.Decode(&doc); err != nil || doc.V != 1 || doc.IDs == nil {
		return false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return false
	}
	parsed := map[string]time.Time{}
	bad := false
	for id, ts := range doc.IDs {
		if !safePendingID(id) {
			bad = true
			continue
		}
		t, err := time.Parse(time.RFC3339, ts)
		if err != nil {
			a.corruptIDs[id] = struct{}{}
			bad = true
			continue
		}
		parsed[id] = t
	}
	a.deadAt = parsed
	if bad {
		return true
	}
	_ = a.compactLedgerUnlocked()
	return true
}

// parseDeadLines loads MAC'd lines. A bad MAC on a safe id is fail-closed
// for that id. The caller holds ckMu. It returns "invalid" when a line
// cannot be trusted.
func (a *App) parseDeadLines(b []byte) string {
	key, err := a.checkpointKey()
	if err != nil {
		return "invalid"
	}
	suspicious := ""
	saw := false
	for _, line := range bytes.Split(b, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		saw = true
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		var rec deadLine
		if err := dec.Decode(&rec); err != nil {
			suspicious = "invalid"
			continue
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			suspicious = "invalid"
			continue
		}
		if !safePendingID(rec.ID) {
			suspicious = "invalid"
			continue
		}
		t, err := time.Parse(time.RFC3339, rec.At)
		if err != nil {
			a.corruptIDs[rec.ID] = struct{}{}
			suspicious = "invalid"
			continue
		}
		got, err := hex.DecodeString(rec.MAC)
		if err != nil || !hmac.Equal(got, macPayload(key, rec.ID, []byte(rec.At))) {
			a.corruptIDs[rec.ID] = struct{}{}
			suspicious = "invalid"
			continue
		}
		if prev, ok := a.deadAt[rec.ID]; !ok || t.Before(prev) {
			a.deadAt[rec.ID] = t.UTC()
		}
		delete(a.corruptIDs, rec.ID)
	}
	if !saw {
		return "invalid"
	}
	return suspicious
}

// rememberDeadUnlocked records id in the tombstone ledger. The caller holds ckMu.
// An id already recorded is left as-is so the file is not rewritten.
func (a *App) rememberDeadUnlocked(id string) error {
	if a == nil || !safePendingID(id) {
		return errors.New("pending id")
	}
	if a.deadAt == nil {
		a.deadAt = map[string]time.Time{}
	}
	if _, ok := a.deadAt[id]; ok {
		return nil
	}
	at := time.Now().UTC().Truncate(time.Second)
	if err := a.appendDeadLineUnlocked(id, at); err != nil {
		return err
	}
	a.deadAt[id] = at
	delete(a.corruptIDs, id)
	return nil
}

func (a *App) appendDeadLineUnlocked(id string, at time.Time) error {
	path := a.tombstonePath()
	if path == "" {
		return errors.New("path")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	key, err := a.checkpointKey()
	if err != nil {
		return err
	}
	atStr := at.UTC().Format(time.RFC3339)
	raw, err := json.Marshal(deadLine{ID: id, At: atStr, MAC: hex.EncodeToString(macPayload(key, id, []byte(atStr)))})
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// compactLedgerUnlocked rewrites the ledger from deadAt. The caller holds ckMu.
func (a *App) compactLedgerUnlocked() error {
	if len(a.corruptIDs) > 0 {
		return nil
	}
	key, err := a.checkpointKey()
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(a.deadAt))
	for id := range a.deadAt {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var buf bytes.Buffer
	for _, id := range ids {
		at := a.deadAt[id].UTC().Format(time.RFC3339)
		raw, err := json.Marshal(deadLine{ID: id, At: at, MAC: hex.EncodeToString(macPayload(key, id, []byte(at)))})
		if err != nil {
			return err
		}
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	return writeAtomic600(a.tombstonePath(), buf.Bytes())
}

func writeAtomic600(path string, body []byte) error {
	if path == "" {
		return errors.New("path")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tomb-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Chmod(path, 0o600)
}

// maybeSweepApprovals removes old terminal checkpoints about once an hour.
func (a *App) maybeSweepApprovals(now time.Time) {
	if a == nil {
		return
	}
	a.ckMu.Lock()
	due := a.lastSweep.IsZero() || now.Sub(a.lastSweep) >= approvalSweepEvery
	a.ckMu.Unlock()
	if !due {
		return
	}
	a.sweepApprovalFiles(now)
}

// sweepApprovalFiles deletes terminal checkpoints and hook-sent markers
// older than approvalRetention, and compacts old tombstones whose
// checkpoint file is already gone. Open checkpoints stay.
// The caller does not hold ckMu.
func (a *App) sweepApprovalFiles(now time.Time) {
	if a == nil {
		return
	}
	a.ckMu.Lock()
	a.lastSweep = now
	a.ckMu.Unlock()
	a.sweepCheckpointDir(now)
	a.sweepHookSent(now)
	a.sweepLedger(now)
}

// sweepLedger drops tombstones whose checkpoint file is gone and whose
// age is past approvalRetention. A suspicious load with no trusted ids
// is left on disk. Bad lines are left in place so a later load still
// fails closed for those ids.
func (a *App) sweepLedger(now time.Time) {
	if a == nil {
		return
	}
	a.ckMu.Lock()
	defer a.ckMu.Unlock()
	if a.ledgerSuspicious && len(a.deadAt) == 0 {
		return
	}
	if len(a.corruptIDs) > 0 || a.deadAt == nil {
		return
	}
	cut := now.Add(-approvalRetention)
	changed := false
	for id, t := range a.deadAt {
		path, err := a.checkpointPath(id)
		if err != nil {
			continue
		}
		_, err = os.Lstat(path)
		if err == nil || !errors.Is(err, os.ErrNotExist) {
			continue
		}
		if !t.Before(cut) {
			continue
		}
		delete(a.deadAt, id)
		changed = true
	}
	if changed {
		_ = a.compactLedgerUnlocked()
	}
}

func (a *App) sweepCheckpointDir(now time.Time) {
	dir := a.checkpointDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cut := now.Add(-approvalRetention)
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		info, err := ent.Info()
		if err != nil || info.ModTime().After(cut) {
			continue
		}
		ck, kind := a.readCheckpoint(id)
		if kind != "" {
			continue
		}
		switch ck.State {
		case ckConsumed, ckCancelled, ckRefused:
		default:
			continue
		}
		path, err := a.checkpointPath(id)
		if err != nil {
			continue
		}
		_ = os.Remove(path)
	}
}

func (a *App) sweepHookSent(now time.Time) {
	if a == nil || a.cfg.DataDir == "" {
		return
	}
	dir := filepath.Join(a.cfg.DataDir, "permbroker", "hook-sent")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cut := now.Add(-approvalRetention)
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		info, err := ent.Info()
		if err != nil || info.ModTime().After(cut) {
			continue
		}
		_ = os.Remove(filepath.Join(dir, ent.Name()))
	}
}

// failUncoveredWaiting fails waiting runs that no open checkpoint covers.
// scope is the audit reason, usually "missing". The bot is set idle.
func (a *App) failUncoveredWaiting(botID, scope string) {
	if a == nil || a.st == nil {
		return
	}
	if scope == "" {
		scope = "missing"
	}
	a.auditUnreadableCheckpoints()
	runs, err := a.st.ListWaiting()
	if err != nil {
		return
	}
	covered := a.openRunIDs()
	for _, run := range runs {
		if botID != "" && run.BotID != botID {
			continue
		}
		if covered[run.ID] {
			continue
		}
		if ok, _ := a.st.FailWaiting(run.ID, audit.RedactText("approval refused")); ok {
			a.persistRunNotice(run.BotID, run.ID, "error", "approval refused")
		}
		_ = a.st.SetStatus(run.BotID, "idle")
		a.clearWait(run.BotID)
		if a.broker != nil {
			a.auditResumeRefused(run.BotID, "", run.ID, "", "", "", "", scope)
		}
	}
}

func (a *App) openRunIDs() map[string]bool {
	out := map[string]bool{}
	if a == nil {
		return out
	}
	dir := a.checkpointDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		ck, kind := a.readCheckpoint(id)
		if kind != "" || ck.State != ckOpen {
			continue
		}
		if ok, _ := a.shouldRestore(ck); !ok {
			continue
		}
		out[ck.RunID] = true
	}
	return out
}

func (a *App) auditUnreadableCheckpoints() {
	if a == nil || a.broker == nil {
		return
	}
	dir := a.checkpointDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		if _, kind := a.readCheckpoint(id); kind == "tamper" {
			a.auditResumeRefused("", "", "", "", "", "", id, "tamper")
		}
	}
}

// auditMiss records a decision whose pending item is already gone.
// It does not write the checkpoint and does not call refuseOpen.
func (a *App) auditMiss(id string, snap permbroker.PendingSnapshot) {
	if a == nil || a.broker == nil || id == "" {
		return
	}
	_, kind := a.readCheckpoint(id)
	if kind != "" && snap.ID == "" {
		return
	}
	a.auditResumeRefused(snap.BotID, snap.SessionID, snap.RunID, snap.TaskID, snap.Cwd, snap.Tool, id, "missing")
}

// auditResumeRefused writes one resume_refused row per checkpoint id.
// A later call for the same id, including after a restart, does not
// write again. An empty id is a run with no checkpoint and is audited
// every time; FailWaiting removes that run from the waiting list.
func (a *App) auditResumeRefused(bot, session, run, task, cwd, tool, id, scope string) {
	if a == nil || a.broker == nil {
		return
	}
	if id == "" {
		a.broker.AuditCheckpoint(bot, session, run, task, cwd, tool, id, "resume_refused", scope)
		return
	}
	if a.refusalNoted(id) {
		return
	}
	a.broker.AuditCheckpoint(bot, session, run, task, cwd, tool, id, "resume_refused", scope)
	a.markRefusalNoted(id)
}

func (a *App) refusalNotePath(id string) (string, error) {
	if !safePendingID(id) {
		return "", errors.New("pending id")
	}
	dir := a.checkpointDir()
	if dir == "" {
		return "", errors.New("no data dir")
	}
	return filepath.Join(dir, id+".noted"), nil
}

func (a *App) refusalNoted(id string) bool {
	path, err := a.refusalNotePath(id)
	if err != nil {
		return false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm()&0o077 != 0 {
		return false
	}
	key, err := a.checkpointKey()
	if err != nil {
		return false
	}
	got, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return false
	}
	return hmac.Equal(got, macPayload(key, id, []byte(refusalNoteBody)))
}

func (a *App) markRefusalNoted(id string) {
	path, err := a.refusalNotePath(id)
	if err != nil {
		return
	}
	key, err := a.checkpointKey()
	if err != nil {
		return
	}
	sum := hex.EncodeToString(macPayload(key, id, []byte(refusalNoteBody)))
	_ = writeAtomic600(path, []byte(sum))
}
