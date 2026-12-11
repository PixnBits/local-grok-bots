package permbroker

import (
	"context"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// compoundPiece is one split part after the deterministic guards.
// The model allow stands only when every non-readonly piece is eligible.
type compoundPiece struct {
	Readonly bool
	Eligible bool
	Level    Level
}

// allowSplit accepts a compound joined only by unquoted | and &&.
// A leading literal cd is left in the parse for the caller to peel.
// Anything else, including ; and || and redirects, is not a split.
func allowSplit(raw string) (Parse, []string, bool) {
	if strings.TrimSpace(raw) == "" || strings.ContainsAny(raw, "\n\r") || badShellSource(raw) {
		return Parse{}, nil, false
	}
	parsed := ParseCommand(raw)
	if !parsed.Compound || parsed.Void {
		return Parse{}, nil, false
	}
	switch parsed.Reason {
	case "", "compound", "not eligible":
	default:
		return Parse{}, nil, false
	}
	if commandHasRedirect(raw) {
		return Parse{}, nil, false
	}
	ops := commandOperators(raw)
	parts := parsed.Parts
	if len(parts) < 2 || len(ops) != len(parts)-1 {
		return Parse{}, nil, false
	}
	for _, op := range ops {
		if op != "|" && op != "&&" {
			return Parse{}, nil, false
		}
	}
	return parsed, ops, true
}

// commandHasRedirect is true when any statement has a redirection.
// Parse failure refuses the split. A single command's >/dev/null is
// not asked about here; the caller checks compounds only.
func commandHasRedirect(raw string) bool {
	if strings.TrimSpace(raw) == "" || badShellSource(raw) {
		return true
	}
	f, err := parseLang(raw, syntax.LangBash)
	if err != nil || f == nil {
		return true
	}
	found := false
	var walk func(*syntax.Stmt)
	walk = func(st *syntax.Stmt) {
		if st == nil || found {
			return
		}
		if len(st.Redirs) > 0 {
			found = true
			return
		}
		bin, ok := st.Cmd.(*syntax.BinaryCmd)
		if !ok || bin == nil {
			return
		}
		walk(bin.X)
		walk(bin.Y)
	}
	for _, st := range f.Stmts {
		walk(st)
	}
	return found
}

// decideCompound handles a shell compound before the single-command
// model call. handled means the result is terminal. A nil decider falls
// through so task grants keep their current behavior. An installed
// decider does not fall through to a ceiling or an allow rule.
func (e *Engine) decideCompound(ctx context.Context, req Request, in inspected, locked *bool, unlock func()) (Decision, bool) {
	if e == nil || strings.TrimSpace(req.ResumeID) != "" || !isShellTool(req.ToolName) {
		return Decision{}, false
	}
	// A refused redirect is one statement, so it is not in.Compound.
	// It is still not a split, and an installed decider must not see it.
	// >/dev/null on a single command stays on the old path: its reason
	// is not "redirect".
	if in.ParseReason == "redirect" {
		if e.decider == nil {
			return Decision{}, false
		}
		in.AuditParts = []AuditPart{{Raw: clip(commandRaw(in), 200), Guard: "redirect"}}
		return e.ask(req, in), true
	}
	if !in.Compound {
		return Decision{}, false
	}
	if e.autoReadonlyMatch(req, in) {
		in.AuditParts = e.readonlyCompoundAudit(req, in)
		return e.allowByAutoReadonly(req, in), true
	}
	raw := commandRaw(in)
	parsed, ops, splitOK := allowSplit(raw)
	ws := e.decisionWorkspace(req)
	if !splitOK {
		if e.decider == nil {
			return Decision{}, false
		}
		in.AuditParts = []AuditPart{{Raw: clip(raw, 200), Guard: splitRefuseReason(raw)}}
		return e.ask(req, in), true
	}
	if reason, blocked := blockReason(in, parsed, req.Cwd, ws); blocked {
		if e.decider == nil {
			return Decision{}, false
		}
		in.AuditParts = blockedParts(parsed, raw, reason)
		return e.ask(req, in), true
	}
	pieces, wire, audit, ok := e.splitPieces(req, in, parsed, ops)
	if !ok || piecesCritical(pieces) {
		if e.decider == nil {
			return Decision{}, false
		}
		if len(audit) == 0 {
			audit = []AuditPart{{Raw: clip(raw, 200), Guard: "unsplittable"}}
		}
		in.AuditParts = audit
		return e.ask(req, in), true
	}
	if e.decider == nil {
		return Decision{}, false
	}
	in.AuditParts = audit
	if !e.decisionMayAllow {
		return e.ask(req, in), true
	}
	decider := e.decider
	mayAllow := e.decisionMayAllow
	root := e.needInfoRoot(req)
	input := e.decisionInputParts(req, in, wire)
	unlock()
	result := e.callModelStage(ctx, decider, req, in, input, root)
	e.mu.Lock()
	*locked = true
	in = stampModelMeta(in, result)
	if d, stop := e.cancelled(ctx, req, in); stop {
		return d, true
	}
	return e.applyCompoundModel(req, in, result, mayAllow, pieces), true
}

func (e *Engine) decisionWorkspace(req Request) string {
	ws := strings.TrimSpace(req.Workspace)
	if e != nil {
		if b, ok := e.bots[req.BotID]; ok && strings.TrimSpace(b.Workspace) != "" {
			ws = b.Workspace
		}
	}
	if ws == "" {
		ws = strings.TrimSpace(req.Cwd)
	}
	return ws
}

// needInfoRoot is the only directory a need_info read may open.
// It is the registered bot workspace. A request workspace or working
// directory is not a read root. An empty result means no read.
func (e *Engine) needInfoRoot(req Request) string {
	if e == nil || e.bots == nil || req.BotID == "" {
		return ""
	}
	b, ok := e.bots[req.BotID]
	if !ok {
		return ""
	}
	return strings.TrimSpace(b.Workspace)
}

func (e *Engine) readonlyCompoundAudit(req Request, in inspected) []AuditPart {
	parsed, ops, ok := allowSplit(commandRaw(in))
	if ok {
		if _, _, audit, piecesOK := e.splitPieces(req, in, parsed, ops); piecesOK && len(audit) > 0 {
			return audit
		}
	}
	return readonlyFallback(in)
}

func readonlyFallback(in inspected) []AuditPart {
	if len(in.Parts) == 0 {
		return []AuditPart{{Raw: clip(commandRaw(in), 200), Guard: "readonly"}}
	}
	out := make([]AuditPart, len(in.Parts))
	for i, p := range in.Parts {
		out[i] = AuditPart{Argv: append([]string(nil), p.Argv...), Raw: p.Raw, Guard: "readonly"}
	}
	return out
}

func blockReason(in inspected, parsed Parse, cwd, ws string) (string, bool) {
	if !in.Literal {
		return "non-literal", true
	}
	if in.GitRisk != "" {
		return "git-risk", true
	}
	if in.Level == LevelCritical {
		return "critical", true
	}
	for _, p := range in.Parts {
		if p.Level == LevelCritical {
			return "critical", true
		}
	}
	if parsed.LeadingCD != "" && (!jailWorkCD(parsed.LeadingCD) || !resolvesInside(parsed.LeadingCD, cwd, ws)) {
		return "cd-outside", true
	}
	return "", false
}

func blockedParts(parsed Parse, raw, reason string) []AuditPart {
	if len(parsed.Parts) == 0 {
		return []AuditPart{{Raw: clip(raw, 200), Guard: reason}}
	}
	out := make([]AuditPart, len(parsed.Parts))
	for i, p := range parsed.Parts {
		out[i] = AuditPart{Argv: append([]string(nil), p.Argv...), Raw: p.Raw, Guard: reason}
	}
	return out
}

func piecesCritical(parts []compoundPiece) bool {
	for _, p := range parts {
		if p.Level == LevelCritical {
			return true
		}
	}
	return false
}

func splitRefuseReason(raw string) string {
	if strings.ContainsAny(raw, "\n\r") {
		return "newline"
	}
	if badShellSource(raw) {
		return "syntax"
	}
	parsed := ParseCommand(raw)
	switch parsed.Reason {
	case "redirect":
		return "redirect"
	case "not a literal":
		return "non-literal"
	case "parse", "unsupported syntax", "shell dialect", "comment", "empty", "assignment":
		return parsed.Reason
	}
	if commandHasRedirect(raw) {
		return "redirect"
	}
	for _, op := range commandOperators(raw) {
		if op != "|" && op != "&&" {
			return "operator"
		}
	}
	if parsed.Void {
		return "cd"
	}
	return "unsplittable"
}

// splitPieces peels one accepted leading cd. The remaining parts must
// match the inspected parts. A mismatch is not a split.
func (e *Engine) splitPieces(req Request, in inspected, parsed Parse, ops []string) (pieces []compoundPiece, wire []DecisionPart, audit []AuditPart, ok bool) {
	ws := e.decisionWorkspace(req)
	cwd := req.Cwd
	parts := parsed.Parts
	if parsed.LeadingCD != "" {
		if !jailWorkCD(parsed.LeadingCD) || !resolvesInside(parsed.LeadingCD, cwd, ws) {
			return nil, nil, nil, false
		}
		if len(ops) == 0 || ops[0] != "&&" || len(parts) == 0 || len(parts[0].Argv) == 0 || baseName(parts[0].Argv[0]) != "cd" {
			return nil, nil, nil, false
		}
		audit = append(audit, AuditPart{Argv: append([]string(nil), parts[0].Argv...), Raw: parts[0].Raw, Guard: "cd"})
		parts = parts[1:]
		cwd = hostAbs(parsed.LeadingCD, cwd, ws)
	}
	if len(parts) == 0 || len(parts) != len(in.Parts) {
		return nil, nil, nil, false
	}
	var repos []string
	var resolve func(string) (string, bool)
	if e != nil {
		resolve = e.resolver
		if b, found := e.bots[req.BotID]; found {
			repos = b.Repos
		}
	}
	for i, p := range parts {
		if !argvEqual(p.Argv, in.Parts[i].Argv) {
			return nil, nil, nil, false
		}
		ro := readonlyPart(p.Argv, cwd, ws)
		lvl := in.Parts[i].Level
		cls := classifyArgv(p.Argv, cwd, ws, repos, resolve)
		if Rank(cls.Level) > Rank(lvl) {
			lvl = cls.Level
		}
		elig := cls.Eligible && !cls.Hard && lvl != LevelCritical
		if !commandMayAllow(inspected{Literal: true, Eligible: elig, Level: lvl, Argv: p.Argv}) {
			elig = false
		}
		guard := "ineligible"
		switch {
		case lvl == LevelCritical:
			guard = "critical"
			elig = false
		case ro:
			guard = "readonly"
		case elig:
			guard = "eligible"
		}
		pieces = append(pieces, compoundPiece{Readonly: ro, Eligible: elig, Level: lvl})
		wire = append(wire, DecisionPart{Argv: append([]string(nil), p.Argv...), Readonly: ro})
		audit = append(audit, AuditPart{Argv: append([]string(nil), p.Argv...), Raw: p.Raw, Guard: guard})
	}
	return pieces, wire, audit, true
}
