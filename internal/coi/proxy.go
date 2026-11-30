package coi

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/PixnBits/local-grok-bots/internal/policy"
)

// egressToken is the bearer for one request. It is not logged.
type egressToken struct{}

// Egress is the host-side reverse proxy. The jail speaks plain HTTP to a
// loopback forwarder; this process dials TLS to the allowlisted host and
// sets Authorization. A CONNECT proxy would hide that header inside TLS,
// so it cannot inject the credential.
type Egress struct {
	dir         string
	sock        string
	ln          net.Listener
	unixLn      net.Listener
	srv         *http.Server
	token       string
	bearer      func() (string, error)
	hosts       map[string]bool
	first       string
	prefixes    []string
	requireGate bool
	gateMu      sync.Mutex
	gates       map[string]gateBinding
	// onAudit records one request. Headers and bodies are not passed.
	// suppressed counts 403 rows omitted since the previous 403 row.
	onAudit func(botID, runID, path string, status int, suppressed int, reason string)
	// onRefuse records a request refused because its body could not be
	// filtered. The reason is a fixed label. Headers and bodies are not passed.
	onRefuse func(botID, runID, path, reason string)
	// onStrip records non-function tools removed from a model request.
	// removed is tool types only. source is managed, local, bot, default, or no_net.
	onStrip func(botID, runID, path string, removed []string, source string)
	// serverTools is the allow list for a net-granted bot. A nil function
	// denies every non-function type. The callback must not expect a body.
	serverTools func(botID string) (allow []string, source string)
	routeBot    string
	routeRun    string
	denyMu      sync.Mutex
	denyAt      []time.Time
	suppressed  int
}

// denyAuditLimit is how many 403 rows one proxy writes per second.
var denyAuditLimit = 20

// gateBinding is the bot and run a placeholder bearer was admitted for.
// net is that bot's net grant. Without it every non-function tool is stripped.
type gateBinding struct {
	botID string
	runID string
	net   bool
}

// Refusal labels for a filtered request. They name the failure, not the body.
// duplicate_key means an object key was repeated at any nesting level.
// unparsed means the body was not JSON, was invalid, or could not be decoded.
const (
	refuseUnparsed     = "unparsed"
	refuseDuplicateKey = "duplicate_key"
	refuseServerTool   = "server_tool"
	// refuseToolsKey is a top-level key that equals tools or tool_choice
	// ignoring case but is not that exact spelling. It is not forwarded.
	refuseToolsKey = "tools_key"
)

// maxModelBody is how much of a model request is inspected. A larger body
// is refused.
const maxModelBody = 32 << 20

// errSocketPathTooLong is a pathname socket path that does not fit.
var errSocketPathTooLong = errors.New("socket path is too long")

// maxUnixSockPath is the longest pathname a Linux unix socket accepts.
// sun_path holds 108 bytes including the trailing NUL.
const maxUnixSockPath = 107

// listenUnixPath binds a pathname socket. A pathname socket path is too long
// when it does not fit in sun_path.
func listenUnixPath(sock string) (net.Listener, error) {
	if len(sock) > maxUnixSockPath {
		return nil, errSocketPathTooLong
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		if errors.Is(err, syscall.ENAMETOOLONG) || (errors.Is(err, syscall.EINVAL) && len(sock) >= 104) {
			return nil, errSocketPathTooLong
		}
		return nil, err
	}
	return ln, nil
}

// StartEgress listens on a unix socket in a private 0700 directory under parent.
// prefixes nil means policy.DefaultProxyPathPrefix (/v1). An empty non-nil
// list allows no path. trip, when set, replaces the outbound transport (tests).
func StartEgress(parent string, hosts, prefixes []string, token string, trip http.RoundTripper) (*Egress, error) {
	if token == "" || len(hosts) == 0 {
		return nil, ErrProxyUnavailable
	}
	resolved, err := resolvePrefixes(prefixes)
	if err != nil {
		return nil, ErrProxyUnavailable
	}
	parent = filepath.Clean(parent)
	if !filepath.IsAbs(parent) {
		return nil, ErrProxyUnavailable
	}
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, ErrProxyUnavailable
	}
	if err := os.Chmod(parent, 0o700); err != nil {
		return nil, ErrProxyUnavailable
	}
	dir, err := os.MkdirTemp(parent, "call-")
	if err != nil {
		return nil, ErrProxyUnavailable
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, ErrProxyUnavailable
	}
	allow := map[string]bool{}
	var first string
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if first == "" {
			first = h
		}
		allow[h] = true
	}
	if first == "" || !allow[first] {
		_ = os.RemoveAll(dir)
		return nil, ErrProxyUnavailable
	}
	sock := filepath.Join(dir, "sock")
	ln, err := listenUnixPath(sock)
	if err != nil {
		_ = os.RemoveAll(dir)
		if errors.Is(err, errSocketPathTooLong) {
			return nil, errSocketPathTooLong
		}
		return nil, ErrProxyUnavailable
	}
	_ = os.Chmod(sock, 0o600)
	eg := &Egress{dir: dir, sock: sock, ln: ln, token: token, hosts: allow, first: first, prefixes: resolved}
	eg.serve(trip)
	return eg, nil
}

// StartLoopback listens on 127.0.0.1 and serves the same reverse proxy as
// StartEgress. bearer is called per accepted request and is not logged.
// The listener injects that bearer only after Admit has registered the
// presented placeholder for this bot run. Any other client is rejected.
// The Grok CLI speaks HTTP, so the chat client needs a TCP origin. The Grok
// jail does not share the host network. ListenUnix publishes this same proxy
// on a unix socket the jail bind-mounts. This TCP listener stays for host-side
// callers.
func StartLoopback(hosts, prefixes []string, bearer func() (string, error), trip http.RoundTripper) (*Egress, error) {
	if bearer == nil || len(hosts) == 0 {
		return nil, ErrProxyUnavailable
	}
	if _, err := bearer(); err != nil {
		return nil, ErrProxyUnavailable
	}
	resolved, err := resolvePrefixes(prefixes)
	if err != nil {
		return nil, ErrProxyUnavailable
	}
	allow := map[string]bool{}
	var first string
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if first == "" {
			first = h
		}
		allow[h] = true
	}
	if first == "" || !allow[first] {
		return nil, ErrProxyUnavailable
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, ErrProxyUnavailable
	}
	tcp, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcp.IP == nil || !tcp.IP.IsLoopback() {
		_ = ln.Close()
		return nil, ErrProxyUnavailable
	}
	eg := &Egress{ln: ln, bearer: bearer, hosts: allow, first: first, prefixes: resolved, requireGate: true}
	eg.serve(trip)
	return eg, nil
}

// Admit registers one placeholder bearer for one bot and one run, with no
// net grant. The loopback proxy replaces that bearer only when the request
// names the same bot and run. Every other bearer is rejected, including the
// well-known placeholder. The returned function removes it and is safe to
// call more than once. A unix-socket proxy does not consult this set.
func (e *Egress) Admit(botID, runID, secret string) func() {
	return e.admitGate(botID, runID, secret, false)
}

// AdmitNet is Admit with the bot's net grant. Without that grant the
// loopback proxy strips every non-function tool from a model request.
// With that grant it keeps only the types the server-tools policy allows.
func (e *Egress) AdmitNet(botID, runID, secret string, net bool) func() {
	return e.admitGate(botID, runID, secret, net)
}

func (e *Egress) admitGate(botID, runID, secret string, net bool) func() {
	if e == nil || !e.requireGate || !acceptableGate(secret) || !SafeRouteID(botID) || !SafeRouteID(runID) {
		return func() {}
	}
	e.gateMu.Lock()
	if e.gates == nil {
		e.gates = map[string]gateBinding{}
	}
	e.gates[secret] = gateBinding{botID: botID, runID: runID, net: net}
	e.gateMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			if e == nil {
				return
			}
			e.gateMu.Lock()
			delete(e.gates, secret)
			e.gateMu.Unlock()
		})
	}
}

// SetAudit registers the request record. suppressed is how many 403 rows
// were omitted since the previous 403 row. It is zero for other statuses.
// A nil function disables it. The callback must not expect headers, a body,
// or the presented bearer.
func (e *Egress) SetAudit(fn func(botID, runID, path string, status int, suppressed int, reason string)) {
	if e == nil {
		return
	}
	e.gateMu.Lock()
	e.onAudit = fn
	e.gateMu.Unlock()
}

// SetRefuseAudit registers the body-refusal record. The reason is
// unparsed, duplicate_key, server_tool, or tools_key. A nil function disables it.
// The callback must not expect headers, a body, or the presented bearer.
func (e *Egress) SetRefuseAudit(fn func(botID, runID, path, reason string)) {
	if e == nil {
		return
	}
	e.gateMu.Lock()
	e.onRefuse = fn
	e.gateMu.Unlock()
}

// SetStripAudit registers the record written when non-function tools are
// removed. removed is tool types. source is managed, local, bot, default,
// or no_net. A nil function disables it. The callback must not expect
// headers, a body, or the presented bearer.
func (e *Egress) SetStripAudit(fn func(botID, runID, path string, removed []string, source string)) {
	if e == nil {
		return
	}
	e.gateMu.Lock()
	e.onStrip = fn
	e.gateMu.Unlock()
}

// SetServerTools registers the allow list for a net-granted bot. allow is
// the non-function types that may stay. source is managed, local, bot, or
// default. A nil function denies every non-function type. The callback
// must not expect a body.
func (e *Egress) SetServerTools(fn func(botID string) (allow []string, source string)) {
	if e == nil {
		return
	}
	e.gateMu.Lock()
	e.serverTools = fn
	e.gateMu.Unlock()
}

// BindRoute sets the bot and run recorded for unix-socket requests.
func (e *Egress) BindRoute(botID, runID string) {
	if e == nil {
		return
	}
	e.gateMu.Lock()
	e.routeBot = botID
	e.routeRun = runID
	e.gateMu.Unlock()
}

func (e *Egress) note(botID, runID, path string, status int, reason string) {
	if e == nil {
		return
	}
	e.gateMu.Lock()
	fn := e.onAudit
	if botID == "" {
		botID = e.routeBot
	}
	if runID == "" {
		runID = e.routeRun
	}
	e.gateMu.Unlock()
	if fn == nil {
		return
	}
	suppressed := 0
	if status == http.StatusForbidden {
		ok, n := e.allowDenyAudit()
		if !ok {
			return
		}
		suppressed = n
	}
	if reason != "probe" {
		reason = ""
	}
	fn(botID, runID, path, status, suppressed, reason)
}

func (e *Egress) noteRefuse(botID, runID, path, reason string) {
	if e == nil {
		return
	}
	switch reason {
	case refuseUnparsed, refuseDuplicateKey, refuseServerTool, refuseToolsKey:
	default:
		reason = refuseServerTool
	}
	e.gateMu.Lock()
	fn := e.onRefuse
	if botID == "" {
		botID = e.routeBot
	}
	if runID == "" {
		runID = e.routeRun
	}
	e.gateMu.Unlock()
	if fn == nil {
		return
	}
	fn(botID, runID, path, reason)
}

func (e *Egress) noteStrip(botID, runID, path string, removed []string, source string) {
	if e == nil || len(removed) == 0 {
		return
	}
	switch source {
	case sourceManaged, sourceLocal, sourceBot, sourceDefault, sourceNoNet:
	default:
		source = sourceDefault
	}
	removed = uniqueToolTypes(removed)
	if len(removed) == 0 {
		return
	}
	e.gateMu.Lock()
	fn := e.onStrip
	if botID == "" {
		botID = e.routeBot
	}
	if runID == "" {
		runID = e.routeRun
	}
	e.gateMu.Unlock()
	if fn == nil {
		return
	}
	fn(botID, runID, path, removed, source)
}

// serverToolAllow is the non-function types a model request may keep.
// A bot without a net grant keeps none. The source names that decision.
func (e *Egress) serverToolAllow(presented, botID string) ([]string, string) {
	if e == nil || !e.grantedNet(presented) {
		return nil, sourceNoNet
	}
	e.gateMu.Lock()
	fn := e.serverTools
	e.gateMu.Unlock()
	if fn == nil {
		return nil, sourceDefault
	}
	allow, source := fn(botID)
	switch source {
	case sourceManaged, sourceLocal, sourceBot, sourceDefault:
		return allow, source
	default:
		return nil, sourceDefault
	}
}

// grantedNet reports whether the presented bearer was admitted with a net grant.
func (e *Egress) grantedNet(presented string) bool {
	if e == nil || presented == "" {
		return false
	}
	e.gateMu.Lock()
	defer e.gateMu.Unlock()
	net := 0
	pb := []byte(presented)
	for secret, g := range e.gates {
		match := subtle.ConstantTimeCompare(pb, []byte(secret))
		bit := 0
		if g.net {
			bit = 1
		}
		net |= match & bit
	}
	return net == 1
}

// allowDenyAudit reports whether this 403 may be recorded. The count is how
// many 403 rows were skipped since the last recorded 403.
func (e *Egress) allowDenyAudit() (bool, int) {
	if e == nil {
		return false, 0
	}
	limit := denyAuditLimit
	if limit < 1 {
		return false, 0
	}
	e.denyMu.Lock()
	defer e.denyMu.Unlock()
	now := time.Now()
	cut := now.Add(-time.Second)
	n := 0
	for _, t := range e.denyAt {
		if t.After(cut) {
			e.denyAt[n] = t
			n++
		}
	}
	e.denyAt = e.denyAt[:n]
	if len(e.denyAt) >= limit {
		e.suppressed++
		return false, 0
	}
	skipped := e.suppressed
	e.suppressed = 0
	e.denyAt = append(e.denyAt, now)
	return true, skipped
}

func (e *Egress) admits(botID, runID, presented string) bool {
	if e == nil || presented == "" || botID == "" || runID == "" {
		return false
	}
	e.gateMu.Lock()
	defer e.gateMu.Unlock()
	ok := 0
	pb := []byte(presented)
	bb := []byte(botID)
	rb := []byte(runID)
	for secret, g := range e.gates {
		match := subtle.ConstantTimeCompare(pb, []byte(secret))
		botOK := subtle.ConstantTimeCompare(bb, []byte(g.botID))
		runOK := subtle.ConstantTimeCompare(rb, []byte(g.runID))
		ok |= match & botOK & runOK
	}
	return ok == 1
}

// SafeRouteID reports whether id can be one path segment of a proxy route.
func SafeRouteID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

func acceptableGate(s string) bool {
	if len(s) < 16 || len(s) > 128 || s == PlaceholderToken {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

func presentedBearer(r *http.Request) string {
	if r == nil {
		return ""
	}
	h := r.Header.Get("Authorization")
	const prefix = "bearer "
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(h[len(prefix):])
}

func (e *Egress) serve(trip http.RoundTripper) {
	var transport http.RoundTripper = allowTransport(e.hosts)
	if trip != nil {
		transport = trip
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(&url.URL{Scheme: "https", Host: e.first})
			pr.Out.Host = e.first
			keepForwardHeaders(pr.Out.Header)
			tok, _ := pr.In.Context().Value(egressToken{}).(string)
			if tok == "" {
				tok = e.token
			}
			if tok != "" {
				pr.Out.Header.Set("Authorization", "Bearer "+tok)
			}
		},
		Transport: transport,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
	e.srv = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			botID, runID, norm, fwd, ok := e.prepare(r)
			if !ok || fwd == nil {
				http.Error(w, "forbidden", http.StatusForbidden)
				reason := ""
				if probeRequest(r, botID, runID, norm) {
					reason = "probe"
				}
				e.note(botID, runID, norm, http.StatusForbidden, reason)
				return
			}
			if e.requireGate && !e.admits(botID, runID, presentedBearer(r)) {
				http.Error(w, "forbidden", http.StatusForbidden)
				e.note(botID, runID, norm, http.StatusForbidden, "")
				return
			}
			if e.requireGate {
				presented := presentedBearer(r)
				removed, source, reason := filterServerTools(fwd, func() ([]string, string) {
					return e.serverToolAllow(presented, botID)
				})
				if reason != "" {
					http.Error(w, "forbidden", http.StatusForbidden)
					e.noteRefuse(botID, runID, norm, reason)
					e.note(botID, runID, norm, http.StatusForbidden, "")
					return
				}
				if len(removed) > 0 {
					e.noteStrip(botID, runID, norm, removed, source)
				}
			}
			tok, err := e.currentToken()
			if err != nil || tok == "" {
				http.Error(w, "proxy is not available", http.StatusServiceUnavailable)
				e.note(botID, runID, norm, http.StatusServiceUnavailable, "")
				return
			}
			sw := &statusWriter{ResponseWriter: w}
			proxy.ServeHTTP(sw, fwd.WithContext(context.WithValue(fwd.Context(), egressToken{}, tok)))
			e.note(botID, runID, norm, sw.status(), "")
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { _ = e.srv.Serve(e.ln) }()
}

// statusWriter records the response status. Unwrap lets the reverse proxy flush.
type statusWriter struct {
	http.ResponseWriter
	code int
	set  bool
}

func (s *statusWriter) WriteHeader(code int) {
	if s.set {
		return
	}
	s.set = true
	s.code = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(p []byte) (int, error) {
	if !s.set {
		s.WriteHeader(http.StatusOK)
	}
	return s.ResponseWriter.Write(p)
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *statusWriter) status() int {
	if !s.set || s.code == 0 {
		return http.StatusOK
	}
	return s.code
}

func (e *Egress) currentToken() (string, error) {
	if e == nil {
		return "", ErrProxyUnavailable
	}
	if e.bearer != nil {
		tok, err := e.bearer()
		if err != nil || tok == "" {
			return "", ErrProxyUnavailable
		}
		return tok, nil
	}
	if e.token == "" {
		return "", ErrProxyUnavailable
	}
	return e.token, nil
}

// Base is the loopback origin, with no path. It is empty for a unix-socket proxy.
func (e *Egress) Base() string {
	if e == nil || e.ln == nil || e.ln.Addr() == nil || e.ln.Addr().Network() != "tcp" {
		return ""
	}
	return "http://" + e.ln.Addr().String()
}

func (e *Egress) Sock() string {
	if e == nil {
		return ""
	}
	e.gateMu.Lock()
	defer e.gateMu.Unlock()
	return e.sock
}

// ListenUnix serves this proxy on a second listener: a mode-0600 socket named
// sock in a 0700 directory under parent. The filename does not end in .sock.
// A second call keeps the first socket. The TCP listener, when there is one,
// keeps serving.
func (e *Egress) ListenUnix(parent string) error {
	if e == nil || e.srv == nil {
		return ErrProxyUnavailable
	}
	parent = filepath.Clean(parent)
	if !filepath.IsAbs(parent) {
		return ErrProxyUnavailable
	}
	e.gateMu.Lock()
	defer e.gateMu.Unlock()
	if e.sock != "" {
		return nil
	}
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return ErrProxyUnavailable
	}
	if err := os.Chmod(parent, 0o700); err != nil {
		return ErrProxyUnavailable
	}
	dir, err := os.MkdirTemp(parent, "call-")
	if err != nil {
		return ErrProxyUnavailable
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return ErrProxyUnavailable
	}
	sock := filepath.Join(dir, "sock")
	ln, err := listenUnixPath(sock)
	if err != nil {
		_ = os.RemoveAll(dir)
		if errors.Is(err, errSocketPathTooLong) {
			return errSocketPathTooLong
		}
		return ErrProxyUnavailable
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
		return ErrProxyUnavailable
	}
	e.dir = dir
	e.sock = sock
	e.unixLn = ln
	go func() { _ = e.srv.Serve(ln) }()
	return nil
}

func (e *Egress) Close() {
	if e == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if e.srv != nil {
		_ = e.srv.Shutdown(ctx)
	}
	if e.ln != nil {
		_ = e.ln.Close()
	}
	if e.unixLn != nil {
		_ = e.unixLn.Close()
	}
	if e.dir != "" {
		_ = os.RemoveAll(e.dir)
	}
}

func (e *Egress) prepare(r *http.Request) (botID, runID, path string, fwd *http.Request, ok bool) {
	if e == nil || r == nil {
		return "", "", "", nil, false
	}
	if !e.requireGate {
		p := ""
		if r.URL != nil {
			p, _ = normalizeProxyPath(r.URL.Path)
		}
		if e.allowRequest(r) && e.allowPath(r) {
			return "", "", p, r, true
		}
		return "", "", p, nil, false
	}
	if r.URL == nil {
		return "", "", "", nil, false
	}
	botID, runID, rest, split := splitBotRun(r.URL.Path)
	if !split {
		// Keep the path that was requested. An unroutable check used to be
		// audited as an empty path because the route split discarded it.
		raw := r.URL.Path
		return "", "", raw, nil, false
	}
	norm, normOK := normalizeProxyPath(rest)
	if !normOK {
		return botID, runID, "", nil, false
	}
	fwd = requestWithPath(r, norm)
	if !e.allowRequest(fwd) || !e.allowPath(fwd) {
		return botID, runID, norm, nil, false
	}
	return botID, runID, norm, fwd, true
}

// probeRequest is the unauthenticated client check that does not name a
// bot or a run: CONNECT, PRI, or a path of "", "/", or "*". A request
// that names some other path stays unlabeled so a scan is not called a probe.
func probeRequest(r *http.Request, botID, runID, path string) bool {
	if r == nil || botID != "" || runID != "" || presentedBearer(r) != "" {
		return false
	}
	switch r.Method {
	case http.MethodConnect, "PRI":
		return true
	}
	switch path {
	case "", "/", "*":
		return true
	}
	return false
}

func splitBotRun(p string) (botID, runID, rest string, ok bool) {
	const bots = "/bots/"
	if !strings.HasPrefix(p, bots) {
		return "", "", "", false
	}
	botID, after, found := strings.Cut(p[len(bots):], "/")
	if !found || !SafeRouteID(botID) {
		return "", "", "", false
	}
	const runs = "runs/"
	if !strings.HasPrefix(after, runs) {
		return "", "", "", false
	}
	runID, tail, found := strings.Cut(after[len(runs):], "/")
	if !found || !SafeRouteID(runID) || tail == "" {
		return "", "", "", false
	}
	return botID, runID, "/" + tail, true
}

func requestWithPath(r *http.Request, path string) *http.Request {
	c := r.Clone(r.Context())
	u := *c.URL
	u.Path = path
	u.RawPath = ""
	c.URL = &u
	if u.RawQuery == "" {
		c.RequestURI = path
	} else {
		c.RequestURI = path + "?" + u.RawQuery
	}
	return c
}

func (e *Egress) allowRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	hosts := []string{}
	if r.Host != "" {
		hosts = append(hosts, r.Host)
	}
	if r.URL != nil && r.URL.Host != "" && r.URL.Host != r.Host {
		hosts = append(hosts, r.URL.Host)
	}
	if len(hosts) == 0 {
		return e.hosts[e.first]
	}
	for _, host := range hosts {
		host = strings.ToLower(host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host == "" || host == "127.0.0.1" || host == "localhost" || host == "::1" {
			continue
		}
		if !e.hosts[host] {
			return false
		}
	}
	return e.hosts[e.first]
}

func resolvePrefixes(in []string) ([]string, error) {
	if in == nil {
		return []string{policy.DefaultProxyPathPrefix}, nil
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, p := range in {
		n, ok := normalizeProxyPath(p)
		if !ok || n == "/" {
			return nil, ErrProxyUnavailable
		}
		if seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out, nil
}

func (e *Egress) allowPath(r *http.Request) bool {
	if e == nil || r == nil || queryTraversal(r) {
		return false
	}
	cands := pathCandidates(r)
	if len(cands) == 0 || len(e.prefixes) == 0 {
		return false
	}
	var norm string
	for i, c := range cands {
		n, ok := normalizeProxyPath(c)
		if !ok {
			return false
		}
		if i == 0 {
			norm = n
			continue
		}
		if n != norm {
			return false
		}
	}
	for _, p := range e.prefixes {
		if norm == p || strings.HasPrefix(norm, p+"/") {
			return true
		}
	}
	return false
}

func pathCandidates(r *http.Request) []string {
	var out []string
	if r.RequestURI != "" {
		out = append(out, r.RequestURI)
	}
	if r.URL != nil {
		if r.URL.RawPath != "" {
			out = append(out, r.URL.RawPath)
		}
		if r.URL.Path != "" {
			out = append(out, r.URL.Path)
		}
	}
	return out
}

// normalizeProxyPath returns a decoded absolute path with no dot segments,
// empty segments, or encoded separators. ok is false for traversal.
func normalizeProxyPath(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", false
		}
		if u.RawPath != "" {
			raw = u.RawPath
		} else if u.EscapedPath() != "" {
			raw = u.EscapedPath()
		} else {
			raw = u.Path
		}
	}
	cur := raw
	for i := 0; i < 4; i++ {
		if badProxyPath(cur) {
			return "", false
		}
		if !strings.Contains(cur, "%") {
			break
		}
		next, err := url.PathUnescape(cur)
		if err != nil || next == cur {
			if err != nil {
				return "", false
			}
			break
		}
		cur = next
	}
	if strings.Contains(cur, "%") || badProxyPath(cur) {
		return "", false
	}
	trimmed := strings.TrimRight(cur, "/")
	if trimmed == "" {
		trimmed = "/"
	}
	if path.Clean(trimmed) != trimmed {
		return "", false
	}
	return trimmed, true
}

// forwardHeaders are copied from the caller. Authorization is not one of
// them; the proxy sets that itself. Names match without regard to case.
var forwardHeaders = map[string]bool{
	"content-type":             true,
	"content-length":           true,
	"accept":                   true,
	"accept-encoding":          true,
	"user-agent":               true,
	"x-grok-model-override":    true,
	"x-grok-client-version":    true,
	"x-grok-client-mode":       true,
	"x-grok-client-identifier": true,
	"x-grok-experiments":       true,
	"x-grok-conv-id":           true,
	"x-grok-req-id":            true,
	"x-grok-session-id":        true,
	"x-grok-agent-id":          true,
	"x-grok-turn-id":           true,
	"x-grok-transient-retry":   true,
}

func keepForwardHeaders(h http.Header) {
	if len(h) == 0 {
		return
	}
	var drop []string
	for k := range h {
		if !forwardHeaders[strings.ToLower(strings.TrimSpace(k))] {
			drop = append(drop, k)
		}
	}
	for _, k := range drop {
		delete(h, k)
		h.Del(k)
	}
}

func queryTraversal(r *http.Request) bool {
	if r == nil {
		return false
	}
	var qs []string
	if r.URL != nil && r.URL.RawQuery != "" {
		qs = append(qs, r.URL.RawQuery)
	}
	if r.RequestURI != "" {
		if i := strings.IndexByte(r.RequestURI, '?'); i >= 0 {
			q := r.RequestURI[i+1:]
			if j := strings.IndexByte(q, '#'); j >= 0 {
				q = q[:j]
			}
			qs = append(qs, q)
		}
	}
	for _, q := range qs {
		if badQuery(q) {
			return true
		}
	}
	return false
}

func badQuery(q string) bool {
	cur := q
	for i := 0; i < 3; i++ {
		if strings.Contains(cur, "..") {
			return true
		}
		lower := strings.ToLower(cur)
		if strings.Contains(lower, "%2e%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
			return true
		}
		next, err := url.QueryUnescape(cur)
		if err != nil || next == cur {
			return false
		}
		cur = next
		if strings.ContainsAny(cur, `/\`) {
			return true
		}
	}
	return strings.Contains(cur, "..")
}

func badProxyPath(s string) bool {
	if s == "" || !strings.HasPrefix(s, "/") || strings.ContainsAny(s, "\\?#\x00") {
		return true
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") {
		return true
	}
	if strings.Contains(s, "//") {
		return true
	}
	for _, seg := range strings.Split(strings.TrimRight(s, "/"), "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func allowTransport(allow map[string]bool) *http.Transport {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		base = &http.Transport{}
	}
	tr := base.Clone()
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialAllowlisted(ctx, network, addr, allow)
	}
	return tr
}

func dialAllowlisted(ctx context.Context, network, addr string, allow map[string]bool) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if !allow[strings.ToLower(host)] {
		return nil, errors.New("host is not allowlisted")
	}
	var d net.Dialer
	d.Timeout = 15 * time.Second
	return d.DialContext(ctx, network, addr)
}

func restoreBody(r *http.Request, body []byte) {
	if r == nil {
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	r.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
	r.TransferEncoding = nil
}
