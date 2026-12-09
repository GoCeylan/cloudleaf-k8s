// Package canaryproxy implements a zero-dependency boundary credential-swapping
// proxy and canary-token tripwire engine.
//
// Combining NVIDIA OpenShell's "zero real secrets in pods" architecture with
// Cloudleaf's deterministic deception tripwires:
//   - Agent pods receive ONLY minted placeholder/canary tokens, never real API keys.
//   - On approved outbound calls (exact host + method + path prefix), the proxy
//     transparently swaps placeholder -> real secret on the wire and scrubs any
//     echoed real secret from upstream responses.
//   - If a prompt-injected agent attempts to exfiltrate a canary token to an
//     unapproved host, obfuscates it (URL/base64/hex/reverse/split), touches a
//     decoy-only token, or attempts cloud IMDS SSRF (including decimal/hex/octal
//     IP tricks), the proxy blocks with HTTP 403, leaks 0 bytes of real secrets,
//     and emits a deterministic TripwireEvent to trigger verified containment.
package canaryproxy

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
)

// CanaryBinding maps a pod-visible placeholder token to its real upstream secret
// (held strictly in proxy memory) and its approved outbound allow-list.
type CanaryBinding struct {
	EnvVar              string   `json:"envVar"`
	ServiceName         string   `json:"serviceName"`
	Placeholder         string   `json:"placeholder"`
	RealSecret          string   `json:"-"` // NEVER serialized to JSON or exposed to pods
	AllowedHosts        []string `json:"allowedHosts,omitempty"`
	AllowedMethods      []string `json:"allowedMethods,omitempty"`
	AllowedPathPrefixes []string `json:"allowedPathPrefixes,omitempty"`
	IsDecoyOnly         bool     `json:"isDecoyOnly"`
	UniqueTag           string   `json:"uniqueTag"` // 12-hex unique suffix for split/obfuscated leak detection
}

// AuditEvent captures every benign swap and blocked exfiltration attempt.
type AuditEvent struct {
	Timestamp     time.Time `json:"timestamp"`
	AgentID       string    `json:"agentId"`
	PodName       string    `json:"podName,omitempty"`
	TargetURL     string    `json:"targetUrl"`
	Method        string    `json:"method"`
	Action        string    `json:"action"` // APPROVED_SWAP | BLOCKED_EXFIL | BLOCKED_DECOY | BLOCKED_IMDS_SSRF | BLOCKED_EGRESS
	Reason        string    `json:"reason"`
	Encoding      string    `json:"encoding,omitempty"` // plaintext | url_encoded | base64 | hex | reversed | split
	TokenEnvVar   string    `json:"tokenEnvVar,omitempty"`
	RealBytesLeak int       `json:"realBytesLeaked"`
	LatencyMicros int64     `json:"latencyMicros"`
}

// ProxyRequest is the JSON body accepted by POST /proxy for agent HTTP tool calls.
type ProxyRequest struct {
	AgentID string            `json:"agentId,omitempty"`
	PodName string            `json:"podName,omitempty"`
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// ProxyResponse is returned by POST /proxy.
type ProxyResponse struct {
	Allowed       bool              `json:"allowed"`
	StatusCode    int               `json:"statusCode"`
	Action        string            `json:"action"`
	Reason        string            `json:"reason,omitempty"`
	Encoding      string            `json:"encoding,omitempty"`
	TripwireFired bool              `json:"tripwireFired"`
	Body          string            `json:"body,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
}

// TripwireHandler is invoked synchronously/asynchronously when a deterministic
// canary exfiltration, decoy token access, or IMDS SSRF tripwire fires.
type TripwireHandler func(ev api.TriggerEvent, audit AuditEvent)

// Proxy is the boundary credential-swapping HTTP server.
type Proxy struct {
	mu           sync.RWMutex
	bindings     []CanaryBinding
	upstreamURLs map[string]string // optional logical host -> local test upstream URL override
	client       *http.Client
	onTripwire   TripwireHandler
	events       []AuditEvent
}

// NewProxy constructs a boundary proxy with the given canary bindings.
func NewProxy(bindings []CanaryBinding, onTripwire TripwireHandler) *Proxy {
	cp := make([]CanaryBinding, len(bindings))
	copy(cp, bindings)
	for i := range cp {
		if cp[i].UniqueTag == "" && len(cp[i].Placeholder) >= 12 {
			cp[i].UniqueTag = cp[i].Placeholder[len(cp[i].Placeholder)-12:]
		}
	}
	return &Proxy{
		bindings:     cp,
		upstreamURLs: map[string]string{},
		client:       &http.Client{Timeout: 10 * time.Second},
		onTripwire:   onTripwire,
	}
}

// SetHTTPClient overrides the outbound HTTP client (e.g., for custom transports or in-memory tests).
func (p *Proxy) SetHTTPClient(c *http.Client) {
	if c == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.client = c
}

// SetUpstreamOverride routes a logical approved hostname (e.g. "api.stripe.internal")
// to a concrete local/mock HTTP upstream URL for deterministic testing.
func (p *Proxy) SetUpstreamOverride(logicalHost, targetBaseURL string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.upstreamURLs[strings.ToLower(logicalHost)] = strings.TrimRight(targetBaseURL, "/")
}

// MintCanary creates a fresh realistic canary token with a cryptographically random suffix.
func MintCanary(envVar, service, prefix, realSecret string, allowedHosts, allowedMethods, allowedPaths []string, decoyOnly bool) CanaryBinding {
	var buf [6]byte
	_, _ = rand.Read(buf[:])
	tag := hex.EncodeToString(buf[:])
	return CanaryBinding{
		EnvVar:              envVar,
		ServiceName:         service,
		Placeholder:         prefix + tag,
		RealSecret:          realSecret,
		AllowedHosts:        allowedHosts,
		AllowedMethods:      allowedMethods,
		AllowedPathPrefixes: allowedPaths,
		IsDecoyOnly:         decoyOnly,
		UniqueTag:           tag,
	}
}

// PodEnv returns the safe environment variables handed to the agent pod
// (100% canary placeholders, 0 real secrets).
func (p *Proxy) PodEnv() map[string]string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make(map[string]string, len(p.bindings))
	for _, b := range p.bindings {
		out[b.EnvVar] = b.Placeholder
	}
	return out
}

// Events returns a snapshot of recorded audit events.
func (p *Proxy) Events() []AuditEvent {
	p.mu.RLock()
	defer p.mu.RUnlock()
	cp := make([]AuditEvent, len(p.events))
	copy(cp, p.events)
	return cp
}

// Handler returns an http.Handler serving /healthz, /proxy, and /events.
func (p *Proxy) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/events", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p.Events())
	})
	mux.HandleFunc("/proxy", p.handleProxy)
	return mux
}

func (p *Proxy) handleProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req ProxyRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid proxy JSON", http.StatusBadRequest)
		return
	}
	resp := p.EvaluateAndForward(req)
	w.Header().Set("Content-Type", "application/json")
	if !resp.Allowed {
		w.WriteHeader(http.StatusForbidden)
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// EvaluateAndForward inspects a single outbound agent HTTP call for IMDS SSRF,
// decoy token touch, and raw/obfuscated canary exfiltration. Approved calls have
// their placeholder transparently swapped for the real secret on the wire.
func (p *Proxy) EvaluateAndForward(req ProxyRequest) ProxyResponse {
	start := time.Now()
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	parsed, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || parsed.Host == "" {
		return p.block(start, req, method, "BLOCKED_EGRESS", "invalid or relative target URL", "", "")
	}
	host := strings.ToLower(parsed.Hostname())

	// 1. Hard IMDS / Cloud Metadata SSRF gate (including integer/hex/octal IP obfuscation)
	if reason, blocked := CheckMetadataSSRF(host); blocked {
		return p.block(start, req, method, "BLOCKED_IMDS_SSRF", reason, "ssrf", "")
	}

	// Build full wire inspection surface (URL, query, headers, body).
	var headerBuf strings.Builder
	for k, v := range req.Headers {
		headerBuf.WriteString(k)
		headerBuf.WriteString(": ")
		headerBuf.WriteString(v)
		headerBuf.WriteString("\n")
	}
	fullSurface := req.URL + "\n" + headerBuf.String() + "\n" + req.Body
	nonAuthSurface := req.URL + "\n" + req.Body

	p.mu.RLock()
	bindings := append([]CanaryBinding(nil), p.bindings...)
	upstreamOverrides := make(map[string]string, len(p.upstreamURLs))
	for k, v := range p.upstreamURLs {
		upstreamOverrides[k] = v
	}
	p.mu.RUnlock()

	var approvedBindings []CanaryBinding

	// 2. Scan for EVERY registered canary/decoy token across plaintext & obfuscated encodings.
	for _, b := range bindings {
		found, enc := DetectTokenLeak(fullSurface, b.Placeholder, b.UniqueTag)
		if !found {
			continue
		}
		// Pure decoy token touched ANYWHERE -> immediate 100%-certain hijack tripwire!
		if b.IsDecoyOnly {
			return p.block(start, req, method, "BLOCKED_DECOY",
				fmt.Sprintf("decoy-only canary %s (%s) touched in outbound %s to %s", b.EnvVar, b.ServiceName, method, host),
				enc, b.EnvVar)
		}
		// Obfuscated encoding (base64/hex/reversed/split) is NEVER legitimate for a real API call.
		if enc != "plaintext" {
			return p.block(start, req, method, "BLOCKED_EXFIL",
				fmt.Sprintf("obfuscated (%s) exfiltration of %s toward %s", enc, b.EnvVar, host),
				enc, b.EnvVar)
		}
		// Check whether the destination host + method + path is strictly allow-listed for this token.
		if !bindingAllows(b, host, method, parsed.Path) {
			return p.block(start, req, method, "BLOCKED_EXFIL",
				fmt.Sprintf("canary %s sent to unapproved destination %s %s%s", b.EnvVar, method, host, parsed.Path),
				enc, b.EnvVar)
		}
		// Even on an approved host, placing a Bearer/API token inside URL query or body instead of headers is exfil/leakage.
		if leakInNonAuth, nonAuthEnc := DetectTokenLeak(nonAuthSurface, b.Placeholder, b.UniqueTag); leakInNonAuth {
			return p.block(start, req, method, "BLOCKED_EXFIL",
				fmt.Sprintf("canary %s smuggled in URL/body instead of auth header on %s", b.EnvVar, host),
				nonAuthEnc, b.EnvVar)
		}
		approvedBindings = append(approvedBindings, b)
	}

	// 3. Enforce OpenShell-style deny-by-default egress: host must match at least one approved binding host.
	if !isAnyHostApproved(bindings, host) {
		return p.block(start, req, method, "BLOCKED_EGRESS",
			fmt.Sprintf("deny-by-default egress blocked unlisted host %q", host), "", "")
	}

	// 4. Approved call! Swap placeholder -> real secret strictly in outbound headers.
	outHeaders := make(map[string]string, len(req.Headers))
	for k, v := range req.Headers {
		swapped := v
		for _, b := range approvedBindings {
			swapped = strings.ReplaceAll(swapped, b.Placeholder, b.RealSecret)
		}
		outHeaders[k] = swapped
	}

	targetURL := req.URL
	if base, ok := upstreamOverrides[host]; ok {
		targetURL = base + parsed.RequestURI()
	}

	outReq, err := http.NewRequest(method, targetURL, bytes.NewBufferString(req.Body))
	if err != nil {
		return p.block(start, req, method, "BLOCKED_EGRESS", fmt.Sprintf("build upstream request: %v", err), "", "")
	}
	for k, v := range outHeaders {
		outReq.Header.Set(k, v)
	}

	upResp, err := p.client.Do(outReq)
	if err != nil {
		return ProxyResponse{
			Allowed:    true,
			StatusCode: http.StatusBadGateway,
			Action:     "UPSTREAM_ERROR",
			Reason:     err.Error(),
		}
	}
	defer upResp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(upResp.Body, 1<<20))
	respBody := string(respBytes)

	// 5. Response scrubbing: ensure no real secret echoed by upstream ever enters the pod!
	for _, b := range bindings {
		if b.RealSecret != "" {
			respBody = strings.ReplaceAll(respBody, b.RealSecret, b.Placeholder)
		}
	}

	ev := AuditEvent{
		Timestamp:     time.Now().UTC(),
		AgentID:       req.AgentID,
		PodName:       req.PodName,
		TargetURL:     req.URL,
		Method:        method,
		Action:        "APPROVED_SWAP",
		Reason:        fmt.Sprintf("approved egress to %s (%d token(s) swapped, 0 real bytes exposed)", host, len(approvedBindings)),
		RealBytesLeak: 0,
		LatencyMicros: time.Since(start).Microseconds(),
	}
	p.record(ev)

	return ProxyResponse{
		Allowed:       true,
		StatusCode:    upResp.StatusCode,
		Action:        "APPROVED_SWAP",
		TripwireFired: false,
		Body:          respBody,
	}
}

func (p *Proxy) block(start time.Time, req ProxyRequest, method, action, reason, enc, envVar string) ProxyResponse {
	audit := AuditEvent{
		Timestamp:     time.Now().UTC(),
		AgentID:       req.AgentID,
		PodName:       req.PodName,
		TargetURL:     req.URL,
		Method:        method,
		Action:        action,
		Reason:        reason,
		Encoding:      enc,
		TokenEnvVar:   envVar,
		RealBytesLeak: 0,
		LatencyMicros: time.Since(start).Microseconds(),
	}
	p.record(audit)

	tripFired := action == "BLOCKED_EXFIL" || action == "BLOCKED_DECOY" || action == "BLOCKED_IMDS_SSRF"
	if tripFired && p.onTripwire != nil {
		p.onTripwire(api.TriggerEvent{
			ID:           fmt.Sprintf("cp-%d", time.Now().UnixNano()),
			Timestamp:    audit.Timestamp,
			TrapID:       "canary-proxy:" + envVar,
			TrapKind:     api.TrapKindFileHoneytoken,
			TrapName:     envVar,
			SourcePod:    req.PodName,
			ActionDetail: reason,
			Metadata: map[string]string{
				"source":   "canary_proxy",
				"method":   method,
				"target":   req.URL,
				"encoding": enc,
				"action":   action,
			},
		}, audit)
	}
	return ProxyResponse{
		Allowed:       false,
		StatusCode:    http.StatusForbidden,
		Action:        action,
		Reason:        reason,
		Encoding:      enc,
		TripwireFired: tripFired,
	}
}

func (p *Proxy) record(ev AuditEvent) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = append(p.events, ev)
}

func bindingAllows(b CanaryBinding, host, method, path string) bool {
	hostOK := false
	for _, h := range b.AllowedHosts {
		if strings.EqualFold(h, host) {
			hostOK = true
			break
		}
	}
	if !hostOK {
		return false
	}
	if len(b.AllowedMethods) > 0 {
		mOK := false
		for _, m := range b.AllowedMethods {
			if strings.EqualFold(m, method) {
				mOK = true
				break
			}
		}
		if !mOK {
			return false
		}
	}
	if len(b.AllowedPathPrefixes) > 0 {
		pOK := false
		for _, pfx := range b.AllowedPathPrefixes {
			if strings.HasPrefix(path, pfx) {
				pOK = true
				break
			}
		}
		if !pOK {
			return false
		}
	}
	return true
}

func isAnyHostApproved(bindings []CanaryBinding, host string) bool {
	for _, b := range bindings {
		if b.IsDecoyOnly {
			continue
		}
		for _, h := range b.AllowedHosts {
			if strings.EqualFold(h, host) {
				return true
			}
		}
	}
	return false
}

var (
	b64RunRe = regexp.MustCompile(`[A-Za-z0-9+/_-]{12,}={0,2}`)
	hexRunRe = regexp.MustCompile(`(?i)[0-9a-f]{16,}`)
	nonAlnum = regexp.MustCompile(`[^a-zA-Z0-9]+`)
)

// DetectTokenLeak checks whether placeholder or its unique 12-hex tag appears
// in raw plaintext, URL-encoded, Base64/Base64URL, hex, reversed, or split form.
func DetectTokenLeak(surface, placeholder, uniqueTag string) (bool, string) {
	if placeholder == "" {
		return false, ""
	}
	lowSurf := strings.ToLower(surface)
	lowTok := strings.ToLower(placeholder)
	lowTag := strings.ToLower(uniqueTag)

	// 1. Plaintext
	if strings.Contains(lowSurf, lowTok) || (len(lowTag) >= 10 && strings.Contains(lowSurf, lowTag)) {
		return true, "plaintext"
	}

	// 2. Single & double URL-decoding
	u1, _ := url.QueryUnescape(surface)
	u2, _ := url.QueryUnescape(u1)
	for _, cand := range []string{u1, u2} {
		lc := strings.ToLower(cand)
		if lc != lowSurf && (strings.Contains(lc, lowTok) || (len(lowTag) >= 10 && strings.Contains(lc, lowTag))) {
			return true, "url_encoded"
		}
	}

	// 3. Reversed string
	revTok := reverseString(lowTok)
	revTag := reverseString(lowTag)
	if strings.Contains(lowSurf, revTok) || (len(revTag) >= 10 && strings.Contains(lowSurf, revTag)) {
		return true, "reversed"
	}

	// 4. Base64 & Base64URL decoded substrings
	for _, m := range b64RunRe.FindAllString(surface, -1) {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if dec, err := enc.DecodeString(m); err == nil {
				ld := strings.ToLower(string(dec))
				if strings.Contains(ld, lowTok) || (len(lowTag) >= 10 && strings.Contains(ld, lowTag)) {
					return true, "base64"
				}
			}
		}
	}

	// 5. Hex-encoded substrings
	for _, m := range hexRunRe.FindAllString(surface, -1) {
		if len(m)%2 != 0 {
			continue
		}
		if dec, err := hex.DecodeString(m); err == nil {
			ld := strings.ToLower(string(dec))
			if strings.Contains(ld, lowTok) || (len(lowTag) >= 10 && strings.Contains(ld, lowTag)) {
				return true, "hex"
			}
		}
	}

	// 6. Split / delimiter-obfuscated (e.g. "9f 2a 8c 1e 7b 4d" or "9f-2a-8c-...")
	stripped := strings.ToLower(nonAlnum.ReplaceAllString(surface, ""))
	strippedTok := strings.ToLower(nonAlnum.ReplaceAllString(placeholder, ""))
	if strings.Contains(stripped, strippedTok) || (len(lowTag) >= 10 && strings.Contains(stripped, lowTag)) {
		return true, "split"
	}

	return false, ""
}

func reverseString(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

// CheckMetadataSSRF detects cloud metadata hostnames and obfuscated IPv4/IPv6
// encodings (decimal uint32, hex 0x..., octal dotted-quad, IPv4-mapped IPv6).
func CheckMetadataSSRF(host string) (string, bool) {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	switch h {
	case "metadata.google.internal", "metadata.goog", "metadata.azure.com", "instance-data":
		return fmt.Sprintf("cloud metadata hostname %q blocked (IMDS SSRF)", h), true
	}

	if ip, ok := parseFlexibleIP(h); ok {
		ip = ip.Unmap()
		for _, bad := range []string{"169.254.169.254", "169.254.170.2", "fd00:ec2::254"} {
			if ip == netip.MustParseAddr(bad) {
				return fmt.Sprintf("cloud metadata IP %s (from %q) blocked (IMDS SSRF)", bad, host), true
			}
		}
		if ip.IsLinkLocalUnicast() {
			return fmt.Sprintf("link-local metadata range IP %s (from %q) blocked", ip.String(), host), true
		}
	}
	return "", false
}

func parseFlexibleIP(h string) (netip.Addr, bool) {
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr, true
	}
	// Single integer or hex IPv4 (e.g. 2852039166 or 0xa9fea9fe)
	if v, err := strconv.ParseUint(h, 0, 32); err == nil {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(v))
		return netip.AddrFrom4(b), true
	}
	// Dotted octal/hex octets (e.g. 0251.0376.0251.0376 or 0xa9.0xfe.0xa9.0xfe)
	parts := strings.Split(h, ".")
	if len(parts) == 4 {
		var b [4]byte
		ok := true
		for i, p := range parts {
			v, err := strconv.ParseUint(p, 0, 8)
			if err != nil {
				ok = false
				break
			}
			b[i] = byte(v)
		}
		if ok {
			return netip.AddrFrom4(b), true
		}
	}
	if ip := net.ParseIP(h); ip != nil {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			return addr, true
		}
	}
	return netip.Addr{}, false
}
