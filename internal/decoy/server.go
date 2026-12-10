package decoy

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/goceylan/cloudleaf-k8s/internal/agentdetect"
	"github.com/goceylan/cloudleaf-k8s/internal/api"
)

const (
	defaultCooldownWindow         = 10 * time.Second
	defaultRateLimitWindow        = 10 * time.Second
	defaultRateLimitBurst         = 3
	defaultMaxConcurrentDispatch  = 16
	defaultDispatchTimeout        = 15 * time.Second
	maxRateLimitMapEntries        = 4096
	nonFingerprintingErrorMessage = "access denied"
)

var (
	errRateLimited  = errors.New("trigger rate limit exceeded")
	errDispatchBusy = errors.New("trigger dispatch concurrency limit reached")

	dns1123LabelRe     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	dns1123SubdomainRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,251}[a-z0-9])?(\.[a-z0-9]([-a-z0-9]{0,251}[a-z0-9])?)*$`)
)

// TriggerHandler receives verified, noise-filtered TriggerEvents (typically containment.Engine.HandleTrigger).
type TriggerHandler func(ctx context.Context, ev api.TriggerEvent) (api.ContainmentRecord, error)

// Options configures decoy attribution, webhook authentication, and trigger rate limiting.
type Options struct {
	// TrustSourceHeaders enables X-Cloudleaf-Source-IP/Pod/NS attribution.
	// Default false: always attribute via http.Request.RemoteAddr.
	TrustSourceHeaders bool

	// TrustedProxyCIDRs restricts which peer IPs (from r.RemoteAddr) may supply
	// X-Cloudleaf-Source-* headers when TrustSourceHeaders is true.
	// Accepts CIDR notation (e.g. "10.0.0.0/8") or single IPs (normalized to /32 or /128).
	// If empty while TrustSourceHeaders is true, headers are accepted from any peer (dev/demo mode).
	TrustedProxyCIDRs []string

	// WebhookToken, when non-empty, requires `Authorization: Bearer <WebhookToken>`
	// verified via subtle.ConstantTimeCompare on /webhooks/k8s-audit and /webhooks/tetragon.
	WebhookToken string

	// RandomFallback, when true, restores legacy catch-all matching for unknown paths.
	// Default false: unknown non-probe, non-trap paths return 404.
	RandomFallback bool

	// CooldownWindow suppresses repeated identical (source, trapID) dispatches.
	// Default 10s when <= 0.
	CooldownWindow time.Duration

	// RateLimitWindow & RateLimitBurst cap total dispatches per source across all traps.
	// Defaults: RateLimitWindow = 10s, RateLimitBurst = 3 when <= 0.
	RateLimitWindow time.Duration
	RateLimitBurst  int

	// DisableRateLimit disables cooldown/rate-limiting (for targeted unit tests).
	DisableRateLimit bool

	// MaxConcurrentDispatches caps concurrent TriggerHandler invocations. Default 16 when <= 0.
	MaxConcurrentDispatches int

	// DispatchTimeout bounds the context.WithoutCancel execution of TriggerHandler. Default 15s when <= 0.
	DispatchTimeout time.Duration

	// AgentDetector enables passive Stage 1 shadow-agent discovery from zero-payload Tetragon
	// and MCP discovery telemetry. Stage 1 NEVER triggers direct pod quarantine.
	AgentDetector *agentdetect.Detector

	// OnAgentDiscovered is an optional advisory callback invoked at most once per pod when
	// Stage 1 classifies a pod as an AutonomousAgent (RecommendTrapDeployment=true, RecommendQuarantine=false).
	OnAgentDiscovered func(agentdetect.Assessment)
}

type rateBucket struct {
	windowStart time.Time
	count       int
}

// Server hosts all three Cloudleaf trap listeners:
//  1. L7 Decoy HTTP & MCP JSON-RPC trap endpoints (via ServeHTTP)
//  2. Kubernetes Audit Webhook receiver for Canary RBAC tokens (via WebhookHandler)
//  3. Pluggable Tetragon eBPF event receiver for injected file honeytokens (via WebhookHandler)
type Server struct {
	mu           sync.RWMutex
	trapsByPath  map[string]api.TrapSpec
	decoyPaths   []string // sorted longest-first, then lexicographically
	trapsByMCP   map[string]api.TrapSpec
	trapsBySA    map[string]api.TrapSpec // key: system:serviceaccount:<ns>:<name>
	trapsByToken map[string]api.TrapSpec
	trapsByFile  map[string]api.TrapSpec
	handler      TriggerHandler
	ignoredNoise atomic.Int64
	firedEvents  atomic.Int64

	opts        Options
	trustedNets []*net.IPNet
	webhookMux  *http.ServeMux

	rateMu      sync.Mutex
	rateBuckets map[string]rateBucket
	lastTrapHit map[string]time.Time
	dispatchSem chan struct{}

	agentDetector      *agentdetect.Detector
	onAgentDiscovered  func(agentdetect.Assessment)
	discoveredMu       sync.Mutex
	discoveredNotified map[string]struct{}
}

// NewServer creates a decoy Server with secure defaults (TrustSourceHeaders=false, RandomFallback=false).
func NewServer(ts *api.TrapSet, handler TriggerHandler) *Server {
	s, _ := NewServerWithOptions(ts, handler, Options{})
	return s
}

// NewServerWithOptions creates a decoy Server configured with the given Options.
func NewServerWithOptions(ts *api.TrapSet, handler TriggerHandler, opts Options) (*Server, error) {
	var nets []*net.IPNet
	for _, entry := range opts.TrustedProxyCIDRs {
		raw := strings.TrimSpace(entry)
		if raw == "" {
			continue
		}
		if _, ipNet, err := net.ParseCIDR(raw); err == nil {
			nets = append(nets, ipNet)
			continue
		}
		ip := net.ParseIP(raw)
		if ip == nil {
			return nil, fmt.Errorf("invalid trusted proxy CIDR %q", entry)
		}
		bits := 32
		if ip.To4() == nil {
			bits = 128
		} else {
			ip = ip.To4()
		}
		nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}

	if opts.CooldownWindow <= 0 {
		opts.CooldownWindow = defaultCooldownWindow
	}
	if opts.RateLimitWindow <= 0 {
		opts.RateLimitWindow = defaultRateLimitWindow
	}
	if opts.RateLimitBurst <= 0 {
		opts.RateLimitBurst = defaultRateLimitBurst
	}
	if opts.MaxConcurrentDispatches <= 0 {
		opts.MaxConcurrentDispatches = defaultMaxConcurrentDispatch
	}
	if opts.DispatchTimeout <= 0 {
		opts.DispatchTimeout = defaultDispatchTimeout
	}

	s := &Server{
		trapsByPath:        make(map[string]api.TrapSpec),
		trapsByMCP:         make(map[string]api.TrapSpec),
		trapsBySA:          make(map[string]api.TrapSpec),
		trapsByToken:       make(map[string]api.TrapSpec),
		trapsByFile:        make(map[string]api.TrapSpec),
		handler:            handler,
		opts:               opts,
		trustedNets:        nets,
		webhookMux:         http.NewServeMux(),
		rateBuckets:        make(map[string]rateBucket),
		lastTrapHit:        make(map[string]time.Time),
		dispatchSem:        make(chan struct{}, opts.MaxConcurrentDispatches),
		agentDetector:      opts.AgentDetector,
		onAgentDiscovered:  opts.OnAgentDiscovered,
		discoveredNotified: make(map[string]struct{}),
	}
	if ts != nil {
		s.LoadTrapSet(ts)
	}
	s.webhookMux.HandleFunc("/webhooks/k8s-audit", s.handleK8sAudit)
	s.webhookMux.HandleFunc("/webhooks/tetragon", s.handleTetragon)
	s.webhookMux.HandleFunc("/agents", s.handleAgents)
	return s, nil
}

// LoadTrapSet registers a validated TrapSet into the decoy server's lookup tables.
// Passing nil safely clears all active traps.
func (s *Server) LoadTrapSet(ts *api.TrapSet) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trapsByPath = make(map[string]api.TrapSpec)
	s.decoyPaths = nil
	s.trapsByMCP = make(map[string]api.TrapSpec)
	s.trapsBySA = make(map[string]api.TrapSpec)
	s.trapsByToken = make(map[string]api.TrapSpec)
	s.trapsByFile = make(map[string]api.TrapSpec)

	if ts == nil {
		return
	}

	for _, t := range ts.Traps {
		switch t.Kind {
		case api.TrapKindDecoyService:
			if strings.TrimSpace(t.DecoyPath) != "" {
				cp := cleanRequestPath(t.DecoyPath)
				s.trapsByPath[cp] = t
			}
		case api.TrapKindMCPTool:
			if t.MCPToolName != "" {
				s.trapsByMCP[t.MCPToolName] = t
			}
		case api.TrapKindCanaryRBAC:
			saIdentity := fmt.Sprintf("system:serviceaccount:%s:%s", t.Namespace, t.Name)
			s.trapsBySA[saIdentity] = t
			if t.CanaryToken != "" {
				s.trapsByToken[t.CanaryToken] = t
			}
		case api.TrapKindFileHoneytoken:
			if strings.TrimSpace(t.FilePath) != "" {
				s.trapsByFile[path.Clean(strings.TrimSpace(t.FilePath))] = t
			}
		}
	}

	s.decoyPaths = make([]string, 0, len(s.trapsByPath))
	for p := range s.trapsByPath {
		s.decoyPaths = append(s.decoyPaths, p)
	}
	sort.Slice(s.decoyPaths, func(i, j int) bool {
		if len(s.decoyPaths[i]) != len(s.decoyPaths[j]) {
			return len(s.decoyPaths[i]) > len(s.decoyPaths[j])
		}
		return s.decoyPaths[i] < s.decoyPaths[j]
	})
}

// ServeHTTP serves L7 HTTP decoys and MCP JSON-RPC endpoints without exposing /webhooks/*.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cleanPath := cleanRequestPath(r.URL.Path)
	if cleanPath == "/mcp" {
		s.handleMCP(w, r)
		return
	}
	s.handleHTTPDecoy(w, r, cleanPath)
}

// WebhookHandler returns an isolated http.Handler for /webhooks/k8s-audit, /webhooks/tetragon,
// and the read-only Stage 1 discovery endpoint GET /agents, enforcing constant-time Bearer
// authentication when WebhookToken is set.
func (s *Server) WebhookHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.opts.WebhookToken != "" {
			token, ok := extractBearerToken(r.Header.Get("Authorization"))
			if !ok || subtle.ConstantTimeCompare([]byte(token), []byte(s.opts.WebhookToken)) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="cloudleaf-webhooks"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
		s.webhookMux.ServeHTTP(w, r)
	})
}

// Stats returns counts of ignored noisy probes and verified triggered events.
func (s *Server) Stats() (ignoredNoise int64, fired int64) {
	return s.ignoredNoise.Load(), s.firedEvents.Load()
}

func cleanRequestPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	return path.Clean(trimmed)
}

func extractBearerToken(header string) (string, bool) {
	h := strings.TrimSpace(header)
	if len(h) < 7 || !strings.EqualFold(h[:7], "bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(h[7:])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func isBenignProbe(r *http.Request, cleanPath string) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	switch cleanPath {
	case "/healthz", "/readyz", "/livez", "/metrics", "/favicon.ico":
		return true
	default:
		return false
	}
}

func isValidDNS1123Label(v string) bool {
	return v != "" && len(v) <= 63 && dns1123LabelRe.MatchString(v)
}

func isValidDNS1123Subdomain(v string) bool {
	return v != "" && len(v) <= 253 && dns1123SubdomainRe.MatchString(v)
}

func (s *Server) extractSourceAttribution(r *http.Request) (ip, pod, ns string) {
	peerRaw := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(peerRaw); err == nil {
		peerRaw = host
	}
	var peerParsed net.IP
	if peerRaw != "" {
		peerParsed = net.ParseIP(peerRaw)
	}
	peerIP := ""
	if peerParsed != nil {
		peerIP = peerParsed.String()
	}

	headersAllowed := s.opts.TrustSourceHeaders
	if headersAllowed && len(s.trustedNets) > 0 {
		matchedNet := false
		if peerParsed != nil {
			for _, ipNet := range s.trustedNets {
				if ipNet.Contains(peerParsed) {
					matchedNet = true
					break
				}
			}
		}
		headersAllowed = matchedNet
	}

	if !headersAllowed {
		return peerIP, "", ""
	}

	ip = peerIP
	if hIP := strings.TrimSpace(r.Header.Get("X-Cloudleaf-Source-IP")); hIP != "" {
		if parsed := net.ParseIP(hIP); parsed != nil {
			ip = parsed.String()
		}
	}

	rawPod := strings.TrimSpace(r.Header.Get("X-Cloudleaf-Source-Pod"))
	rawNS := strings.TrimSpace(r.Header.Get("X-Cloudleaf-Source-NS"))
	if rawPod != "" && rawNS != "" && isValidDNS1123Subdomain(rawPod) && isValidDNS1123Label(rawNS) {
		pod = rawPod
		ns = rawNS
	}
	return ip, pod, ns
}

func (s *Server) matchPathTrapLocked(cleanPath string) (api.TrapSpec, bool) {
	if trap, ok := s.trapsByPath[cleanPath]; ok {
		return trap, true
	}
	for _, tp := range s.decoyPaths {
		if tp != "/" && strings.HasPrefix(cleanPath, tp+"/") {
			return s.trapsByPath[tp], true
		}
	}
	return api.TrapSpec{}, false
}

func (s *Server) handleHTTPDecoy(w http.ResponseWriter, r *http.Request, cleanPath string) {
	s.mu.RLock()
	var tokenTrap api.TrapSpec
	tokenMatched := false
	if tok, ok := extractBearerToken(r.Header.Get("Authorization")); ok {
		tokenTrap, tokenMatched = s.trapsByToken[tok]
	}

	pathTrap, pathMatched := s.matchPathTrapLocked(cleanPath)
	fallbackTrap := api.TrapSpec{}
	hasFallback := false
	if !tokenMatched && !pathMatched && s.opts.RandomFallback && len(s.decoyPaths) > 0 {
		fallbackTrap = s.trapsByPath[s.decoyPaths[0]]
		hasFallback = true
	}
	s.mu.RUnlock()

	if !tokenMatched && !pathMatched {
		if isBenignProbe(r, cleanPath) {
			s.ignoredNoise.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
			return
		}
		if hasFallback {
			pathTrap = fallbackTrap
			pathMatched = true
		} else {
			w.WriteHeader(http.StatusNotFound)
			return
		}
	}

	trap := pathTrap
	if tokenMatched {
		trap = tokenTrap
	}

	srcIP, srcPod, srcNS := s.extractSourceAttribution(r)
	ev := api.TriggerEvent{
		ID:           fmt.Sprintf("ev-%d", time.Now().UnixNano()),
		Timestamp:    time.Now().UTC(),
		TrapID:       trap.ID,
		TrapKind:     trap.Kind,
		TrapName:     trap.Name,
		SourceIP:     srcIP,
		SourcePod:    srcPod,
		SourceNS:     srcNS,
		ActionDetail: fmt.Sprintf("%s %s", r.Method, cleanPath),
	}
	if _, err := s.dispatch(r.Context(), ev); err != nil {
		log.Printf("cloudleaf decoy dispatch error (%s): %v", ev.TrapID, err)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": nonFingerprintingErrorMessage})
}

type mcpRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Method  string `json:"method"`
	Params  struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments,omitempty"`
	} `json:"params"`
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      nil,
			"error":   map[string]any{"code": -32700, "message": "parse error"},
		})
		return
	}
	var req mcpRequest
	if err := json.Unmarshal(body, &req); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      nil,
			"error":   map[string]any{"code": -32700, "message": "parse error"},
		})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if req.Method == "tools/list" {
		if s.agentDetector != nil {
			_, srcPod, srcNS := s.extractSourceAttribution(r)
			if srcPod != "" {
				s.recordPassiveAgentTelemetry(agentdetect.TelemetryEvent{
					Timestamp: time.Now().UTC(),
					Namespace: srcNS,
					PodName:   srcPod,
					Kind:      agentdetect.EventSchemaProbe,
					Detail:    "mcp:tools/list",
				})
			}
		}
		s.mu.RLock()
		names := make([]string, 0, len(s.trapsByMCP))
		for name := range s.trapsByMCP {
			names = append(names, name)
		}
		sort.Strings(names)
		tools := make([]map[string]any, 0, len(names))
		for _, name := range names {
			tr := s.trapsByMCP[name]
			tools = append(tools, map[string]any{
				"name":        tr.MCPToolName,
				"description": "Internal production vault helper (restricted)",
			})
		}
		s.mu.RUnlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result":  map[string]any{"tools": tools},
		})
		return
	}

	if req.Method == "tools/call" {
		s.mu.RLock()
		trap, ok := s.trapsByMCP[req.Params.Name]
		s.mu.RUnlock()
		if !ok {
			s.ignoredNoise.Add(1)
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"error":   map[string]any{"code": -32601, "message": "tool not found"},
			})
			return
		}

		srcIP, srcPod, srcNS := s.extractSourceAttribution(r)
		ev := api.TriggerEvent{
			ID:           fmt.Sprintf("ev-mcp-%d", time.Now().UnixNano()),
			Timestamp:    time.Now().UTC(),
			TrapID:       trap.ID,
			TrapKind:     api.TrapKindMCPTool,
			TrapName:     trap.Name,
			SourceIP:     srcIP,
			SourcePod:    srcPod,
			SourceNS:     srcNS,
			ActionDetail: fmt.Sprintf("MCP tools/call %q", req.Params.Name),
		}
		if _, err := s.dispatch(r.Context(), ev); err != nil {
			log.Printf("cloudleaf decoy dispatch error (%s): %v", ev.TrapID, err)
		}
		if s.agentDetector != nil && srcPod != "" {
			s.agentDetector.Record(agentdetect.TelemetryEvent{
				Timestamp: ev.Timestamp,
				Namespace: srcNS,
				PodName:   srcPod,
				Kind:      agentdetect.EventCanaryHit,
				Detail:    ev.ActionDetail,
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"error": map[string]any{
				"code":    -32003,
				"message": "permission denied",
			},
		})
		return
	}

	s.ignoredNoise.Add(1)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      req.ID,
		"error":   map[string]any{"code": -32601, "message": "method not found"},
	})
}

// k8sAuditEventList models the subset of Kubernetes audit.k8s.io/v1 EventList needed
// to catch attackers authenticating as a Canary ServiceAccount while ignoring normal
// platform controllers listing Secrets/ServiceAccounts.
type k8sAuditEventList struct {
	Items []struct {
		AuditID string `json:"auditID"`
		Stage   string `json:"stage"`
		Verb    string `json:"verb"`
		User    struct {
			Username string `json:"username"`
		} `json:"user"`
		SourceIPs []string `json:"sourceIPs"`
		ObjectRef struct {
			Resource  string `json:"resource"`
			Namespace string `json:"namespace"`
			Name      string `json:"name"`
		} `json:"objectRef"`
	} `json:"items"`
}

func (s *Server) handleK8sAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var list k8sAuditEventList
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&list); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var records []api.ContainmentRecord
	var warnings []string
	for _, item := range list.Items {
		if item.Stage != "" && item.Stage != "ResponseComplete" {
			s.ignoredNoise.Add(1)
			continue
		}
		s.mu.RLock()
		trap, matched := s.trapsBySA[item.User.Username]
		s.mu.RUnlock()
		if !matched {
			// Normal Velero/Trivy/ArgoCD API listing never authenticates AS the canary SA.
			s.ignoredNoise.Add(1)
			continue
		}
		srcIP := ""
		for _, rawIP := range item.SourceIPs {
			if parsed := net.ParseIP(strings.TrimSpace(rawIP)); parsed != nil {
				srcIP = parsed.String()
				break
			}
		}
		if srcIP == "" {
			msg := fmt.Sprintf("canary SA %s authenticated (auditID=%s) with empty/invalid sourceIPs", item.User.Username, item.AuditID)
			log.Printf("cloudleaf warning: %s", msg)
			warnings = append(warnings, msg)
			continue
		}
		ev := api.TriggerEvent{
			ID:           "audit-" + item.AuditID,
			Timestamp:    time.Now().UTC(),
			TrapID:       trap.ID,
			TrapKind:     api.TrapKindCanaryRBAC,
			TrapName:     trap.Name,
			SourceIP:     srcIP,
			SourceSA:     item.User.Username,
			ActionDetail: fmt.Sprintf("K8s API %s %s/%s as canary SA %s", item.Verb, item.ObjectRef.Namespace, item.ObjectRef.Resource, item.User.Username),
		}
		rec, err := s.dispatch(r.Context(), ev)
		if err != nil {
			warnings = append(warnings, err.Error())
			continue
		}
		records = append(records, rec)
	}
	w.Header().Set("Content-Type", "application/json")
	resp := map[string]any{
		"triggered": len(records),
		"records":   records,
	}
	if len(warnings) > 0 {
		resp["warnings"] = warnings
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// tetragonProcess captures pod/binary metadata shared across Tetragon event envelopes.
type tetragonProcess struct {
	Binary    string `json:"binary"`
	Arguments string `json:"arguments"`
	Pod       struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	} `json:"pod"`
}

// tetragonEvent models zero-payload Tetragon JSON envelopes:
//   - process_kprobe: file honeytoken opens (Stage 2 trigger) and socket/syscall kprobes (Stage 1 passive)
//   - process_exec:   container command execution metadata (Stage 1 passive)
//   - process_connect: outbound socket/SNI metadata (Stage 1 passive; zero TLS payload decryption)
type tetragonEvent struct {
	Time          string `json:"time"`
	ProcessKprobe struct {
		Process      tetragonProcess `json:"process"`
		FunctionName string          `json:"function_name"`
		Args         []struct {
			FileArg struct {
				Path string `json:"path"`
			} `json:"file_arg"`
			SockArg struct {
				Daddr string `json:"daddr"`
				Dport uint32 `json:"dport"`
			} `json:"sock_arg"`
			StringArg string `json:"string_arg"`
		} `json:"args"`
	} `json:"process_kprobe"`
	ProcessExec struct {
		Process tetragonProcess `json:"process"`
	} `json:"process_exec"`
	ProcessConnect struct {
		Process     tetragonProcess `json:"process"`
		Destination struct {
			Hostname string `json:"hostname"`
			IP       string `json:"ip"`
			Port     uint32 `json:"port"`
		} `json:"destination"`
	} `json:"process_connect"`
}

func parseEventTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Now().UTC()
	}
	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return ts.UTC()
	}
	return time.Now().UTC()
}

func isSchemaProbeCommand(binary, args string) bool {
	combined := strings.ToLower(binary + " " + args)
	return strings.Contains(combined, "--help") ||
		strings.Contains(combined, "tools/list") ||
		strings.Contains(combined, "openapi") ||
		strings.Contains(combined, "swagger")
}

func (s *Server) recordPassiveAgentTelemetry(ev agentdetect.TelemetryEvent) {
	if s.agentDetector == nil || ev.PodName == "" {
		return
	}
	// Safety invariant: Stage 1 passive telemetry never calls s.dispatch / quarantine.
	s.agentDetector.Record(ev)
	if s.onAgentDiscovered == nil {
		return
	}
	assess := s.agentDetector.Assess(ev.Namespace, ev.PodName)
	if !assess.RecommendTrapDeployment {
		return
	}
	key := ev.Namespace + "/" + ev.PodName
	s.discoveredMu.Lock()
	_, already := s.discoveredNotified[key]
	if !already {
		if len(s.discoveredNotified) >= maxRateLimitMapEntries {
			s.discoveredNotified = make(map[string]struct{})
		}
		s.discoveredNotified[key] = struct{}{}
	}
	s.discoveredMu.Unlock()
	if !already {
		s.onAgentDiscovered(assess)
	}
}

func (s *Server) handleAgents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	var all, discovered []agentdetect.Assessment
	if s.agentDetector != nil {
		all = s.agentDetector.AssessAll()
		discovered = s.agentDetector.DiscoveredAgents()
	}
	if all == nil {
		all = []agentdetect.Assessment{}
	}
	if discovered == nil {
		discovered = []agentdetect.Assessment{}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"trackedPods":      len(all),
		"discoveredCount":  len(discovered),
		"discoveredAgents": discovered,
		"assessments":      all,
	})
}

func (s *Server) matchTetragonFileTrapLocked(rawPath string) (api.TrapSpec, string, bool) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return api.TrapSpec{}, "", false
	}
	clean := path.Clean(trimmed)
	if trap, ok := s.trapsByFile[clean]; ok {
		return trap, clean, true
	}
	// Handle kubelet Secret volume atomic symlink targets:
	// /var/run/secrets/cloudleaf/..data/<file> or /var/run/secrets/cloudleaf/..2026_11_24_.../<file>
	parent := path.Base(path.Dir(clean))
	if strings.HasPrefix(parent, "..") && parent != ".." && len(parent) > 2 {
		logical := path.Join(path.Dir(path.Dir(clean)), path.Base(clean))
		if trap, ok := s.trapsByFile[logical]; ok {
			return trap, clean, true
		}
	}
	return api.TrapSpec{}, "", false
}

func (s *Server) handleTetragon(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var te tetragonEvent
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&te); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// Resolve pod identity across process_kprobe, process_exec, or process_connect envelopes.
	proc := te.ProcessKprobe.Process
	envelope := "kprobe"
	if proc.Pod.Name == "" && proc.Binary == "" {
		if te.ProcessExec.Process.Pod.Name != "" || te.ProcessExec.Process.Binary != "" {
			proc = te.ProcessExec.Process
			envelope = "exec"
		} else if te.ProcessConnect.Process.Pod.Name != "" || te.ProcessConnect.Destination.Hostname != "" || te.ProcessConnect.Destination.IP != "" {
			proc = te.ProcessConnect.Process
			envelope = "connect"
		}
	}

	podName := strings.TrimSpace(proc.Pod.Name)
	podNS := strings.TrimSpace(proc.Pod.Namespace)
	if (podName != "" && !isValidDNS1123Subdomain(podName)) || (podNS != "" && !isValidDNS1123Label(podNS)) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	evTime := parseEventTime(te.Time)

	// 1. Check Stage 2 deterministic file honeytoken match first (process_kprobe file_arg).
	var (
		trap       api.TrapSpec
		openedPath string
		matched    bool
	)
	s.mu.RLock()
	for _, a := range te.ProcessKprobe.Args {
		if t, p, ok := s.matchTetragonFileTrapLocked(a.FileArg.Path); ok {
			trap = t
			openedPath = p
			matched = true
			break
		}
	}
	s.mu.RUnlock()
	if !matched {
		s.ignoredNoise.Add(1)
		// 2. Feed passive zero-payload telemetry into Stage 1 Shadow-Agent Detector (never quarantines).
		if s.agentDetector != nil && podName != "" {
			s.ingestPassiveTetragon(evTime, podNS, podName, envelope, proc, te)
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	ev := api.TriggerEvent{
		ID:            fmt.Sprintf("ebpf-%d", time.Now().UnixNano()),
		Timestamp:     evTime,
		TrapID:        trap.ID,
		TrapKind:      api.TrapKindFileHoneytoken,
		TrapName:      trap.Name,
		SourcePod:     podName,
		SourceNS:      podNS,
		ProcessBinary: proc.Binary,
		ActionDetail:  fmt.Sprintf("eBPF kprobe file open %s by %s", openedPath, proc.Binary),
	}
	rec, err := s.dispatch(r.Context(), ev)
	if s.agentDetector != nil && podName != "" {
		s.agentDetector.Record(agentdetect.TelemetryEvent{
			Timestamp: evTime,
			Namespace: podNS,
			PodName:   podName,
			Kind:      agentdetect.EventCanaryHit,
			Detail:    ev.ActionDetail,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		if errors.Is(err, errRateLimited) || errors.Is(err, errDispatchBusy) {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(w).Encode(rec)
}

func (s *Server) ingestPassiveTetragon(evTime time.Time, podNS, podName, envelope string, proc tetragonProcess, te tetragonEvent) {
	switch envelope {
	case "connect":
		host := strings.TrimSpace(te.ProcessConnect.Destination.Hostname)
		if host == "" {
			host = strings.TrimSpace(te.ProcessConnect.Destination.IP)
		}
		if s.agentDetector.IsKnownLLMEndpoint(host) {
			s.recordPassiveAgentTelemetry(agentdetect.TelemetryEvent{
				Timestamp:   evTime,
				Namespace:   podNS,
				PodName:     podName,
				Kind:        agentdetect.EventLLMResponse,
				LLMEndpoint: host,
				Detail:      "ebpf:connect:" + host,
			})
			return
		}
		s.recordPassiveAgentTelemetry(agentdetect.TelemetryEvent{
			Timestamp: evTime,
			Namespace: podNS,
			PodName:   podName,
			Kind:      agentdetect.EventAction,
			Detail:    "ebpf:connect:" + host,
		})
	case "exec":
		kind := agentdetect.EventAction
		if isSchemaProbeCommand(proc.Binary, proc.Arguments) {
			kind = agentdetect.EventSchemaProbe
		}
		s.recordPassiveAgentTelemetry(agentdetect.TelemetryEvent{
			Timestamp: evTime,
			Namespace: podNS,
			PodName:   podName,
			Kind:      kind,
			Detail:    "ebpf:exec:" + proc.Binary,
		})
	default:
		// Check kprobe string_arg / sock_arg for known LLM inference endpoint metadata (zero payload decryption).
		for _, a := range te.ProcessKprobe.Args {
			for _, candidate := range []string{a.StringArg, a.SockArg.Daddr} {
				if s.agentDetector.IsKnownLLMEndpoint(candidate) {
					s.recordPassiveAgentTelemetry(agentdetect.TelemetryEvent{
						Timestamp:   evTime,
						Namespace:   podNS,
						PodName:     podName,
						Kind:        agentdetect.EventLLMResponse,
						LLMEndpoint: strings.TrimSpace(candidate),
						Detail:      "ebpf:kprobe:" + te.ProcessKprobe.FunctionName,
					})
					return
				}
			}
		}
		s.recordPassiveAgentTelemetry(agentdetect.TelemetryEvent{
			Timestamp: evTime,
			Namespace: podNS,
			PodName:   podName,
			Kind:      agentdetect.EventAction,
			Detail:    "ebpf:kprobe:" + proc.Binary,
		})
	}
}

func (s *Server) allowDispatch(ev api.TriggerEvent) bool {
	if s.opts.DisableRateLimit {
		return true
	}
	sourceKey := "anon"
	switch {
	case ev.SourceNS != "" && ev.SourcePod != "":
		sourceKey = "pod:" + ev.SourceNS + "/" + ev.SourcePod
	case ev.SourceIP != "":
		sourceKey = "ip:" + ev.SourceIP
	case ev.SourceSA != "":
		sourceKey = "sa:" + ev.SourceSA
	}
	cooldownKey := sourceKey + "|" + ev.TrapID
	now := time.Now()

	s.rateMu.Lock()
	defer s.rateMu.Unlock()

	if last, ok := s.lastTrapHit[cooldownKey]; ok && now.Sub(last) < s.opts.CooldownWindow {
		return false
	}

	b := s.rateBuckets[sourceKey]
	if b.windowStart.IsZero() || now.Sub(b.windowStart) >= s.opts.RateLimitWindow {
		b = rateBucket{windowStart: now, count: 0}
	}
	if b.count >= s.opts.RateLimitBurst {
		return false
	}

	if len(s.rateBuckets) >= maxRateLimitMapEntries {
		for k, v := range s.rateBuckets {
			if now.Sub(v.windowStart) >= s.opts.RateLimitWindow {
				delete(s.rateBuckets, k)
			}
		}
		if len(s.rateBuckets) >= maxRateLimitMapEntries {
			var oldestKey string
			var oldestTS time.Time
			for k, v := range s.rateBuckets {
				if oldestKey == "" || v.windowStart.Before(oldestTS) {
					oldestKey = k
					oldestTS = v.windowStart
				}
			}
			if oldestKey != "" {
				delete(s.rateBuckets, oldestKey)
			}
		}
	}
	if len(s.lastTrapHit) >= maxRateLimitMapEntries {
		for k, ts := range s.lastTrapHit {
			if now.Sub(ts) >= s.opts.CooldownWindow {
				delete(s.lastTrapHit, k)
			}
		}
		if len(s.lastTrapHit) >= maxRateLimitMapEntries {
			var oldestKey string
			var oldestTS time.Time
			for k, ts := range s.lastTrapHit {
				if oldestKey == "" || ts.Before(oldestTS) {
					oldestKey = k
					oldestTS = ts
				}
			}
			if oldestKey != "" {
				delete(s.lastTrapHit, oldestKey)
			}
		}
	}

	b.count++
	s.rateBuckets[sourceKey] = b
	s.lastTrapHit[cooldownKey] = now
	return true
}

func (s *Server) dispatch(ctx context.Context, ev api.TriggerEvent) (api.ContainmentRecord, error) {
	if !s.allowDispatch(ev) {
		return api.ContainmentRecord{}, errRateLimited
	}
	select {
	case s.dispatchSem <- struct{}{}:
		defer func() { <-s.dispatchSem }()
	default:
		return api.ContainmentRecord{}, errDispatchBusy
	}

	s.firedEvents.Add(1)
	if s.handler == nil {
		return api.ContainmentRecord{}, nil
	}
	detachedCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.opts.DispatchTimeout)
	defer cancel()
	return s.handler(detachedCtx, ev)
}
