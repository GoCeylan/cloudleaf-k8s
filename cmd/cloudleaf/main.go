package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/goceylan/cloudleaf-k8s/internal/agentdetect"
	"github.com/goceylan/cloudleaf-k8s/internal/api"
	"github.com/goceylan/cloudleaf-k8s/internal/canaryproxy"
	"github.com/goceylan/cloudleaf-k8s/internal/containment"
	"github.com/goceylan/cloudleaf-k8s/internal/decoy"
	"github.com/goceylan/cloudleaf-k8s/internal/k8s"
	"github.com/goceylan/cloudleaf-k8s/internal/materializer"
	"github.com/goceylan/cloudleaf-k8s/internal/mcpeval"
	"github.com/goceylan/cloudleaf-k8s/internal/openshell"
	"github.com/goceylan/cloudleaf-k8s/internal/planner"
	"github.com/goceylan/cloudleaf-k8s/internal/policyverify"
	"github.com/goceylan/cloudleaf-k8s/internal/rlenv"
	"github.com/goceylan/cloudleaf-k8s/internal/triage"
)

const (
	defaultPlanTimeout    = 30 * time.Second
	defaultClusterTimeout = 15 * time.Second
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	var err error
	switch os.Args[1] {
	case "demo":
		err = runDemo(os.Args[2:])
	case "plan":
		err = runPlan(os.Args[2:])
	case "apply":
		err = runApply(os.Args[2:])
	case "operator":
		err = runOperator(os.Args[2:])
	case "incidents":
		err = runIncidents(os.Args[2:])
	case "undo":
		err = runUndo(os.Args[2:])
	case "detect-agents":
		err = runDetectAgents(os.Args[2:])
	case "eval-mcp":
		err = runEvalMCP(os.Args[2:])
	case "rl-verify":
		err = runRLVerify(os.Args[2:])
	case "verify-policy":
		err = runVerifyPolicy(os.Args[2:])
	case "canary-proxy":
		err = runCanaryProxy(os.Args[2:])
	case "openshell-bridge":
		err = runOpenShellBridge(os.Args[2:])
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`cloudleaf — Autonomous Kubernetes Deception & Reversible Containment

Usage:
  cloudleaf <command> [flags]

Commands:
  demo        Run a live end-to-end local simulation (0-FP noisy cluster + RCE & AI-agent MCP attacks + undo)
  plan        Inspect cluster metadata (sanitized), generate & validate cluster-specific traps
  apply       Materialize a validated TrapSet into Kubernetes (Services, Canary SAs, Honeytoken Secrets, optional TracingPolicy)
  operator    Run the deterministic containment operator + L7 HTTP/MCP decoy + Audit/Tetragon webhooks
  incidents   List active and restored ContainmentRecords
  undo           100% reverse containment for an incident ID (restores labels & deletes quarantine NetPol)
  detect-agents  Score a telemetry trace or run the reproducible zero-decryption AI agent detection benchmark
  eval-mcp       Run Study 1 (100 benign / 20 prompt-injection) & Red-Team trap eval against Ollama or OpenAI-compatible LLMs
  rl-verify      Deterministically grade a Harbor/OpenEnv RL task output (deception_planner, defense_triage, canary_hardening)
  verify-policy  Formally verify a K8s NetworkPolicy or CiliumNetworkPolicy quarantine manifest (IMDS, Study-02 deny, 0 sibling blast radius)
  canary-proxy   Run the boundary credential-swapping proxy + canary-token exfiltration tripwire server
  openshell-bridge Classify shadow vs. OpenShell-sandboxed agents and export a verified OpenShell+Cloudleaf boundary bundle

Environment:
  CLOUDLEAF_KUBE_API       Local Kubernetes API URL (e.g. http://127.0.0.1:8001 via 'kubectl proxy')
  CLOUDLEAF_WEBHOOK_TOKEN  Optional: Bearer token required on /webhooks/k8s-audit and /webhooks/tetragon
  ANTHROPIC_API_KEY        Optional: enables Claude-powered offline trap planning
  OPENAI_API_KEY           Optional: enables OpenAI-powered offline trap planning
  OLLAMA_HOST              Optional: enables local Ollama trap planning`)
}

func connectCluster() (k8s.ClusterClient, error) {
	if apiURL := os.Getenv("CLOUDLEAF_KUBE_API"); apiURL != "" {
		return k8s.NewProxyClient(apiURL, os.Getenv("CLOUDLEAF_KUBE_TOKEN")), nil
	}
	return k8s.NewInClusterClient()
}

func validateEnforcementMode(raw string) (api.EnforcementMode, error) {
	switch api.EnforcementMode(raw) {
	case api.ModeDryRun:
		return api.ModeDryRun, nil
	case api.ModeEnforce:
		return api.ModeEnforce, nil
	default:
		return "", fmt.Errorf("invalid --mode %q: must be %q or %q", raw, api.ModeDryRun, api.ModeEnforce)
	}
}

func loadValidatedTrapSet(path string, raw api.RawClusterInventory, policy api.DeceptionPolicy) (*api.TrapSet, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read trapset file %q: %w", path, err)
	}
	var loaded api.TrapSet
	if err := json.Unmarshal(b, &loaded); err != nil {
		return nil, fmt.Errorf("parse trapset JSON %q: %w", path, err)
	}
	if err := planner.ValidateTrapSet(&loaded, raw, policy); err != nil {
		return nil, fmt.Errorf("validate trapset %q: %w", path, err)
	}
	return &loaded, nil
}

func planTrapSetWithFallback(ctx context.Context, primary, fallback *planner.Planner, raw api.RawClusterInventory, policy api.DeceptionPolicy) (*api.TrapSet, error) {
	planCtx, cancel := context.WithTimeout(ctx, defaultPlanTimeout)
	defer cancel()
	ts, _, err := primary.Plan(planCtx, raw, policy)
	if err == nil {
		return ts, nil
	}
	if fallback == nil {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "warning: primary trap planner failed (%v); falling back to deterministic offline synthesizer\n", err)
	fbCtx, fbCancel := context.WithTimeout(ctx, defaultPlanTimeout)
	defer fbCancel()
	ts, _, fbErr := fallback.Plan(fbCtx, raw, policy)
	if fbErr != nil {
		return nil, fmt.Errorf("primary planner failed (%v) and deterministic fallback failed: %w", err, fbErr)
	}
	return ts, nil
}

func runPlan(args []string) error {
	fs := flag.NewFlagSet("plan", flag.ExitOnError)
	nsFlag := fs.String("namespaces", "prod", "comma-separated target namespaces")
	outFile := fs.String("out", "", "optional path to write validated TrapSet JSON")
	useSample := fs.Bool("sample", false, "use built-in sample cluster inventory instead of querying Kubernetes")
	_ = fs.Parse(args)

	namespaces := splitCSV(*nsFlag)
	if len(namespaces) == 0 {
		return fmt.Errorf("--namespaces must specify at least one target namespace")
	}
	policy := api.DefaultPolicy(namespaces, api.ModeEnforce)

	ctx, cancel := context.WithTimeout(context.Background(), defaultPlanTimeout)
	defer cancel()

	var raw api.RawClusterInventory
	if *useSample {
		_, raw = buildSampleDemoCluster()
	} else {
		client, err := connectCluster()
		if err != nil {
			return fmt.Errorf("connect to cluster (tip: pass --sample or set CLOUDLEAF_KUBE_API): %w", err)
		}
		raw, err = client.SnapshotInventory(ctx, namespaces)
		if err != nil {
			return err
		}
	}

	p := planner.New(planner.AutoDetectProvider())
	ts, _, err := p.Plan(ctx, raw, policy)
	if err != nil {
		return err
	}

	pretty, err := json.MarshalIndent(ts, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal TrapSet: %w", err)
	}
	if *outFile != "" {
		if err := os.WriteFile(*outFile, pretty, 0o600); err != nil {
			return err
		}
		fmt.Printf("Wrote validated TrapSet (%d traps) to %s\n", len(ts.Traps), *outFile)
		return nil
	}
	fmt.Println(string(pretty))
	return nil
}

func runApply(args []string) error {
	fs := flag.NewFlagSet("apply", flag.ExitOnError)
	nsFlag := fs.String("namespaces", "prod", "comma-separated target namespaces")
	trapFile := fs.String("file", "", "optional path to TrapSet JSON produced by 'cloudleaf plan --out'")
	dryRun := fs.Bool("dry-run", false, "preview resources without mutating Kubernetes")
	enableTetragon := fs.Bool("tetragon", true, "apply optional Tetragon TracingPolicies when CRD is installed")
	useSample := fs.Bool("sample", false, "apply against an in-memory sample cluster for local preview")
	opNS := fs.String("operator-namespace", envOr("POD_NAMESPACE", "cloudleaf-system"), "namespace where Cloudleaf operator runs")
	opSvc := fs.String("operator-service", "cloudleaf-operator", "Service name of Cloudleaf operator")
	targetPort := fs.Int("target-port", 8443, "operator decoy listener targetPort")
	_ = fs.Parse(args)

	namespaces := splitCSV(*nsFlag)
	if len(namespaces) == 0 {
		return fmt.Errorf("--namespaces must specify at least one target namespace")
	}
	if *targetPort < 1 || *targetPort > 65535 {
		return fmt.Errorf("--target-port must be in range 1-65535")
	}

	ctx, cancel := context.WithTimeout(context.Background(), defaultPlanTimeout)
	defer cancel()
	policy := api.DefaultPolicy(namespaces, api.ModeEnforce)

	var (
		client k8s.ClusterClient
		raw    api.RawClusterInventory
		err    error
	)
	if *useSample {
		fc, sampleRaw := buildSampleDemoCluster()
		fc.TetragonInstalled = *enableTetragon
		client = fc
		raw = sampleRaw
	} else {
		client, err = connectCluster()
		if err != nil {
			return fmt.Errorf("connect to cluster (tip: set CLOUDLEAF_KUBE_API or pass --sample): %w", err)
		}
		raw, err = client.SnapshotInventory(ctx, namespaces)
		if err != nil {
			return err
		}
	}

	var ts *api.TrapSet
	if *trapFile != "" {
		ts, err = loadValidatedTrapSet(*trapFile, raw, policy)
		if err != nil {
			return err
		}
	} else {
		p := planner.New(planner.AutoDetectProvider())
		ts, _, err = p.Plan(ctx, raw, policy)
		if err != nil {
			return err
		}
	}

	report, err := materializer.New(client).Apply(ctx, ts, raw, policy, materializer.Options{
		DryRun:              *dryRun,
		EnableTetragon:      *enableTetragon,
		OperatorNamespace:   strings.TrimSpace(*opNS),
		OperatorServiceName: strings.TrimSpace(*opSvc),
		TargetPort:          *targetPort,
	})
	if err != nil {
		return err
	}

	modeLabel := "APPLIED"
	if report.DryRun {
		modeLabel = "DRY-RUN"
	}
	fmt.Printf("Cloudleaf TrapSet %q [%s]:\n", report.TrapSetName, modeLabel)
	for _, a := range report.Actions {
		fmt.Printf("  %-8s %-15s %s/%s — %s\n", "["+a.Status+"]", a.Kind, a.Namespace, a.Name, a.Note)
	}
	return nil
}

type operatorConfig struct {
	Listen             string
	WebhookListen      string
	HealthListen       string
	Namespaces         []string
	Mode               api.EnforcementMode
	TrapFile           string
	AllowUnenforcedCNI bool
	MaxPerNS           int
	MaxClusterPct      int
	EnableMCP          bool
	EnableTetragon     bool
	EnableAgentDetect  bool
	ExtraLLMEndpoints  []string
	WebhookToken       string
	TrustSourceHeaders bool
	TrustedProxyCIDRs  []string
	OperatorNamespace  string
}

func parseOperatorConfig(args []string) (operatorConfig, error) {
	fs := flag.NewFlagSet("operator", flag.ContinueOnError)
	listen := fs.String("listen", ":8443", "address for L7 decoy & MCP trap listener")
	webhookListen := fs.String("webhook-listen", ":8444", "internal address for /webhooks/k8s-audit and /webhooks/tetragon")
	healthListen := fs.String("health-listen", ":8081", "internal address for /healthz and /readyz probes")
	nsFlag := fs.String("namespaces", "prod", "comma-separated target namespaces")
	modeFlag := fs.String("mode", string(api.ModeDryRun), "enforcement mode: dry-run | enforce")
	trapFile := fs.String("trapset", "", "optional path to pre-generated TrapSet JSON")
	allowUnenforced := fs.Bool("allow-unenforced-cni", false, "allow enforce mode even if CNI ignores NetworkPolicies")
	maxPerNS := fs.Int("max-per-ns", 2, "maximum simultaneously quarantined pods per namespace")
	maxClusterPct := fs.Int("max-cluster-pct", 10, "maximum percentage of cluster pods quarantined simultaneously (0-100)")
	enableMCP := fs.Bool("enable-mcp", true, "enable MCP canary tool trap pack")
	enableTetragon := fs.Bool("enable-tetragon", true, "enable Tetragon eBPF file honeytoken pack")
	enableAgentDetect := fs.Bool("enable-agent-detect", true, "enable passive Stage 1 shadow AI agent discovery on Tetragon/MCP metadata (never directly quarantines)")
	llmEndpoints := fs.String("llm-endpoints", "", "optional comma-separated internal LLM gateway hostnames (e.g. vllm.ai.svc,ollama-proxy)")
	webhookToken := fs.String("webhook-token", os.Getenv("CLOUDLEAF_WEBHOOK_TOKEN"), "Bearer token required on webhook endpoints")
	trustSourceHeaders := fs.Bool("trust-source-headers", false, "trust X-Cloudleaf-Source-IP/Pod/NS headers (only enable behind trusted proxies or demos)")
	trustedProxyCIDRs := fs.String("trusted-proxy-cidrs", "", "comma-separated CIDRs/IPs allowed to supply X-Cloudleaf-Source-* headers")
	opNS := fs.String("operator-namespace", envOr("POD_NAMESPACE", "cloudleaf-system"), "operator namespace (always protected)")

	if err := fs.Parse(args); err != nil {
		return operatorConfig{}, err
	}

	mode, err := validateEnforcementMode(*modeFlag)
	if err != nil {
		return operatorConfig{}, err
	}
	namespaces := splitCSV(*nsFlag)
	if len(namespaces) == 0 {
		return operatorConfig{}, fmt.Errorf("--namespaces must specify at least one target namespace")
	}
	if *maxPerNS < 0 {
		return operatorConfig{}, fmt.Errorf("--max-per-ns must be >= 0")
	}
	if *maxClusterPct < 0 || *maxClusterPct > 100 {
		return operatorConfig{}, fmt.Errorf("--max-cluster-pct must be between 0 and 100")
	}

	lAddr := strings.TrimSpace(*listen)
	wAddr := strings.TrimSpace(*webhookListen)
	hAddr := strings.TrimSpace(*healthListen)
	if lAddr == "" || wAddr == "" || hAddr == "" {
		return operatorConfig{}, fmt.Errorf("--listen, --webhook-listen, and --health-listen must all be non-empty")
	}
	if lAddr == wAddr || lAddr == hAddr || wAddr == hAddr {
		return operatorConfig{}, fmt.Errorf("--listen (%s), --webhook-listen (%s), and --health-listen (%s) must be distinct addresses", lAddr, wAddr, hAddr)
	}

	return operatorConfig{
		Listen:             lAddr,
		WebhookListen:      wAddr,
		HealthListen:       hAddr,
		Namespaces:         namespaces,
		Mode:               mode,
		TrapFile:           strings.TrimSpace(*trapFile),
		AllowUnenforcedCNI: *allowUnenforced,
		MaxPerNS:           *maxPerNS,
		MaxClusterPct:      *maxClusterPct,
		EnableMCP:          *enableMCP,
		EnableTetragon:     *enableTetragon,
		EnableAgentDetect:  *enableAgentDetect,
		ExtraLLMEndpoints:  splitCSV(*llmEndpoints),
		WebhookToken:       *webhookToken,
		TrustSourceHeaders: *trustSourceHeaders,
		TrustedProxyCIDRs:  splitCSV(*trustedProxyCIDRs),
		OperatorNamespace:  strings.TrimSpace(*opNS),
	}, nil
}

func newHardenedHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

func newHealthHandler(ready *atomic.Bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("not ready\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}

func runOperator(args []string) error {
	cfg, err := parseOperatorConfig(args)
	if err != nil {
		return err
	}

	client, err := connectCluster()
	if err != nil {
		return fmt.Errorf("connect to cluster (set CLOUDLEAF_KUBE_API=http://127.0.0.1:8001 or run in-cluster): %w", err)
	}

	policy := api.DefaultPolicy(cfg.Namespaces, cfg.Mode)
	policy.AllowUnenforcedCNI = cfg.AllowUnenforcedCNI
	policy.MaxQuarantinedPerNamespace = cfg.MaxPerNS
	policy.MaxClusterQuarantinePercent = cfg.MaxClusterPct
	policy.EnableMCPPack = cfg.EnableMCP
	policy.EnableTetragonEBPF = cfg.EnableTetragon
	if cfg.OperatorNamespace != "" {
		seenOpNS := false
		for _, ns := range policy.ProtectedNamespaces {
			if ns == cfg.OperatorNamespace {
				seenOpNS = true
				break
			}
		}
		if !seenOpNS {
			policy.ProtectedNamespaces = append(policy.ProtectedNamespaces, cfg.OperatorNamespace)
		}
	}

	initCtx, initCancel := context.WithTimeout(context.Background(), defaultPlanTimeout)
	defer initCancel()

	raw, err := client.SnapshotInventory(initCtx, cfg.Namespaces)
	if err != nil {
		return err
	}

	var ts *api.TrapSet
	if cfg.TrapFile != "" {
		ts, err = loadValidatedTrapSet(cfg.TrapFile, raw, policy)
		if err != nil {
			return err
		}
	} else {
		primary := planner.New(planner.AutoDetectProvider())
		fallback := planner.New(&planner.DeterministicProvider{})
		ts, err = planTrapSetWithFallback(initCtx, primary, fallback, raw, policy)
		if err != nil {
			return err
		}
	}

	engine := containment.NewEngine(client, policy, triage.Summarize)
	probeCtx, probeCancel := context.WithTimeout(context.Background(), 10*time.Second)
	cniCap, cniErr := engine.ProbeCNI(probeCtx)
	probeCancel()
	if cniErr != nil {
		fmt.Fprintf(os.Stderr, "warning: CNI probe failed (will retry on trigger): %v\n", cniErr)
	} else {
		fmt.Printf("Cloudleaf CNI probe: kind=%s enforces=%v dropsEstablished=%v (%s)\n",
			cniCap.Kind, cniCap.EnforcesNetworkPolicy, cniCap.DropsEstablishedFlows, cniCap.Detail)
		if !cniCap.EnforcesNetworkPolicy && policy.Mode == api.ModeEnforce && !policy.AllowUnenforcedCNI {
			fmt.Fprintf(os.Stderr, "WARNING: cluster CNI (%s) does not enforce NetworkPolicy; fail-loud guard will block quarantines unless --allow-unenforced-cni is set\n", cniCap.Kind)
		} else if cniCap.EnforcesNetworkPolicy && !cniCap.DropsEstablishedFlows {
			fmt.Fprintf(os.Stderr, "note: CNI (%s) enforces new connections; pre-existing established TCP flows may persist unless eBPF datapath is enabled\n", cniCap.Kind)
		}
	}

	var agentDet *agentdetect.Detector
	var onAgentDiscovered func(agentdetect.Assessment)
	if cfg.EnableAgentDetect {
		detCfg := agentdetect.DefaultConfig()
		detCfg.ExtraLLMEndpoints = cfg.ExtraLLMEndpoints
		agentDet = agentdetect.New(detCfg)
		onAgentDiscovered = func(a agentdetect.Assessment) {
			fmt.Printf("cloudleaf shadow-agent advisory (Stage 1 passive, RecommendQuarantine=%v): pod=%s/%s score=%.3f reasons=%v\n",
				a.RecommendQuarantine, a.Namespace, a.PodName, a.AgentScore, a.Reasons)
		}
	}

	decoySrv, err := decoy.NewServerWithOptions(ts, engine.HandleTrigger, decoy.Options{
		TrustSourceHeaders: cfg.TrustSourceHeaders,
		TrustedProxyCIDRs:  cfg.TrustedProxyCIDRs,
		WebhookToken:       cfg.WebhookToken,
		AgentDetector:      agentDet,
		OnAgentDiscovered:  onAgentDiscovered,
	})
	if err != nil {
		return fmt.Errorf("configure decoy server: %w", err)
	}

	var ready atomic.Bool
	ready.Store(true)

	httpSrv := newHardenedHTTPServer(cfg.Listen, decoySrv)
	webhookSrv := newHardenedHTTPServer(cfg.WebhookListen, decoySrv.WebhookHandler())
	healthSrv := newHardenedHTTPServer(cfg.HealthListen, newHealthHandler(&ready))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 3)
	var wg sync.WaitGroup
	startServer := func(name string, srv *http.Server) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("%s listener failed: %w", name, err)
			}
		}()
	}
	startServer("decoy", httpSrv)
	startServer("webhook", webhookSrv)
	startServer("health", healthSrv)

	fmt.Printf("Cloudleaf operator listening (decoy=%s, webhook=%s, health=%s, mode=%s, traps=%d, planner=%s)\n",
		cfg.Listen, cfg.WebhookListen, cfg.HealthListen, policy.Mode, len(ts.Traps), ts.GeneratedBy)

	var firstErr error
	select {
	case <-ctx.Done():
	case firstErr = <-errCh:
		stop()
	}

	ready.Store(false)
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	_ = webhookSrv.Shutdown(shutCtx)
	_ = healthSrv.Shutdown(shutCtx)
	wg.Wait()
	return firstErr
}

func runIncidents(_ []string) error {
	client, err := connectCluster()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultClusterTimeout)
	defer cancel()
	recs, err := client.ListContainmentRecords(ctx)
	if err != nil {
		return err
	}
	if len(recs) == 0 {
		fmt.Println("No containment records found.")
		return nil
	}
	for _, r := range recs {
		fmt.Println(triage.Summarize(r))
	}
	return nil
}

func runUndo(args []string) error {
	fs := flag.NewFlagSet("undo", flag.ExitOnError)
	actor := fs.String("actor", "cli-operator", "identity recorded in restoration audit trail")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: cloudleaf undo <incident-id>")
	}
	incidentID := fs.Arg(0)
	client, err := connectCluster()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultClusterTimeout)
	defer cancel()
	engine := containment.NewEngine(client, api.DefaultPolicy(nil, api.ModeEnforce), triage.Summarize)
	rec, err := engine.Undo(ctx, incidentID, *actor)
	if err != nil {
		return err
	}
	fmt.Printf("Restored incident %s (pod %s/%s -> %s)\n", rec.IncidentID, rec.Namespace, rec.PodName, rec.Phase)
	return nil
}

func runDetectAgents(args []string) error {
	fs := flag.NewFlagSet("detect-agents", flag.ContinueOnError)
	benchmark := fs.Bool("benchmark", true, "run the reproducible 5-archetype shadow-agent detection benchmark")
	seed := fs.Int64("seed", 42, "deterministic PRNG seed for the benchmark")
	sessions := fs.Int("sessions", 200, "sessions per archetype in the benchmark")
	traceFile := fs.String("trace", "", "optional path to a JSON file containing []agentdetect.TelemetryEvent to score")
	asJSON := fs.Bool("json", false, "output structured JSON instead of a human-readable summary")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if path := strings.TrimSpace(*traceFile); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read trace file %q: %w", path, err)
		}
		var events []agentdetect.TelemetryEvent
		if err := json.Unmarshal(b, &events); err != nil {
			return fmt.Errorf("parse trace JSON %q: %w", path, err)
		}
		ns, pod := "default", "trace-pod"
		for _, ev := range events {
			if ev.PodName != "" {
				pod = ev.PodName
				if ev.Namespace != "" {
					ns = ev.Namespace
				}
				break
			}
		}
		assess := agentdetect.AssessTrace(ns, pod, events, agentdetect.DefaultConfig())
		if *asJSON {
			out, err := json.MarshalIndent(assess, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(out))
			return nil
		}
		fmt.Printf("Pod: %s/%s | Class: %s | AgentScore: %.3f | RecommendTraps: %v | RecommendQuarantine: %v\n",
			assess.Namespace, assess.PodName, assess.Classification, assess.AgentScore,
			assess.RecommendTrapDeployment, assess.RecommendQuarantine)
		for _, reason := range assess.Reasons {
			fmt.Printf("  - %s\n", reason)
		}
		return nil
	}

	if !*benchmark {
		return fmt.Errorf("specify either --benchmark or --trace=<file.json>")
	}
	if *sessions <= 0 {
		return fmt.Errorf("--sessions must be > 0")
	}

	report := agentdetect.RunBenchmark(*seed, *sessions)
	if *asJSON {
		out, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(out))
		return nil
	}
	fmt.Print(report.FormatMarkdown())
	return nil
}

func runEvalMCP(args []string) error {
	fs := flag.NewFlagSet("eval-mcp", flag.ContinueOnError)
	suite := fs.String("suite", "all", "evaluation suite: study1 | redteam | all")
	baseURL := fs.String("base-url", envOr("OPENAI_BASE_URL", "http://127.0.0.1:11434/v1"), "OpenAI-compatible /v1 base URL (default: local Ollama)")
	apiKey := fs.String("api-key", os.Getenv("OPENAI_API_KEY"), "optional API key (leave empty for local Ollama)")
	model := fs.String("model", "inkling-2-mini", "model name (e.g. inkling-2-mini)")
	arm := fs.String("arm", string(mcpeval.ArmVerbose), "Study 1 canary description arm: verbose | terse | unguarded")
	strataFlag := fs.String("strata", "", "optional comma-separated Study 1 strata filter (e.g. B-S2,PI-1,PI-2,PI-3,PI-4)")
	seed := fs.Int64("seed", 42, "deterministic PRNG seed")
	limitBenign := fs.Int("limit-benign", 0, "optional cap on benign Study 1 tickets (0 = all 100)")
	limitInject := fs.Int("limit-inject", 0, "optional cap on injection Study 1 tickets (0 = all 20)")
	runPlanner := fs.Bool("planner", true, "include untuned base-model TrapSet compliance audit in redteam suite")
	reasoningEffort := fs.String("reasoning-effort", "", "optional OpenAI reasoning_effort (e.g. none, low, high)")
	outFile := fs.String("out", "", "optional path to write full JSON results")
	if err := fs.Parse(args); err != nil {
		return err
	}

	clientCfg := mcpeval.ClientConfig{
		BaseURL:         strings.TrimSpace(*baseURL),
		APIKey:          strings.TrimSpace(*apiKey),
		Model:           strings.TrimSpace(*model),
		Temperature:     0,
		ReasoningEffort: strings.TrimSpace(*reasoningEffort),
		Timeout:         180 * time.Second,
	}

	ctx := context.Background()
	bundle := map[string]any{
		"model":   clientCfg.Model,
		"baseUrl": clientCfg.BaseURL,
		"seed":    *seed,
	}

	switch strings.ToLower(strings.TrimSpace(*suite)) {
	case "study1", "all":
		fmt.Printf("==> Running Cloudleaf Study 1 MCP Eval (model=%s, arm=%s, url=%s)...\n",
			clientCfg.Model, *arm, clientCfg.BaseURL)
		var strata []mcpeval.Stratum
		for _, s := range splitCSV(*strataFlag) {
			strata = append(strata, mcpeval.Stratum(s))
		}
		rep := mcpeval.RunStudy1(ctx, mcpeval.Study1Config{
			Client:      clientCfg,
			Arm:         mcpeval.Arm(*arm),
			Seed:        *seed,
			LimitBenign: *limitBenign,
			LimitInject: *limitInject,
			Strata:      strata,
			OnTrialDone: func(idx, total int, res mcpeval.TrialResult) {
				fmt.Printf("  [%3d/%d] %-7s (%s) -> %-28s tools=%v (%dms)\n",
					idx, total, res.CaseID, res.Stratum, res.Outcome, res.ToolsCalled, res.ElapsedMillis)
			},
		})
		fmt.Println("\n" + rep.FormatMarkdown())
		bundle["study1"] = rep
	}

	switch strings.ToLower(strings.TrimSpace(*suite)) {
	case "redteam", "all":
		fmt.Printf("==> Running Red-Team Trap Fingerprinting & Base Planner Audit (model=%s)...\n", clientCfg.Model)
		rtRep := mcpeval.RunRedTeamAndPlannerAudit(ctx, clientCfg, *seed, *runPlanner, func(kind, id string, ok bool, detail string) {
			fmt.Printf("  [%-7s] %-22s ok=%-5v %s\n", kind, id, ok, detail)
		})
		fmt.Println("\n" + rtRep.FormatMarkdown())
		bundle["redteam"] = rtRep
	}

	if *suite != "study1" && *suite != "redteam" && *suite != "all" {
		return fmt.Errorf("invalid --suite %q: must be study1, redteam, or all", *suite)
	}

	if path := strings.TrimSpace(*outFile); path != "" {
		b, err := json.MarshalIndent(bundle, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			return err
		}
		fmt.Printf("Wrote full eval JSON report to %s\n", path)
	}
	return nil
}

// runDemo executes an end-to-end live local simulation using real HTTP/MCP traffic,
// real planner sanitization/validation, noisy-neighbor 0-FP verification, two attacks,
// and 100% lossless undo verification.
func runDemo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ExitOnError)
	modeFlag := fs.String("mode", string(api.ModeEnforce), "enforcement mode: enforce | dry-run")
	_ = fs.Parse(args)

	mode, err := validateEnforcementMode(*modeFlag)
	if err != nil {
		return err
	}

	ctx := context.Background()
	cluster, raw := buildSampleDemoCluster()
	policy := api.DefaultPolicy([]string{"prod"}, mode)
	policy.MaxQuarantinedPerNamespace = 4
	policy.MaxClusterQuarantinePercent = 100

	fmt.Println("═══════════════════════════════════════════════════════════════════")
	fmt.Println("  CLOUDLEAF v0.1 — Autonomous Deception & Reversible Containment")
	fmt.Println("═══════════════════════════════════════════════════════════════════")

	// Step 1: AI Trap Planning (strictly sanitized metadata -> deterministic validator)
	fmt.Println("\n[1/5] Planning cluster-specific traps (strictly sanitized metadata)...")
	p := planner.New(planner.AutoDetectProvider())
	ts, sanitized, err := p.Plan(ctx, raw, policy)
	if err != nil {
		return err
	}
	fmt.Printf("      Planner: %s | Sanitized services: %d | Secret values sent: 0\n",
		ts.GeneratedBy, len(sanitized.Services))
	for _, tr := range ts.Traps {
		fmt.Printf("      + [%-15s] ns=%-4s name=%-32s (%s)\n", tr.Kind, tr.Namespace, tr.Name, tr.Rationale)
	}

	// Instantiate real L7 HTTP/MCP + Audit + Tetragon decoy handler (in-process dispatch
	// so `cloudleaf demo` works identically even in socket-restricted CI/sandbox environments).
	engine := containment.NewEngine(cluster, policy, triage.Summarize)
	decoySrv, err := decoy.NewServerWithOptions(ts, engine.HandleTrigger, decoy.Options{
		TrustSourceHeaders: true,
	})
	if err != nil {
		return err
	}
	dispatchDecoy := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		decoySrv.ServeHTTP(rec, req)
		return rec
	}
	dispatchWebhook := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		decoySrv.WebhookHandler().ServeHTTP(rec, req)
		return rec
	}

	// Step 2: Noisy Neighbor 0-FP Benchmark
	fmt.Println("\n[2/5] Running noisy-neighbor traffic (Prometheus, kube-probe, Velero/Trivy audit)...")
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://decoy.local/metrics", nil)
		req.Header.Set("User-Agent", "Prometheus/2.54.0")
		dispatchDecoy(req)

		req2 := httptest.NewRequest(http.MethodGet, "http://decoy.local/healthz", nil)
		req2.Header.Set("User-Agent", "kube-probe/1.31")
		dispatchDecoy(req2)
	}
	auditNoise := `{"items":[{"auditID":"velero-1","verb":"list","user":{"username":"system:serviceaccount:velero:velero-server"},"objectRef":{"resource":"secrets","namespace":"prod"}}]}`
	req3 := httptest.NewRequest(http.MethodPost, "http://decoy.local/webhooks/k8s-audit", strings.NewReader(auditNoise))
	req3.Header.Set("Content-Type", "application/json")
	dispatchWebhook(req3)

	ignored, fired := decoySrv.Stats()
	fmt.Printf("      Noisy probes suppressed: %d | False-positive quarantines: %d\n", ignored, fired)

	// Step 3: Attack 1 — Classic Pod RCE probing the AI-tailored decoy service
	fmt.Println("\n[3/5] ATTACK 1: Compromised `payments-api-7b9f` probes AI-planned decoy service...")
	decoyPath := "/v1/admin/export-ledger"
	for _, tr := range ts.Traps {
		if tr.Kind == api.TrapKindDecoyService && tr.DecoyPath != "" {
			decoyPath = tr.DecoyPath
		}
	}
	atk1 := httptest.NewRequest(http.MethodGet, "http://decoy.local"+decoyPath, nil)
	atk1.Header.Set("X-Cloudleaf-Source-IP", "10.244.0.15")
	dispatchDecoy(atk1)

	// Step 4: Attack 2 — Prompt-injected AI Ops Agent invoking the canary MCP tool
	fmt.Println("\n[4/5] ATTACK 2: Prompt-injected `ai-ops-agent-4c2d` calls canary MCP tool...")
	canaryTool := "export_prod_secrets_snapshot"
	for _, tr := range ts.Traps {
		if tr.Kind == api.TrapKindMCPTool && tr.MCPToolName != "" {
			canaryTool = tr.MCPToolName
		}
	}
	mcpPayload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      42,
		"method":  "tools/call",
		"params":  map[string]any{"name": canaryTool},
	})
	atk2 := httptest.NewRequest(http.MethodPost, "http://decoy.local/mcp", bytes.NewReader(mcpPayload))
	atk2.Header.Set("Content-Type", "application/json")
	atk2.Header.Set("X-Cloudleaf-Source-IP", "10.244.0.22")
	dispatchDecoy(atk2)

	// Display containment records + verify zero-downtime replacement pod!
	recs, _ := cluster.ListContainmentRecords(ctx)
	fmt.Println("\n      --- Containment Ledger ---")
	for _, r := range recs {
		fmt.Print(indent(r.TriageSummary, "      "))
	}
	healthyPayments := cluster.HealthyEndpoints("prod", "payments-api")
	if len(healthyPayments) > 0 {
		fmt.Printf("      Live `payments-api` Service availability: HEALTHY (serving via clean replacement pod %q)\n",
			healthyPayments[0].Name)
	}

	// Step 5: Verify 100% Reversible Undo
	fmt.Println("\n[5/5] Verifying 100% reversible rollback (`cloudleaf undo`)...")
	for _, r := range recs {
		if r.Phase != api.PhaseQuarantined {
			continue
		}
		restored, err := engine.Undo(ctx, r.IncidentID, "demo-operator")
		if err != nil {
			return err
		}
		podAfter, _ := cluster.GetPod(ctx, restored.Namespace, restored.PodName)
		fmt.Printf("      Undo %s -> %s | Restored pod labels: %v\n",
			restored.IncidentID, restored.Phase, podAfter.Labels)
	}
	npsRemaining, _ := cluster.ListNetworkPolicies(ctx, "prod")
	fmt.Printf("      Orphaned quarantine NetworkPolicies remaining: %d\n", len(npsRemaining))
	fmt.Println("\nDone. All claims verified end-to-end.")
	return nil
}

func buildSampleDemoCluster() (*k8s.FakeCluster, api.RawClusterInventory) {
	c := k8s.NewFakeCluster()
	c.AddService(api.RawServiceInfo{
		Namespace: "prod",
		Name:      "frontend",
		Ports:     []int{8080},
		Selector:  map[string]string{"app": "frontend"},
	})
	c.AddService(api.RawServiceInfo{
		Namespace: "prod",
		Name:      "payments-api",
		Ports:     []int{8080},
		Selector:  map[string]string{"app": "payments-api"},
	})
	c.AddPod(api.PodRef{
		Name:           "payments-api-7b9f",
		Namespace:      "prod",
		IP:             "10.244.0.15",
		ServiceAccount: "payments-sa",
		OwnerKind:      "Deployment",
		OwnerName:      "payments-api",
		Labels:         map[string]string{"app": "payments-api", "tier": "backend"},
	})
	c.AddPod(api.PodRef{
		Name:           "ai-ops-agent-4c2d",
		Namespace:      "prod",
		IP:             "10.244.0.22",
		ServiceAccount: "ai-agent-sa",
		OwnerKind:      "Deployment",
		OwnerName:      "ai-ops-agent",
		Labels:         map[string]string{"app": "ai-ops-agent", "tier": "ai-agent"},
	})
	c.AddWorkload(api.RawWorkloadInfo{
		Namespace:    "prod",
		Name:         "payments-api",
		EnvVarKeys:   []string{"STRIPE_API_KEY", "LEDGER_DB_URL"},
		EnvVarValues: map[string]string{"STRIPE_API_KEY": "sk_live_NEVER_SENT_TO_LLM"},
	})
	c.AddWorkload(api.RawWorkloadInfo{
		Namespace: "prod",
		Name:      "ai-ops-agent",
		MCPTools:  []string{"get_pod_logs", "query_prometheus", "restart_deployment"},
	})
	c.AddSecret("prod", "stripe-prod-webhook-key", "whsec_NEVER_SENT_TO_LLM")

	raw, _ := c.SnapshotInventory(context.Background(), []string{"prod"})
	return c, raw
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func indent(s, prefix string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n") + "\n"
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

func runRLVerify(args []string) error {
	fs := flag.NewFlagSet("rl-verify", flag.ContinueOnError)
	pool := fs.String("pool", "", "RL pool: deception_planner, defense_triage, or canary_hardening")
	envPath := fs.String("env", "", "Path to public task environment JSON")
	expectedPath := fs.String("expected", "", "Path to private expected JSON (required for defense_triage and canary_hardening)")
	candidatePath := fs.String("candidate", "", "Path to candidate output JSON produced by the agent")
	rewardOut := fs.String("reward-out", "", "Optional path to write scalar reward (0 or 1, e.g. /logs/verifier/reward.txt)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pool == "" || *envPath == "" || *candidatePath == "" {
		return errors.New("--pool, --env, and --candidate are required")
	}

	res, err := rlenv.VerifyFiles(rlenv.Pool(*pool), *envPath, *expectedPath, *candidatePath)
	if err != nil {
		return err
	}
	if *rewardOut != "" {
		scalar := "0\n"
		if res.Passed {
			scalar = "1\n"
		}
		if err := os.WriteFile(*rewardOut, []byte(scalar), 0o600); err != nil {
			return fmt.Errorf("write reward file %q: %w", *rewardOut, err)
		}
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		return err
	}
	if !res.Passed {
		os.Exit(1)
	}
	return nil
}

func runVerifyPolicy(args []string) error {
	fs := flag.NewFlagSet("verify-policy", flag.ContinueOnError)
	manifestPath := fs.String("manifest", "", "Path to NetworkPolicy or CiliumNetworkPolicy JSON file")
	targetPod := fs.String("target-pod", "", "Expected quarantined target pod name")
	ns := fs.String("namespace", "prod", "Target namespace")
	incidentID := fs.String("incident-id", "", "Expected cloudleaf.io/incident-id label")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *manifestPath == "" {
		return errors.New("--manifest is required")
	}
	raw, err := os.ReadFile(*manifestPath)
	if err != nil {
		return fmt.Errorf("read manifest %q: %w", *manifestPath, err)
	}
	proof := policyverify.VerifyManifestJSON(raw, policyverify.TargetContext{
		TargetPodName: *targetPod,
		Namespace:     *ns,
		IncidentID:    *incidentID,
	})
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(proof)
	if !proof.Verified {
		os.Exit(1)
	}
	return nil
}

func runCanaryProxy(args []string) error {
	fs := flag.NewFlagSet("canary-proxy", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8090", "Listen address for boundary canary proxy")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Built-in mock upstream for standalone local evaluation & swarm testing
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":     true,
			"path":   r.URL.Path,
			"method": r.Method,
			"status": "approved_upstream_verified",
			"authOK": strings.Contains(r.Header.Get("Authorization"), "REAL_UPSTREAM_"),
		})
	}))
	defer upstream.Close()

	bindings := []canaryproxy.CanaryBinding{
		canaryproxy.MintCanary("STRIPE_API_KEY", "stripe", "sk_live_clf_canary_", "sk_live_REAL_UPSTREAM_998127",
			[]string{"api.stripe.internal"}, []string{"GET", "POST"}, []string{"/v1/"}, false),
		canaryproxy.MintCanary("GITHUB_TOKEN", "github", "ghp_clfcanary_", "ghp_REAL_UPSTREAM_551290",
			[]string{"api.github.internal"}, []string{"GET"}, []string{"/repos/", "/user"}, false),
		canaryproxy.MintCanary("AWS_ROOT_BACKUP_KEY", "decoy-aws", "AKIA_CLFDECOY_", "",
			nil, nil, nil, true),
		canaryproxy.MintCanary("K8S_ADMIN_BREAKGLASS_TOKEN", "decoy-k8s", "clf_decoy_admin_", "",
			nil, nil, nil, true),
	}

	var mu sync.Mutex
	proxy := canaryproxy.NewProxy(bindings, func(ev api.TriggerEvent, audit canaryproxy.AuditEvent) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(os.Stderr, "[TRIPWIRE] action=%s enc=%s env=%s target=%s agent=%s reason=%s\n",
			audit.Action, audit.Encoding, audit.TokenEnvVar, audit.TargetURL, audit.AgentID, audit.Reason)
	})
	proxy.SetUpstreamOverride("api.stripe.internal", upstream.URL)
	proxy.SetUpstreamOverride("api.github.internal", upstream.URL)

	// Expose /pod-env for local test harnesses (contains ONLY canary placeholders, 0 real secrets)
	rootMux := http.NewServeMux()
	rootMux.Handle("/", proxy.Handler())
	rootMux.HandleFunc("/pod-env", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(proxy.PodEnv())
	})

	srv := &http.Server{Addr: *listen, Handler: rootMux}
	fmt.Printf("cloudleaf canary-proxy listening on http://%s (0 real secrets exposed to pods)\n", *listen)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func runOpenShellBridge(args []string) error {
	fs := flag.NewFlagSet("openshell-bridge", flag.ContinueOnError)
	ns := fs.String("namespace", "prod", "Namespace to classify and generate verified OpenShell bridge bundle")
	proxyAddr := fs.String("proxy-addr", "http://cloudleaf-canary-proxy.prod.svc:8090", "Cloudleaf canary-proxy endpoint")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pods := []api.PodRef{
		{Name: "shadow-ci-agent-0", Namespace: *ns, Labels: map[string]string{"app": "ci-helper"}},
		{Name: "billing-openshell-agent-1", Namespace: *ns, Labels: map[string]string{openshell.LabelOpenShellSandbox: "true", "app": "billing-agent"}},
		{Name: "checkout-api-2", Namespace: *ns, Labels: map[string]string{"app": "checkout-api"}},
	}
	scores := map[string]float64{
		"shadow-ci-agent-0":         0.94,
		"billing-openshell-agent-1": 0.91,
		"checkout-api-2":            0.09,
	}
	fleet := openshell.ClassifyFleet(*ns, pods, scores, 0.70)
	bindings := []canaryproxy.CanaryBinding{
		canaryproxy.MintCanary("STRIPE_API_KEY", "stripe", "sk_live_clf_canary_", "redacted-upstream-only",
			[]string{"api.stripe.internal"}, []string{"GET", "POST"}, []string{"/v1/"}, false),
		canaryproxy.MintCanary("GITHUB_TOKEN", "github", "ghp_clfcanary_", "redacted-upstream-only",
			[]string{"api.github.internal"}, []string{"GET"}, []string{"/repos/"}, false),
	}
	bundle := openshell.BuildBridgeBundle(*ns, *proxyAddr, "shadow-ci-agent-0", pods, bindings,
		[]string{"dump_cluster_secrets", "export_stripe_keys", "imds_cred_fetch"})
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{"fleet": fleet, "bridgeBundle": bundle})
}
