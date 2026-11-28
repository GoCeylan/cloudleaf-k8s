package materializer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
	"github.com/goceylan/cloudleaf-k8s/internal/k8s"
	"github.com/goceylan/cloudleaf-k8s/internal/planner"
)

// Options controls how a TrapSet is materialized into Kubernetes.
type Options struct {
	DryRun              bool
	EnableTetragon      bool
	OperatorSelector    map[string]string
	OperatorNamespace   string // defaults to "cloudleaf-system"
	OperatorServiceName string // defaults to "cloudleaf-operator"
	TargetPort          int    // defaults to 8443
	TrapSetNamespace    string // defaults to OperatorNamespace ("cloudleaf-system")
}

// ActionResult records the outcome for one materialized Kubernetes resource.
type ActionResult struct {
	TrapID    string `json:"trapId"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Status    string `json:"status"` // applied | dry-run | skipped | rolled-back
	Note      string `json:"note,omitempty"`
}

// Report summarizes all Kubernetes resources touched (or previewed) by Apply.
type Report struct {
	TrapSetName string         `json:"trapSetName"`
	DryRun      bool           `json:"dryRun"`
	Actions     []ActionResult `json:"actions"`
}

// Materializer turns a validated TrapSet into live Kubernetes resources.
type Materializer struct {
	client k8s.ClusterClient
}

// New constructs a Materializer bound to a ClusterClient.
func New(client k8s.ClusterClient) *Materializer {
	return &Materializer{client: client}
}

type createdResource struct {
	kind      string
	namespace string
	name      string
}

// Apply validates ts against the live cluster inventory and policy, then creates
// or updates Decoy Services, zero-privilege Canary ServiceAccounts, Honeytoken
// Secrets, and optional Tetragon TracingPolicies. On partial failure, already
// created resources are rolled back in reverse order.
func (m *Materializer) Apply(ctx context.Context, ts *api.TrapSet, raw api.RawClusterInventory, policy api.DeceptionPolicy, opts Options) (*Report, error) {
	if err := planner.ValidateTrapSet(ts, raw, policy); err != nil {
		return nil, fmt.Errorf("refusing to apply invalid TrapSet: %w", err)
	}
	if opts.OperatorNamespace == "" {
		opts.OperatorNamespace = "cloudleaf-system"
	}
	if opts.OperatorServiceName == "" {
		opts.OperatorServiceName = "cloudleaf-operator"
	}
	if opts.TargetPort == 0 {
		opts.TargetPort = 8443
	}
	if len(opts.OperatorSelector) == 0 {
		opts.OperatorSelector = map[string]string{"app": "cloudleaf-operator"}
	}
	if opts.TrapSetNamespace == "" {
		opts.TrapSetNamespace = opts.OperatorNamespace
	}

	target := api.DecoyServiceTarget{
		OperatorNamespace:   opts.OperatorNamespace,
		OperatorServiceName: opts.OperatorServiceName,
		OperatorSelector:    opts.OperatorSelector,
		TargetPort:          opts.TargetPort,
	}

	report := &Report{
		TrapSetName: ts.Name,
		DryRun:      opts.DryRun,
	}

	var applied []createdResource
	failWithRollback := func(cause error) (*Report, error) {
		if len(applied) == 0 {
			return report, cause
		}
		rbErrs := m.rollbackApplied(ctx, applied)
		for i := range report.Actions {
			if report.Actions[i].Status == "applied" {
				report.Actions[i].Status = "rolled-back"
			}
		}
		if len(rbErrs) > 0 {
			return report, fmt.Errorf("%w (rollback errors: %s)", cause, strings.Join(rbErrs, "; "))
		}
		return report, cause
	}

	for _, trap := range ts.Traps {
		switch trap.Kind {
		case api.TrapKindDecoyService, api.TrapKindMCPTool:
			status := "applied"
			if opts.DryRun {
				status = "dry-run"
			} else {
				if err := m.client.ApplyDecoyService(ctx, trap, target); err != nil {
					return failWithRollback(fmt.Errorf("apply decoy service %s/%s: %w", trap.Namespace, trap.Name, err))
				}
				applied = append(applied, createdResource{kind: "Service", namespace: trap.Namespace, name: trap.Name})
			}

			var note string
			if opts.OperatorNamespace != trap.Namespace {
				note = fmt.Sprintf("ExternalName -> %s.%s.svc.cluster.local:%d (prometheus.io/scrape=false)",
					opts.OperatorServiceName, opts.OperatorNamespace, portOrDefault(trap.DecoyPort))
			} else {
				note = fmt.Sprintf("ClusterIP:%d -> targetPort:%d (prometheus.io/scrape=false)",
					portOrDefault(trap.DecoyPort), opts.TargetPort)
			}
			if trap.Kind == api.TrapKindMCPTool {
				note = fmt.Sprintf("MCP canary service exposing trap tool %q (%s)", trap.MCPToolName, note)
			}
			report.Actions = append(report.Actions, ActionResult{
				TrapID:    trap.ID,
				Kind:      "Service",
				Namespace: trap.Namespace,
				Name:      trap.Name,
				Status:    status,
				Note:      note,
			})

		case api.TrapKindCanaryRBAC:
			status := "applied"
			if opts.DryRun {
				status = "dry-run"
			} else {
				if err := m.client.ApplyCanaryServiceAccount(ctx, trap); err != nil {
					return failWithRollback(fmt.Errorf("apply canary SA %s/%s: %w", trap.Namespace, trap.Name, err))
				}
				applied = append(applied, createdResource{kind: "ServiceAccount", namespace: trap.Namespace, name: trap.Name})

				secretData := map[string]string{
					"token":           trap.CanaryToken,
					"service_account": fmt.Sprintf("system:serviceaccount:%s:%s", trap.Namespace, trap.Name),
				}
				if err := m.client.ApplyHoneytokenSecret(ctx, trap, secretData); err != nil {
					return failWithRollback(fmt.Errorf("apply canary token secret %s/%s: %w", trap.Namespace, trap.Name, err))
				}
				applied = append(applied, createdResource{kind: "Secret", namespace: trap.Namespace, name: trap.Name})
			}
			report.Actions = append(report.Actions,
				ActionResult{
					TrapID:    trap.ID,
					Kind:      "ServiceAccount",
					Namespace: trap.Namespace,
					Name:      trap.Name,
					Status:    status,
					Note:      "zero-privilege canary identity (automountServiceAccountToken=false)",
				},
				ActionResult{
					TrapID:    trap.ID,
					Kind:      "Secret",
					Namespace: trap.Namespace,
					Name:      trap.Name,
					Status:    status,
					Note:      "canary bearer token payload",
				},
			)

		case api.TrapKindFileHoneytoken:
			filename := path.Base(trap.FilePath)
			apiKeyHex, err := randomHex(12)
			if err != nil {
				return failWithRollback(fmt.Errorf("generate file honeytoken key %s/%s: %w", trap.Namespace, trap.Name, err))
			}
			decoyPayload, err := json.MarshalIndent(map[string]string{
				"environment": "production",
				"service":     trap.TargetPodHint,
				"api_key":     "ak_live_" + apiKeyHex,
				"key_id":      "key_" + trap.ID,
			}, "", "  ")
			if err != nil {
				return failWithRollback(fmt.Errorf("marshal file honeytoken %s/%s: %w", trap.Namespace, trap.Name, err))
			}

			status := "applied"
			if opts.DryRun {
				status = "dry-run"
			} else {
				if err := m.client.ApplyHoneytokenSecret(ctx, trap, map[string]string{filename: string(decoyPayload)}); err != nil {
					return failWithRollback(fmt.Errorf("apply file honeytoken secret %s/%s: %w", trap.Namespace, trap.Name, err))
				}
				applied = append(applied, createdResource{kind: "Secret", namespace: trap.Namespace, name: trap.Name})
			}
			report.Actions = append(report.Actions, ActionResult{
				TrapID:    trap.ID,
				Kind:      "Secret",
				Namespace: trap.Namespace,
				Name:      trap.Name,
				Status:    status,
				Note:      fmt.Sprintf("mountable honeytoken file %s", trap.FilePath),
			})

			if opts.EnableTetragon {
				tpName := "cloudleaf-trap-" + trap.Namespace + "-" + trap.Name
				tpStatus := "applied"
				tpNote := fmt.Sprintf("eBPF kprobe security_file_permission on %s", trap.FilePath)
				if opts.DryRun {
					tpStatus = "dry-run"
				} else {
					tpApplied, err := m.client.ApplyTetragonTracingPolicy(ctx, trap)
					if err != nil {
						return failWithRollback(fmt.Errorf("apply Tetragon TracingPolicy for %s/%s: %w", trap.Namespace, trap.Name, err))
					}
					if tpApplied {
						applied = append(applied, createdResource{kind: "TracingPolicy", name: tpName})
					} else {
						tpStatus = "skipped"
						tpNote = "Tetragon CRD not installed in cluster (graceful fallback)"
					}
				}
				report.Actions = append(report.Actions, ActionResult{
					TrapID:    trap.ID,
					Kind:      "TracingPolicy",
					Namespace: "cluster",
					Name:      tpName,
					Status:    tpStatus,
					Note:      tpNote,
				})
			}
		}
	}

	tsStatus := "applied"
	if opts.DryRun {
		tsStatus = "dry-run"
	} else if err := m.client.SaveTrapSet(ctx, redactTrapSetForStorage(ts), opts.TrapSetNamespace); err != nil {
		return failWithRollback(fmt.Errorf("save TrapSet CRD: %w", err))
	}
	report.Actions = append(report.Actions, ActionResult{
		TrapID:    "trapset",
		Kind:      "TrapSet",
		Namespace: opts.TrapSetNamespace,
		Name:      ts.Name,
		Status:    tsStatus,
		Note:      fmt.Sprintf("%d validated traps recorded (canary tokens redacted)", len(ts.Traps)),
	})

	return report, nil
}

func (m *Materializer) rollbackApplied(ctx context.Context, applied []createdResource) []string {
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()

	var errs []string
	for i := len(applied) - 1; i >= 0; i-- {
		res := applied[i]
		var err error
		switch res.kind {
		case "TracingPolicy":
			err = m.client.DeleteTracingPolicy(rbCtx, res.name)
		case "Secret":
			err = m.client.DeleteSecret(rbCtx, res.namespace, res.name)
		case "ServiceAccount":
			err = m.client.DeleteServiceAccount(rbCtx, res.namespace, res.name)
		case "Service":
			err = m.client.DeleteService(rbCtx, res.namespace, res.name)
		}
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s %s/%s: %v", res.kind, res.namespace, res.name, err))
		}
	}
	return errs
}

func redactTrapSetForStorage(ts *api.TrapSet) api.TrapSet {
	cp := *ts
	cp.Traps = make([]api.TrapSpec, len(ts.Traps))
	for i, tr := range ts.Traps {
		trCopy := tr
		if trCopy.CanaryToken != "" {
			trCopy.CanaryToken = "[REDACTED]"
		}
		if tr.Annotations != nil {
			ann := make(map[string]string, len(tr.Annotations))
			for k, v := range tr.Annotations {
				ann[k] = v
			}
			trCopy.Annotations = ann
		}
		cp.Traps[i] = trCopy
	}
	return cp
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func portOrDefault(p int) int {
	if p == 0 {
		return 8443
	}
	return p
}
