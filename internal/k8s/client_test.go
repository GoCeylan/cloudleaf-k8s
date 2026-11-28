package k8s

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newTestClient(h http.HandlerFunc) *RESTClient {
	c := NewProxyClient("http://k8s.local", "test-token")
	c.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			h(rec, r)
			return rec.Result(), nil
		}),
	}
	return c
}

func TestRESTClientRecordsConcurrentAccessAndBoundedCache(t *testing.T) {
	// Mock server returns 404 on CRD endpoint to exercise the bounded local fallback cache.
	c := newTestClient(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	ctx := context.Background()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 160; i++ {
				id := fmt.Sprintf("inc-%d-%d", worker, i)
				rec := api.ContainmentRecord{
					IncidentID:  id,
					Phase:       api.PhaseDryRunRecorded,
					PodName:     "pod-a",
					Namespace:   "prod",
					TriggeredAt: time.Now().UTC(),
					Snapshot: api.PodSnapshot{
						OriginalLabels: map[string]string{"app": "pay"},
					},
				}
				if err := c.SaveContainmentRecord(ctx, rec); err != nil {
					t.Errorf("SaveContainmentRecord failed: %v", err)
				}
				_, _ = c.GetContainmentRecord(ctx, id)
				_, _ = c.ListContainmentRecords(ctx)
			}
		}(g)
	}
	wg.Wait()

	list, err := c.ListContainmentRecords(ctx)
	if err != nil {
		t.Fatalf("ListContainmentRecords failed: %v", err)
	}
	if len(list) > maxCachedRecords {
		t.Fatalf("expected bounded cache <= %d, got %d", maxCachedRecords, len(list))
	}
}

func TestRESTClientCRDRecordPersistencePatchAndGetList(t *testing.T) {
	var mu sync.Mutex
	records := map[string]map[string]any{}

	handler := func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/apis/cloudleaf.io/v1alpha1/namespaces/prod/containmentrecords":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			meta := body["metadata"].(map[string]any)
			name := meta["name"].(string)
			if _, exists := records[name]; exists {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"message":"already exists"}`))
				return
			}
			meta["resourceVersion"] = "1"
			records[name] = body
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/apis/cloudleaf.io/v1alpha1/namespaces/prod/containmentrecords/"):
			name := strings.TrimPrefix(r.URL.Path, "/apis/cloudleaf.io/v1alpha1/namespaces/prod/containmentrecords/")
			if r.Header.Get("Content-Type") != "application/merge-patch+json" {
				t.Errorf("expected application/merge-patch+json, got %q", r.Header.Get("Content-Type"))
			}
			var patch map[string]any
			_ = json.NewDecoder(r.Body).Decode(&patch)
			existing := records[name]
			existing["spec"] = patch["spec"]
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/apis/cloudleaf.io/v1alpha1/containmentrecords":
			var items []map[string]any
			for _, rec := range records {
				items = append(items, rec)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/apis/cloudleaf.io/v1alpha1/namespaces/prod/containmentrecords/"):
			name := strings.TrimPrefix(r.URL.Path, "/apis/cloudleaf.io/v1alpha1/namespaces/prod/containmentrecords/")
			rec, ok := records[name]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(rec)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}

	c := newTestClient(handler)
	ctx := context.Background()

	rec := api.ContainmentRecord{
		IncidentID:  "inc-abc123",
		Phase:       api.PhaseQuarantined,
		PodName:     "payments-1",
		Namespace:   "prod",
		TriggeredAt: time.Now().UTC(),
	}
	if err := c.SaveContainmentRecord(ctx, rec); err != nil {
		t.Fatalf("first SaveContainmentRecord failed: %v", err)
	}
	rec.Phase = api.PhaseRestored
	rec.RestoredBy = "alice"
	if err := c.SaveContainmentRecord(ctx, rec); err != nil {
		t.Fatalf("second SaveContainmentRecord (PATCH) failed: %v", err)
	}

	// Read from a fresh client with empty local cache to verify live CRD GET/LIST.
	c2 := newTestClient(handler)
	got, err := c2.GetContainmentRecord(ctx, "inc-abc123")
	if err != nil {
		t.Fatalf("GetContainmentRecord from live CRD failed: %v", err)
	}
	if got.Phase != api.PhaseRestored || got.RestoredBy != "alice" {
		t.Fatalf("expected updated live CRD record, got %+v", got)
	}
	list, err := c2.ListContainmentRecords(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 live CRD record in list, got len=%d err=%v", len(list), err)
	}
}

func TestRESTClientRefusesUnmanagedOverwriteOn409(t *testing.T) {
	c := newTestClient(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces/prod/services":
			w.WriteHeader(http.StatusConflict)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/prod/services/payments-api":
			// Unmanaged existing service (no cloudleaf.io/managed-trap label).
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{
					"name":            "payments-api",
					"namespace":       "prod",
					"resourceVersion": "42",
					"labels":          map[string]any{"app": "payments-api"},
				},
			})
		case r.Method == http.MethodPut:
			t.Fatal("PUT must never be called for an unmanaged resource")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	err := c.ApplyDecoyService(context.Background(), api.TrapSpec{
		ID:        "t1",
		Kind:      api.TrapKindDecoyService,
		Namespace: "prod",
		Name:      "payments-api",
	}, api.DecoyServiceTarget{})
	if err == nil || !strings.Contains(err.Error(), "refusing to overwrite unmanaged") {
		t.Fatalf("expected unmanaged overwrite error, got %v", err)
	}
}

func TestRESTClientValidatesDNSNamesAndEscapesPaths(t *testing.T) {
	c := NewProxyClient("http://127.0.0.1:1", "")
	ctx := context.Background()

	if _, err := c.GetPod(ctx, "../kube-system", "pod"); err == nil {
		t.Fatal("expected invalid namespace error")
	}
	if _, err := c.GetPod(ctx, "prod", "../../secrets"); err == nil {
		t.Fatal("expected invalid pod name error")
	}
	if err := c.DeleteService(ctx, "PROD", "svc"); err == nil {
		t.Fatal("expected uppercase namespace rejection")
	}
	if _, err := c.GetContainmentRecord(ctx, "../bad"); err == nil {
		t.Fatal("expected invalid incidentID rejection")
	}
}

func TestRESTClientAndFakeFindPodByIPSecurity(t *testing.T) {
	var seenQuery string
	page := 0
	c := newTestClient(func(w http.ResponseWriter, r *http.Request) {
		seenQuery = r.URL.RawQuery
		if r.URL.Path == "/api/v1/pods" && strings.Contains(seenQuery, "status.podIP") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "old-pod", "namespace": "prod"},
						"spec":     map[string]any{"hostNetwork": false},
						"status":   map[string]any{"podIP": "10.244.0.15", "phase": "Succeeded"},
					},
					{
						"metadata": map[string]any{"name": "host-net-pod", "namespace": "prod"},
						"spec":     map[string]any{"hostNetwork": true},
						"status":   map[string]any{"podIP": "10.244.0.15", "phase": "Running"},
					},
				},
			})
			return
		}
		if r.URL.Path == "/api/v1/namespaces/prod/pods" {
			page++
			if page == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"metadata": map[string]any{"continue": "tok2"},
					"items":    []map[string]any{{"metadata": map[string]any{"name": "p1", "namespace": "prod"}}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{"metadata": map[string]any{"name": "p2", "namespace": "prod"}}},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})

	ctx := context.Background()

	if _, err := c.FindPodByIP(ctx, "not-an-ip"); err == nil {
		t.Fatal("expected invalid IP error")
	}
	if _, err := c.FindPodByIP(ctx, "10.244.0.15"); err == nil || !strings.Contains(err.Error(), "hostNetwork") {
		t.Fatalf("expected hostNetwork rejection, got %v", err)
	}
	if !strings.Contains(seenQuery, "fieldSelector=status.podIP") {
		t.Fatalf("expected fieldSelector query in FindPodByIP, got %q", seenQuery)
	}

	pods, err := c.ListPods(ctx, "prod")
	if err != nil || len(pods) != 2 {
		t.Fatalf("expected 2 paginated pods, got %d err=%v", len(pods), err)
	}

	// Verify FakeCluster enforces identical active / hostNetwork / ambiguity rules.
	fc := NewFakeCluster()
	fc.AddPod(api.PodRef{Name: "done-pod", Namespace: "prod", IP: "10.244.0.50", Phase: "Succeeded"})
	if _, err := fc.FindPodByIP(ctx, "10.244.0.50"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected Succeeded pod to be ignored, got %v", err)
	}
	fc.AddPod(api.PodRef{Name: "dup-1", Namespace: "prod", IP: "10.244.0.51", Phase: "Running"})
	fc.AddPod(api.PodRef{Name: "dup-2", Namespace: "prod", IP: "10.244.0.51", Phase: "Running"})
	if _, err := fc.FindPodByIP(ctx, "10.244.0.51"); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous IP error, got %v", err)
	}
	fc.AddPod(api.PodRef{Name: "hn", Namespace: "prod", IP: "10.244.0.52", HostNetwork: true, Phase: "Running"})
	if _, err := fc.FindPodByIP(ctx, "10.244.0.52"); err == nil || !strings.Contains(err.Error(), "hostNetwork") {
		t.Fatalf("expected hostNetwork rejection in FakeCluster, got %v", err)
	}
}

func TestRESTClientSnapshotInventorySAsAndSecretsGracefulOn403(t *testing.T) {
	c := newTestClient(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/namespaces/prod/services":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
		case "/api/v1/namespaces/prod/pods":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "pay-1", "namespace": "prod"},
						"spec":     map[string]any{"serviceAccountName": "payments-sa"},
						"status":   map[string]any{"phase": "Running"},
					},
				},
			})
		case "/api/v1/namespaces/prod/serviceaccounts":
			w.WriteHeader(http.StatusForbidden)
		case "/api/v1/namespaces/prod/secrets":
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	inv, err := c.SnapshotInventory(context.Background(), []string{"prod"})
	if err != nil {
		t.Fatalf("SnapshotInventory should degrade gracefully on 403, got %v", err)
	}
	sas := inv.ServiceAccounts["prod"]
	if len(sas) != 1 || sas[0] != "payments-sa" {
		t.Fatalf("expected fallback ServiceAccount from pod spec, got %v", sas)
	}
}

func TestRESTClientDetectCNICalicoAndTetragonPolicyShape(t *testing.T) {
	var postedTP map[string]any
	c := newTestClient(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/apis/crd.projectcalico.org/v1":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case "/apis/cilium.io/v1alpha1/tracingpolicies":
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &postedTP)
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	ctx := context.Background()

	cni, err := c.DetectCNI(ctx)
	if err != nil {
		t.Fatalf("DetectCNI failed: %v", err)
	}
	if cni.Kind != api.CNICalico || !cni.EnforcesNetworkPolicy || cni.DropsEstablishedFlows {
		t.Fatalf("unexpected Calico CNICapability: %+v", cni)
	}

	applied, err := c.ApplyTetragonTracingPolicy(ctx, api.TrapSpec{
		ID:        "t-file",
		Kind:      api.TrapKindFileHoneytoken,
		Namespace: "prod",
		Name:      "backup-creds",
		FilePath:  "/var/run/secrets/cloudleaf/backup.json",
	})
	if err != nil || !applied {
		t.Fatalf("ApplyTetragonTracingPolicy failed: applied=%v err=%v", applied, err)
	}
	meta := postedTP["metadata"].(map[string]any)
	if meta["name"] != "cloudleaf-trap-prod-backup-creds" {
		t.Fatalf("expected namespace-scoped TracingPolicy name, got %v", meta["name"])
	}
	b, _ := json.Marshal(postedTP)
	if !strings.Contains(string(b), `"operator":"Prefix"`) || !strings.Contains(string(b), `/var/run/secrets/cloudleaf/`) {
		t.Fatalf("expected Prefix directory selector in TracingPolicy: %s", string(b))
	}
}
