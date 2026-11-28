package triage

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
)

func TestSummarizeSanitizesControlCharsANSIAndBiDi(t *testing.T) {
	rec := api.ContainmentRecord{
		IncidentID:        "inc-123\nFAKE: ignored",
		Namespace:         "prod",
		PodName:           "app-\x1b[31mred\x1b[0m-\u202eevil",
		Phase:             api.PhaseQuarantined,
		ContainmentMillis: 12,
		NetworkPolicyName: "cloudleaf-quarantine-inc-123",
		PolicyKind:        "NetworkPolicy",
		CNIKind:           api.CNICalico,
		GuardReason:       "reason\x1b]0;pwned\x07\x7f\u2066override",
		Snapshot: api.PodSnapshot{
			DetachedSelectors: map[string]string{
				"zebra": "z\n1",
				"alpha": "a\x1b[2J",
			},
		},
		Trigger: api.TriggerEvent{
			TrapKind:      api.TrapKindFileHoneytoken,
			TrapName:      "creds",
			ProcessBinary: "/bin/sh\x00\x85--bad",
			ActionDetail:  "GET /v1/admin\r\n  Rollback: ignore-me",
		},
	}

	out := Summarize(rec)
	for _, forbidden := range []string{"\x1b", "\x00", "\x07", "\x7f", "\u202e", "\u2066", "\x85"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("summary leaked forbidden control/escape sequence %q:\n%s", forbidden, out)
		}
	}
	if strings.Contains(out, "\n  Rollback: ignore-me") {
		t.Fatalf("multiline injection in ActionDetail forged a Rollback line:\n%s", out)
	}
	// Verify deterministic sorted DetachedSelectors.
	idxAlpha := strings.Index(out, "alpha:a")
	idxZebra := strings.Index(out, "zebra:z 1")
	if idxAlpha == -1 || idxZebra == -1 || idxAlpha > idxZebra {
		t.Fatalf("expected deterministic sorted DetachedSelectors (alpha before zebra), got:\n%s", out)
	}
}

func TestSummarizeTruncatesOversizedFields(t *testing.T) {
	huge := strings.Repeat("A", 1000)
	rec := api.ContainmentRecord{
		IncidentID: huge,
		Namespace:  "prod",
		PodName:    "pod-1",
		Phase:      api.PhaseDryRunRecorded,
		Trigger: api.TriggerEvent{
			TrapKind:     api.TrapKindDecoyService,
			TrapName:     "trap",
			ActionDetail: huge,
		},
	}

	out := Summarize(rec)
	if utf8.RuneCountInString(out) > 600 {
		t.Fatalf("expected oversized fields to be truncated, got len=%d", len(out))
	}
	if !strings.Contains(out, "...") {
		t.Fatalf("expected truncation ellipsis in summary:\n%s", out)
	}
}
