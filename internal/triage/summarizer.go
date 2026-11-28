package triage

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
)

const (
	maxIDFieldRunes     = 128
	maxDetailFieldRunes = 256
)

// Summarize produces an immediate, deterministic post-containment forensic brief
// (with exact rollback instructions). Designed to run asynchronously after
// deterministic isolation so zero LLM latency ever blocks containment.
func Summarize(rec api.ContainmentRecord) string {
	incidentID := sanitizeText(rec.IncidentID, maxIDFieldRunes)
	ns := sanitizeText(rec.Namespace, maxIDFieldRunes)
	podName := sanitizeText(rec.PodName, maxIDFieldRunes)
	phase := sanitizeText(string(rec.Phase), maxIDFieldRunes)
	trapKind := sanitizeText(string(rec.Trigger.TrapKind), maxIDFieldRunes)
	trapName := sanitizeText(rec.Trigger.TrapName, maxIDFieldRunes)
	actionDetail := sanitizeText(rec.Trigger.ActionDetail, maxDetailFieldRunes)

	var b strings.Builder
	fmt.Fprintf(&b, "[%s] Pod %s/%s -> %s in %dms\n",
		incidentID, ns, podName, phase, rec.ContainmentMillis)
	fmt.Fprintf(&b, "  Trigger:  %s (%s) via %s\n",
		trapKind, trapName, actionDetail)
	if rec.Trigger.ProcessBinary != "" {
		fmt.Fprintf(&b, "  Process:  %s\n", sanitizeText(rec.Trigger.ProcessBinary, maxDetailFieldRunes))
	}
	if rec.GuardReason != "" {
		fmt.Fprintf(&b, "  Guard:    %s\n", sanitizeText(rec.GuardReason, maxDetailFieldRunes))
	}
	if rec.Phase == api.PhaseQuarantined {
		polKind := rec.PolicyKind
		if polKind == "" {
			polKind = "NetworkPolicy"
		}
		fmt.Fprintf(&b, "  Isolated: %s=%s (cni=%s), DetachedSelectors=%s\n",
			sanitizeText(polKind, maxIDFieldRunes),
			sanitizeText(rec.NetworkPolicyName, maxIDFieldRunes),
			sanitizeText(string(rec.CNIKind), maxIDFieldRunes),
			formatSortedMap(rec.Snapshot.DetachedSelectors))
		fmt.Fprintf(&b, "  Rollback: cloudleaf undo %s\n", incidentID)
	}
	if len(rec.AdditionalEvents) > 0 {
		fmt.Fprintf(&b, "  Follow-up signals observed while quarantined: %d\n", len(rec.AdditionalEvents))
	}
	return b.String()
}

func formatSortedMap(m map[string]string) string {
	if len(m) == 0 {
		return "map[]"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s:%s",
			sanitizeText(k, maxIDFieldRunes),
			sanitizeText(m[k], maxIDFieldRunes)))
	}
	return "map[" + strings.Join(parts, " ") + "]"
}

func isBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069) ||
		r == 0x200E || r == 0x200F || r == 0x061C
}

// sanitizeText strips ANSI CSI/OSC escape sequences, C0/C1 control characters,
// DEL, newlines, and Unicode BiDi overrides, and truncates safely by rune count.
func sanitizeText(s string, maxRunes int) string {
	if s == "" {
		return ""
	}
	var out strings.Builder
	out.Grow(len(s))

	runeCount := 0
	truncated := false
	appendRune := func(r rune) bool {
		if maxRunes > 0 && runeCount >= maxRunes {
			truncated = true
			return false
		}
		out.WriteRune(r)
		runeCount++
		return true
	}

	for i := 0; i < len(s); {
		b := s[i]
		if b == 0x1b { // ESC
			if i+1 < len(s) {
				next := s[i+1]
				if next == '[' { // CSI: ESC [ ... (0x40-0x7E)
					j := i + 2
					for j < len(s) && (s[j] < 0x40 || s[j] > 0x7e) {
						j++
					}
					if j < len(s) {
						i = j + 1
					} else {
						i = len(s)
					}
					continue
				}
				if next == ']' { // OSC: ESC ] ... (BEL or ST)
					j := i + 2
					for j < len(s) {
						if s[j] == 0x07 {
							j++
							break
						}
						if s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\' {
							j += 2
							break
						}
						j++
					}
					i = j
					continue
				}
			}
			i++
			continue
		}

		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		i += size

		if r == '\n' || r == '\r' || r == '\t' {
			if !appendRune(' ') {
				break
			}
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || isBidiControl(r) {
			continue
		}
		if !appendRune(r) {
			break
		}
	}

	res := out.String()
	if truncated {
		return res + "..."
	}
	return res
}
