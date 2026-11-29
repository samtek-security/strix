// Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.

package render

import (
	"strings"
	"testing"
)

func TestOnlyAnExplicitProofStatusGoesUnlabelled(t *testing.T) {
	for status, want := range map[any]string{
		"exploited": "", "Validated": "", "lead": "lead, not validated",
		"pending": "lead, not validated", "": "unverified", nil: "unverified",
	} {
		if got := ProofLabel(status); got != want {
			t.Errorf("ProofLabel(%v) = %q, want %q", status, got, want)
		}
	}
}

func TestAReportWithNoProofStatusReadsAsClaimed(t *testing.T) {
	out := renderListReports(map[string]any{
		"success": true, "total_count": 1, "lead_count": 1,
		"reports": []any{map[string]any{"title": "Old injection", "severity": "critical"}},
	})
	for _, want := range []string{"CLAIMED CRITICAL (unverified)", "not validated 1"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
}
