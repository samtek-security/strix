// Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.

package render

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// ProofLabel is the words shown beside a report that is not validated, or "" when it is.
// It mirrors strix/report/proof.py.
func ProofLabel(status any) string {
	switch strings.ToLower(strings.TrimSpace(StringValue(status))) {
	case "exploited", "validated":
		return ""
	case "":
		return "unverified"
	}
	return "lead, not validated"
}

// SeverityText is the severity in its colour, or marked as claimed and gray when
// the report is not validated.
func SeverityText(severity string, status any, color lipgloss.Color) string {
	text := strings.ToUpper(severity)
	if label := ProofLabel(status); label != "" {
		text = "CLAIMED " + text + " (" + label + ")"
		color = Gray
	}
	return Bold(color).Render(text)
}
