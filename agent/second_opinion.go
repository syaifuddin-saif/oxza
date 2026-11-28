package agent

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Cross-model second opinion: after report_finding records a high/critical
// finding, an independent LLM profile re-reads the claim and the quoted
// evidence and answers one closed question: does the evidence support the
// conclusion? The verdict never edits the finding — it rides into the tool
// result and the graph as a fact node — so a disputed claim is surfaced, not
// silently deleted.

// SecondOpinionClaim is what the reviewer sees: the finding reduced to the
// claim + its quoted proof.
type SecondOpinionClaim struct {
	FindingID int64  `json:"finding_id"`
	NodeID    int64  `json:"finding_node_id"`
	VulnClass string `json:"vulnclass,omitempty"`
	Name      string `json:"name,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Summary   string `json:"summary,omitempty"`
	PoC       string `json:"poc,omitempty"`
	// TrafficCount tells the reviewer how many captured exchanges back the claim.
	TrafficCount int `json:"traffic_count"`
}

// SecondOpinionVerdict is the parsed reviewer answer.
type SecondOpinionVerdict struct {
	Verdict   string  `json:"verdict"`   // supported | unsupported | unclear
	Reason    string  `json:"reason"`    // one short line citing the evidence
	Model     string  `json:"model"`     // reviewer profile label, filled by the host
	ElapsedMs int64   `json:"-"`
	Confidence float64 `json:"confidence"` // 0..1, reviewer's own estimate
}

// SecondOpinionClient is the host-side reviewer. nil = feature off.
type SecondOpinionClient interface {
	Review(ctx context.Context, claim SecondOpinionClaim) (SecondOpinionVerdict, error)
}

// SetSecondOpinion installs the reviewer on a ToolSet (server wires one per
// task agent; nil = off).
func (t *ToolSet) SetSecondOpinion(c SecondOpinionClient) { t.secondOpinion = c }
func (w *Worker) SetSecondOpinion(c SecondOpinionClient)  { w.secondOpinion = c }
func (p *Planner) SetSecondOpinion(c SecondOpinionClient) { p.secondOpinion = c }
func (m *MainAgent) SetSecondOpinion(c SecondOpinionClient) {
	m.secondOpinion = c
}

// secondOpinionSeverities gate the automatic review: low/medium findings are
// cheap to re-test by hand; the expensive-to-dispute ones are the loud ones.
var secondOpinionSeverities = map[string]bool{"high": true, "critical": true}

// attachSecondOpinion runs after a finding is registered and, when the
// reviewer is wired and the severity qualifies, returns the verdict plus the
// fact-node id it was filed under. Every failure degrades to a note; the
// finding itself is already recorded and must never be blocked by the reviewer.
func (t *ToolSet) attachSecondOpinion(ctx context.Context, in db.RecordFindingInput, recorded *db.RecordedFinding) (verdict *SecondOpinionVerdict, note string, factID int64) {
	if t.secondOpinion == nil || !secondOpinionSeverities[normSeverity(in.Severity)] {
		return nil, "", 0
	}
	claim := SecondOpinionClaim{
		FindingID: recorded.FindingID,
		NodeID:    recorded.NodeID,
		VulnClass: in.VulnClass,
		Name:      in.Name,
		Severity:  in.Severity,
		Summary:   in.Summary,
		PoC:       in.Evidence,
	}
	if recorded.Traffic != nil {
		claim.TrafficCount = len(recorded.Traffic.Bindings)
	}
	v, err := t.secondOpinion.Review(ctx, claim)
	if err != nil {
		slog.Warn("[second-opinion] review failed, verdict skipped", "finding_id", recorded.FindingID, "err", err)
		return nil, fmt.Sprintf("Second opinion unavailable (%v). Verify the finding manually before relying on it.", err), 0
	}
	// File the verdict in the graph so the claim and its counter-review stay
	// together after the tool result scrolls away.
	payload := map[string]any{
		"summary":    fmt.Sprintf("Second opinion on finding %d (%s): %s — %s", recorded.FindingID, orDefault(in.Name, in.VulnClass), v.Verdict, v.Reason),
		"detail":     v.Reason,
		"finding_id": recorded.FindingID,
		"node_id":    recorded.NodeID,
		"verdict":    v.Verdict,
		"confidence": v.Confidence,
		"reviewer":   v.Model,
		"kind":       "second_opinion",
	}
	fid, aerr := t.ts.AddNode(db.KindFact, payload, 4, "confirmed", "second-opinion", nil)
	if aerr != nil {
		slog.Warn("[second-opinion] fact node write failed", "finding_id", recorded.FindingID, "err", aerr)
	}
	return &v, "", fid
}

func normSeverity(s string) string {
	switch s {
	case "critical", "high", "medium", "low":
		return s
	case "Critical", "High", "Medium", "Low":
		return strings.ToLower(s)
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func orDefault(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

// secondOpinionSystem is the fixed reviewer prompt. The reviewer answers one
// closed question about one claim; it never executes anything.
const secondOpinionSystem = `# Role
You are an independent technical reviewer in an authorized penetration test. A first model reported a vulnerability. Your task is NOT to redo the test but to answer one question: does the quoted evidence actually support the claimed conclusion?

# Rules
- Judge only the evidence given. Do not assume infrastructure, reputation or intent.
- "supported" needs evidence that shows the claimed behavior (a response proving injection worked, a payload reflected, data returned that should not be reachable).
- "unsupported" means the evidence is missing, generic (a normal 200 page, a banner), or contradicts the claim.
- "unclear" means the evidence might support it but you cannot confirm either way.
- Be strict: a finding that should not have been reported is a cost to the operator; a real finding marked unclear is re-checked by a human, not lost.

# Output
Exactly one JSON object, nothing else:
{"verdict":"supported|unsupported|unclear","reason":"one line citing the specific evidence","confidence":0.0-1.0}`

// SecondOpinionSystemPrompt is the fixed reviewer prompt, exported so hosts
// that build their own reviewer send byte-identical instructions.
const SecondOpinionSystemPrompt = secondOpinionSystem

// buildSecondOpinionUser renders the claim for the reviewer, with a hard cap so
// a giant PoC cannot blow the reviewer's context (the cap is generous: the PoC
// lines that matter are usually in the first kilobyte).
func BuildSecondOpinionUser(c SecondOpinionClaim) string {
	poc := c.PoC
	const pocCap = 4000
	if len(poc) > pocCap {
		poc = poc[:pocCap] + "\n[PoC truncated at 4000 bytes]"
	}
	// ponytail: JSON-marshal the claim fields separately from the capped PoC —
	// one fmt block keeps the reviewer input readable and cheap; switch to a
	// strict JSON envelope if a reviewer ever needs machine-parseable input.
	return fmt.Sprintf("Finding claim:\nvulnclass=%s\nname=%s\nseverity=%s\nsummary=%s\nbound_traffic_exchanges=%d\n\nQuoted evidence (PoC):\n```\n%s\n```",
		c.VulnClass, c.Name, c.Severity, c.Summary, c.TrafficCount, poc)
}
