package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

// secondOpinionReviewer implements agent.SecondOpinionClient over one LLM
// profile: it asks the fixed closed question (agent.SecondOpinionSystemPrompt)
// and parses the strict JSON answer. The profile it holds is deliberately NOT
// the one that produced the finding, so the vote is genuinely independent.
type secondOpinionReviewer struct {
	prov    llm.Provider
	profile int64
	label   string
}

// Review runs one non-streaming completion and parses the verdict. Any parse or
// transport error returns an error; the caller degrades to a note, never to a
// changed finding.
func (r *secondOpinionReviewer) Review(ctx context.Context, claim agent.SecondOpinionClaim) (agent.SecondOpinionVerdict, error) {
	ctx = llmrec.WithWorker(ctx, "second-opinion")
	temp := 0.0
	req := llm.CompletionRequest{
		System:      []string{agent.SecondOpinionSystemPrompt},
		Messages:    []llm.Message{llm.UserText(agent.BuildSecondOpinionUser(claim))},
		MaxTokens:   512,
		Temperature: &temp,
		Thinking:    "disabled",
	}
	msg, _, _, err := r.prov.Complete(ctx, req)
	if err != nil {
		return agent.SecondOpinionVerdict{}, err
	}
	return parseSecondOpinionReply(msg.Text(), r.label)
}

// parseSecondOpinionReply accepts only the verdict object: one JSON object with
// verdict in supported|unsupported|unclear, one line of reason, a confidence in
// [0,1]. Anything else (fence, prose, extra keys, wrong type) is an error, so a
// drifting reviewer degrades to "unavailable" instead of a fabricated verdict.
func parseSecondOpinionReply(text, label string) (agent.SecondOpinionVerdict, error) {
	text = strings.TrimSpace(text)
	text = strings.TrimPrefix(text, "```json")
	text = strings.TrimPrefix(text, "```")
	text = strings.TrimSuffix(text, "```")
	text = strings.TrimSpace(text)
	var out struct {
		Verdict    string  `json:"verdict"`
		Reason     string  `json:"reason"`
		Confidence float64 `json:"confidence"`
	}
	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return agent.SecondOpinionVerdict{}, fmt.Errorf("reviewer reply is not the verdict JSON: %w", err)
	}
	switch out.Verdict {
	case "supported", "unsupported", "unclear":
	default:
		return agent.SecondOpinionVerdict{}, fmt.Errorf("reviewer verdict %q is outside supported|unsupported|unclear", out.Verdict)
	}
	if out.Confidence < 0 || out.Confidence > 1 {
		return agent.SecondOpinionVerdict{}, fmt.Errorf("reviewer confidence %.2f is outside 0..1", out.Confidence)
	}
	if strings.ContainsAny(out.Reason, "\r\n") {
		out.Reason = strings.SplitN(strings.ReplaceAll(out.Reason, "\r", "\n"), "\n", 2)[0]
	}
	if strings.TrimSpace(out.Reason) == "" {
		out.Reason = "(reviewer gave no reason)"
	}
	return agent.SecondOpinionVerdict{
		Verdict:    out.Verdict,
		Reason:     out.Reason,
		Confidence: out.Confidence,
		Model:      label,
	}, nil
}

// secondOpinionClient builds the reviewer for one task: it picks a pool profile
// whose id differs from the active profile, so a second model — not the same
// one — answers. Returns nil when only one profile exists or the chosen profile
// cannot build a provider: the feature then stays off rather than pretending to
// be independent.
func (s *Server) secondOpinionClient(activeProfileID int64) agent.SecondOpinionClient {
	if s.m.pg == nil {
		return nil
	}
	profiles, err := s.m.pg.PoolProfiles()
	if err != nil || len(profiles) == 0 {
		return nil
	}
	for _, p := range profiles {
		if p == nil || p.ID == activeProfileID {
			continue
		}
		prov, _, ok := s.providerForProfile(p.ID)
		if !ok {
			continue
		}
		slog.Info("[second-opinion] reviewer wired", "profile_id", p.ID, "model", p.Model, "excluded_active", activeProfileID)
		return &secondOpinionReviewer{prov: prov, profile: p.ID, label: p.Name}
	}
	return nil
}

// activeProfileID resolves the profile the task agents run under (the default
// profile). 0 = none.
func (s *Server) activeProfileID() int64 {
	if s.m.pg == nil {
		return 0
	}
	if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
		return p.ID
	}
	return 0
}