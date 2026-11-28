package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// fakeReviewer records what it saw and returns a canned verdict (or error).
type fakeReviewer struct {
	claim SecondOpinionClaim
	v     SecondOpinionVerdict
	err   error
}

func (f *fakeReviewer) Review(_ context.Context, c SecondOpinionClaim) (SecondOpinionVerdict, error) {
	f.claim = c
	return f.v, f.err
}

func TestSecondOpinionSeveritiesGate(t *testing.T) {
	for sev, want := range map[string]bool{"critical": true, "high": true, "medium": false, "low": false, "High": true, "": false} {
		if got := secondOpinionSeverities[normSeverity(sev)]; got != want {
			t.Fatalf("severity %q: got %v want %v", sev, got, want)
		}
	}
}

func TestSecondOpinionBuildUserCapsPoC(t *testing.T) {
	long := strings.Repeat("x", 9000)
	c := BuildSecondOpinionUser(SecondOpinionClaim{PoC: long})
	if len(c) >= 9000 || !strings.Contains(c, "[PoC truncated at 4000 bytes]") {
		t.Fatalf("PoC cap not applied, len=%d", len(c))
	}
	short := BuildSecondOpinionUser(SecondOpinionClaim{PoC: "short", Summary: "s", VulnClass: "sqli"})
	if strings.Contains(short, "truncated") {
		t.Fatalf("short PoC must not be truncated: %s", short)
	}
}

func TestAttachSecondOpinionOffPaths(t *testing.T) {
	// nil client → no verdict, no note, and it must not panic on a nil store.
	ts := NewToolSet(nil, "")
	if v, note, fid := ts.attachSecondOpinion(context.Background(), db.RecordFindingInput{Severity: "high"}, &db.RecordedFinding{FindingID: 1, NodeID: 2}); v != nil || note != "" || fid != 0 {
		t.Fatalf("nil client must be a no-op, got %+v %q %d", v, note, fid)
	}
	// wired client but low severity → skip before the store is touched.
	reviewer := &fakeReviewer{v: SecondOpinionVerdict{Verdict: "supported"}}
	ts.SetSecondOpinion(reviewer)
	if v, note, fid := ts.attachSecondOpinion(context.Background(), db.RecordFindingInput{Severity: "low"}, &db.RecordedFinding{FindingID: 1, NodeID: 2}); v != nil || note != "" || fid != 0 {
		t.Fatalf("low severity must skip the reviewer, got %+v %q %d", v, note, fid)
	}
}
