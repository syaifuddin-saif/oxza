package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func node(id int64, payload string, anchors ...int64) *db.Node {
	return &db.Node{ID: id, Kind: db.KindFinding, Payload: json.RawMessage(payload), Anchors: anchors}
}

func TestSARIFBasic(t *testing.T) {
	in := SARIFInput{
		Input: Input{
			Title: "demo task",
			Findings: []*db.Node{
				node(11, `{"vulnclass":"sqli","name":"SQLi in /login","severity":"high","summary":"union-based on login","evidence":{"poc":"1' OR 1=1 --"}}`),
				node(12, `{"vulnclass":"xss","name":"Reflected XSS","severity":"low","summary":"q parameter reflected"}`),
			},
		},
		AssetValues: map[int64]string{7: "example.com"},
	}
	in.Findings[0].Anchors = []int64{7}
	raw, err := SARIF(in)
	if err != nil {
		t.Fatalf("SARIF: %v", err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID  string `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, raw)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 {
		t.Fatalf("bad version/runs: %s", raw)
	}
	r := log.Runs[0]
	if len(r.Tool.Driver.Rules) != 2 {
		t.Fatalf("want 2 rules, got %d", len(r.Tool.Driver.Rules))
	}
	if len(r.Results) != 2 {
		t.Fatalf("want 2 results, got %d", len(r.Results))
	}
	first := r.Results[0]
	if first.Level != "error" || first.Locations[0].PhysicalLocation.ArtifactLocation.URI != "example.com" {
		t.Fatalf("result 0 unexpected: %+v", first)
	}
	if got := first.Properties["cwe"]; got != "CWE-89" {
		t.Fatalf("sqli should map CWE-89, got %v", got)
	}
	comps, ok := first.Properties["compliance"].(map[string]any)
	if !ok || comps["PCI-DSS"] == nil || comps["HIPAA"] == nil || comps["SOC 2"] == nil || comps["GDPR"] == nil {
		t.Fatalf("CWE-89 must carry all four frameworks, got %v", first.Properties["compliance"])
	}
	// second finding: no anchors → no locations; low → note
	second := r.Results[1]
	if len(second.Locations) != 0 || second.Level != "note" {
		t.Fatalf("result 1 unexpected: %+v", second)
	}
	// rules dedup + ids
	ids := map[string]bool{}
	for _, rr := range r.Tool.Driver.Rules {
		if ids[rr.ID] {
			t.Fatalf("duplicate rule id %s", rr.ID)
		}
		ids[rr.ID] = true
		if !strings.HasPrefix(rr.ID, "artex/") {
			t.Fatalf("bad rule id %s", rr.ID)
		}
	}
}

func TestSARIFEmpty(t *testing.T) {
	raw, err := SARIF(SARIFInput{Input: Input{Title: "x"}})
	if err != nil {
		t.Fatalf("SARIF: %v", err)
	}
	var log struct {
		Runs []struct {
			Results []any `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(log.Runs) != 1 || len(log.Runs[0].Results) != 0 {
		t.Fatalf("empty input must render an empty run: %s", raw)
	}
}

func TestCWEFor(t *testing.T) {
	cases := map[[2]string]string{
		{"sqli", "SQL injection in /login"}:      "CWE-89",
		{"stored_xss", ""}:                        "CWE-79",
		{"SSRF", "Server-side request forgery"}:   "CWE-918",
		{"broken access control", ""}:             "CWE-639",
		{"path traversal", ""}:                    "CWE-22",
		{"rate limit bypass", ""}:                 "CWE-770",
		{"", "totally unknown class"}:             "",
	}
	for in, want := range cases {
		if got := cweFor(in[0], in[1]); got != want {
			t.Fatalf("cweFor(%q,%q)=%q want %q", in[0], in[1], got, want)
		}
	}
}

func TestComplianceForUnknown(t *testing.T) {
	if _, ok := complianceFor("CWE-99999"); ok {
		t.Fatal("unknown CWE must report ok=false")
	}
	if _, ok := complianceFor("CWE-89"); !ok {
		t.Fatal("CWE-89 must map")
	}
}

func TestMarkdownComplianceLine(t *testing.T) {
	in := Input{
		Title: "t",
		Findings: []*db.Node{
			node(5, `{"vulnclass":"sqli","name":"SQLi","severity":"high","summary":"s"}`),
		},
		Quality: map[int64]db.FindingQuality{},
	}
	md := Markdown(in)
	if !strings.Contains(md, "**Compliance** (CWE-89)") || !strings.Contains(md, "PCI-DSS") {
		t.Fatalf("report missing compliance block:\n%s", md)
	}
}
