package report

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// SARIF 2.1.0 export of the confirmed findings, for CI code-scanning
// (GitHub Security tab, Azure DevOps, VS Code SARIF viewer).
//
// One rule per distinct vulnclass (falling back to the finding name when the
// class is empty), one result per finding. Locations come from AssetValues
// (asset id → URI-ish locator); findings without known assets carry no
// location, which is valid SARIF.

// SARIFInput adds the asset locator map the Markdown report does not need.
// A nil or empty map means findings render without locations — the server
// fills it from the asset store when the task has PG-backed assets.
type SARIFInput struct {
	Input
	// AssetValues maps a finding's anchored asset id to a locator string
	// ("example.com", "10.0.0.5:8443"). Ids that are missing simply render no
	// location for that finding.
	AssetValues map[int64]string
}

// sarifLevel maps severity → SARIF level.
var sarifLevel = map[string]string{"critical": "error", "high": "error", "medium": "warning", "low": "note"}

// sarifScore maps severity → GitHub security-severity (used by code scanning to rank).
var sarifScore = map[string]string{"critical": "9.5", "high": "7.5", "medium": "4.0", "low": "2.0"}

// SARIF renders the report as a SARIF 2.1.0 log. It always produces valid JSON
// (a log with zero results when there are no findings); the error return is for
// marshal failures only, which cannot happen for these types but is kept so a
// future field addition fails loudly.
func SARIF(in SARIFInput) ([]byte, error) {
	// rules: one per rule id, deduped, in first-seen order so the log is stable
	// given the same input.
	var ruleOrder []string
	rules := map[string]ruleDef{}
	for _, n := range in.Findings {
		f := parseFinding(n)
		id := sarifRuleID(f)
		if _, seen := rules[id]; seen {
			continue
		}
		cwe := cweFor(f.VulnClass, f.Name)
		help := fmt.Sprintf("Reported by ARTEX during an authorized penetration test. Severity: %s.", nz(f.Severity, "info"))
		if cwe != "" {
			help = fmt.Sprintf("Weakness: %s (%s). %s", cwe, cweTitle(cwe), help)
		}
		rules[id] = ruleDef{
			id:     id,
			name:   nz(f.Name, nz(f.VulnClass, "Uncategorized")),
			cwe:    cwe,
			desc:   f.Summary,
			help:   help,
			level:  nz(sarifLevel[strings.ToLower(f.Severity)], "note"),
			score:  nz(sarifScore[strings.ToLower(f.Severity)], "2.0"),
		}
		ruleOrder = append(ruleOrder, id)
	}
	sort.Strings(ruleOrder) // deterministic rule list

	out := map[string]any{
		"$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{
			map[string]any{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":            "ARTEX",
						"informationUri":  "https://github.com/BaaRai/ARTEX",
						"semanticVersion": "2.1.0",
						"rules":           sarifRulesJSON(ruleOrder, rules),
					},
				},
				"properties": map[string]any{
					"task/title": nz(in.Title, "Unnamed task"),
					"task/goal":  nz(in.Goal, "(unspecified)"),
				},
				"results": sarifResults(in),
			},
		},
	}
	return json.Marshal(out)
}

type ruleDef struct {
	id, name, cwe, desc, help, level, score string
}

func sarifRuleID(f findingView) string {
	if s := strings.TrimSpace(f.VulnClass); s != "" {
		return "artex/" + s
	}
	if s := strings.TrimSpace(f.Name); s != "" {
		return "artex/" + strings.ToLower(strings.ReplaceAll(strings.Join(strings.Fields(s), "-"), "/", "-"))
	}
	return "artex/uncategorized"
}

func sarifRulesJSON(order []string, rules map[string]ruleDef) []any {
	out := make([]any, 0, len(order))
	for _, id := range order {
		r := rules[id]
		m := map[string]any{
			"id":   r.id,
			"name": r.name,
			"shortDescription": map[string]any{"text": r.name},
			"fullDescription":  map[string]any{"text": nz(r.desc, r.help)},
			"defaultConfiguration": map[string]any{
				"level": r.level,
				"properties": map[string]any{"security-severity": r.score},
			},
			"help": map[string]any{"text": r.help},
		}
		if r.cwe != "" {
			m["properties"] = map[string]any{"cwe": r.cwe}
		}
		out = append(out, m)
	}
	return out
}

func sarifResults(in SARIFInput) []any {
	out := make([]any, 0, len(in.Findings))
	for _, n := range in.Findings {
		f := parseFinding(n)
		id := sarifRuleID(f)
		res := map[string]any{
			"ruleId":  id,
			"level":   nz(sarifLevel[strings.ToLower(f.Severity)], "note"),
			"message": map[string]any{"text": nz(f.Summary, nz(f.Name, "finding"))},
			"partialFingerprints": map[string]any{
				"artexFindingNode": fmt.Sprintf("%d", n.ID),
			},
			"properties": map[string]any{
				"severity":      nz(strings.ToLower(f.Severity), "info"),
				"artexTask":     nz(in.Title, ""),
				"pocSuppressed": nz(f.PoC, "") == "",
			},
		}
		q := qualityFromRows(n.ID, in.Quality)
		res["properties"].(map[string]any)["verificationStatus"] = nz(q.Verification, "not_assessed")
		res["properties"].(map[string]any)["poeLevel"] = q.PoE
		if cwe := cweFor(f.VulnClass, f.Name); cwe != "" {
			res["properties"].(map[string]any)["cwe"] = cwe
			if comps, ok := complianceFor(cwe); ok {
				res["properties"].(map[string]any)["compliance"] = comps
			}
		}
		uri := sarifAssetURI(in.AssetValues, n.Anchors)
		if uri != "" {
			res["locations"] = []any{
				map[string]any{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": uri},
					},
				},
			}
		}
		out = append(out, res)
	}
	return out
}

// sarifAssetURI picks the first anchored asset that has a locator value and
// percent-encodes it as a URI path. Empty when no anchor resolves.
func sarifAssetURI(values map[int64]string, anchors []int64) string {
	for _, a := range anchors {
		if v, ok := values[a]; ok && strings.TrimSpace(v) != "" {
			return url.PathEscape(v)
		}
	}
	return ""
}

// cweTitle renders the human name of the mapped CWE for help text; unknown ids
// fall back to the raw id.
func cweTitle(cwe string) string {
	if t, ok := cweTitles[cwe]; ok {
		return t
	}
	return cwe
}

var cweTitles = map[string]string{
	"CWE-89":   "SQL Injection",
	"CWE-79":   "Cross-site Scripting",
	"CWE-918":  "Server-Side Request Forgery",
	"CWE-611":  "XXE",
	"CWE-78":   "OS Command Injection",
	"CWE-94":   "Code Injection",
	"CWE-502":  "Deserialization of Untrusted Data",
	"CWE-639":  "Authorization Bypass on Resource ID",
	"CWE-287":  "Authentication Bypass",
	"CWE-22":   "Path Traversal",
	"CWE-434":  "Unrestricted File Upload",
	"CWE-352":  "CSRF",
	"CWE-601":  "Open Redirect",
	"CWE-362":  "Race Condition",
	"CWE-770":  "Allocation Without Rate Limit",
	"CWE-522":  "Insufficiently Protected Credentials",
	"CWE-521":  "Weak Password Requirements",
	"CWE-307":  "No Brute-Force Protection",
	"CWE-613":  "Long-Lived Session Token",
	"CWE-200":  "Information Exposure",
	"CWE-798":  "Hardcoded Credentials",
	"CWE-327":  "Broken or Risky Crypto",
	"CWE-319":  "Cleartext Transmission",
	"CWE-532":  "Secrets in Log Files",
	"CWE-16":   "Misconfiguration",
	"CWE-1188": "Default Credentials",
	"CWE-1336": "Server-Side Template Injection",
}
