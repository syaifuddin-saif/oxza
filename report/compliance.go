package report

import (
	"sort"
	"strings"
)

// Compliance mapping: best-effort CWE → control references for the four
// frameworks PCI-DSS, HIPAA, SOC 2 and GDPR. Curated, not exhaustive: the goal
// is a report reader who asks "what does this finding touch compliance-wise"
// getting a pointer to the right control, not a complete audit matrix.
// Every entry cites the framework clause exactly as published.

type framework string

const (
	fwPCI   framework = "PCI-DSS"
	fwHIPAA framework = "HIPAA"
	fwSOC2  framework = "SOC 2"
	fwGDPR  framework = "GDPR"
)

// complianceFor returns framework → control reference strings for one CWE id
// ("CWE-79"). Unknown CWEs return ok=false and the report stays silent.
func complianceFor(cwe string) (map[string][]string, bool) {
	refs, ok := complianceTable[cwe]
	if !ok {
		return nil, false
	}
	out := make(map[string][]string, len(refs))
	for fw, list := range refs {
		cp := make([]string, len(list))
		copy(cp, list)
		sort.Strings(cp)
		out[string(fw)] = cp
	}
	return out, true
}

// cweFor maps a finding's vulnclass (and fallback name) to the best CWE id,
// "" when nothing matches. Keyword-first so an unusual class name that embeds
// a known keyword still maps (e.g. "stored_xss").
var cweKeywords = []struct {
	kw  string
	cwe string
}{
	{"sql", "CWE-89"}, {"sqli", "CWE-89"},
	{"xss", "CWE-79"}, {"script injection", "CWE-79"},
	{"ssrf", "CWE-918"}, {"request forgery", "CWE-918"},
	{"xxe", "CWE-611"},
	{"command injection", "CWE-78"}, {"rce", "CWE-77"}, {"code injection", "CWE-94"},
	{"deserialization", "CWE-502"},
	{"idor", "CWE-639"}, {"access control", "CWE-639"}, {"authorization", "CWE-639"},
	{"auth bypass", "CWE-287"}, {"authentication", "CWE-287"}, {"broken auth", "CWE-287"},
	{"traversal", "CWE-22"}, {"lfi", "CWE-22"}, {"path", "CWE-22"},
	{"file upload", "CWE-434"},
	{"ssti", "CWE-1336"},
	{"open redirect", "CWE-601"}, {"redirect", "CWE-601"},
	{"csrf", "CWE-352"},
	{"race condition", "CWE-362"},
	{"rate limit", "CWE-770"},
	{"credential", "CWE-522"}, {"password", "CWE-521"}, {"brute force", "CWE-307"},
	{"token", "CWE-613"},
	{"disclosure", "CWE-200"}, {"information", "CWE-200"},
	{"hardcoded", "CWE-798"}, {"secret", "CWE-798"},
	{"encryption", "CWE-327"}, {"crypto", "CWE-327"}, {"ssl", "CWE-319"}, {"tls", "CWE-319"},
	{"log", "CWE-532"},
	{"misconfig", "CWE-16"}, {"default credential", "CWE-1188"},
}

func cweFor(vulnclass, name string) string {
	hay := strings.ToLower(vulnclass + " " + name)
	for _, k := range cweKeywords {
		if strings.Contains(hay, k.kw) {
			return k.cwe
		}
	}
	return ""
}

// complianceTable: CWE → framework → controls.
var complianceTable = map[string]map[framework][]string{
	"CWE-89": { // SQL injection
		fwPCI:   {"6.2.4 (system components secure against common coding vulnerabilities)", "6.5.1"},
		fwHIPAA: {"164.312(a)(1) (access control)", "164.312(c)(1) (integrity)"},
		fwSOC2:  {"CC6.1 (logical access)", "CC7.1 (vulnerability mitigation)"},
		fwGDPR:  {"Art. 32 (security of processing)"},
	},
	"CWE-79": { // XSS
		fwPCI:   {"6.2.4", "6.5.1"},
		fwHIPAA: {"164.312(a)(1)", "164.312(e)(1) (transmission security)"},
		fwSOC2:  {"CC6.1", "CC7.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-918": { // SSRF
		fwPCI:   {"1.3.1 (ingress traffic restriction)", "6.2.4"},
		fwHIPAA: {"164.312(e)(1)"},
		fwSOC2:  {"CC6.6 (boundary protection)", "CC7.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-611": { // XXE
		fwPCI:   {"6.2.4"},
		fwHIPAA: {"164.312(a)(1)"},
		fwSOC2:  {"CC7.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-78": { // OS command injection
		fwPCI:   {"6.2.4", "6.5.1"},
		fwHIPAA: {"164.312(a)(1)", "164.312(c)(1)"},
		fwSOC2:  {"CC6.1", "CC7.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-94": { // code injection
		fwPCI:   {"6.2.4"},
		fwHIPAA: {"164.312(c)(1)"},
		fwSOC2:  {"CC7.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-502": { // deserialization
		fwPCI:   {"6.2.4"},
		fwHIPAA: {"164.312(c)(1)"},
		fwSOC2:  {"CC7.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-639": { // IDOR / authorization bypass on resource
		fwPCI:   {"7.2.1 (access by job function)", "7.2.2"},
		fwHIPAA: {"164.312(a)(1)", "164.312(a)(2)(iv)"},
		fwSOC2:  {"CC6.1", "CC6.3"},
		fwGDPR:  {"Art. 25 (data protection by design)", "Art. 32"},
	},
	"CWE-287": { // authentication bypass
		fwPCI:   {"7.2.1", "8.3.1 (secure authentication)", "8.3.2"},
		fwHIPAA: {"164.312(d) (person authentication)"},
		fwSOC2:  {"CC6.1", "CC6.2"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-22": { // path traversal / LFI
		fwPCI:   {"6.2.4", "1.3.1"},
		fwHIPAA: {"164.312(a)(1)"},
		fwSOC2:  {"CC6.1", "CC7.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-434": { // unrestricted file upload
		fwPCI:   {"6.2.4", "1.3.1"},
		fwHIPAA: {"164.312(c)(1)"},
		fwSOC2:  {"CC7.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-352": { // CSRF
		fwPCI:   {"6.2.4"},
		fwHIPAA: {"164.312(a)(1)"},
		fwSOC2:  {"CC6.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-601": { // open redirect
		fwPCI:   {"6.2.4"},
		fwSOC2:  {"CC7.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-362": { // race condition
		fwPCI:   {"6.2.4"},
		fwHIPAA: {"164.312(c)(1)"},
		fwSOC2:  {"CC7.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-770": { // rate-limit / allocation without restriction
		fwPCI:   {"8.3.1", "10.2.1"},
		fwHIPAA: {"164.312(a)(1)"},
		fwSOC2:  {"CC6.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-522": { // insufficiently protected credentials
		fwPCI:   {"8.3.2", "2.2.7"},
		fwHIPAA: {"164.312(a)(2)(i)", "164.312(d)"},
		fwSOC2:  {"CC6.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-521": { // weak password requirements
		fwPCI:   {"8.3.6 (password strength)", "8.3.5"},
		fwHIPAA: {"164.312(d)"},
		fwSOC2:  {"CC6.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-307": { // no brute-force protection
		fwPCI:   {"8.3.4 (failed authentication attempts)"},
		fwHIPAA: {"164.312(d)"},
		fwSOC2:  {"CC6.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-613": { // long-lived session/token
		fwPCI:   {"8.2.8 (idle session termination)", "8.3.3"},
		fwHIPAA: {"164.312(a)(2)(iii)"},
		fwSOC2:  {"CC6.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-200": { // information exposure
		fwPCI:   {"1.3.4 (disclosure methods restricted)"},
		fwHIPAA: {"164.312(a)(1)", "164.312(e)(1)"},
		fwSOC2:  {"CC6.1", "CC6.6"},
		fwGDPR:  {"Art. 25", "Art. 32"},
	},
	"CWE-798": { // hardcoded credentials
		fwPCI:   {"8.3.1", "2.2.7"},
		fwHIPAA: {"164.312(a)(2)(i)", "164.312(d)"},
		fwSOC2:  {"CC6.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-327": { // broken or risky crypto
		fwPCI:   {"4.2.1 (strong cryptography)"},
		fwHIPAA: {"164.312(a)(2)(iv)", "164.312(e)(2)(ii)"},
		fwSOC2:  {"CC6.1", "CC6.7"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-319": { // cleartext transmission
		fwPCI:   {"4.2.1", "4.2.2"},
		fwHIPAA: {"164.312(e)(1)", "164.312(e)(2)(ii)"},
		fwSOC2:  {"CC6.7"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-532": { // secrets in log files
		fwPCI:   {"10.3.1", "3.3.1"},
		fwHIPAA: {"164.312(b)"},
		fwSOC2:  {"CC7.2"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-16": { // misconfiguration
		fwPCI:   {"2.2.4 (insecure services)", "1.2.1"},
		fwHIPAA: {"164.312(a)(1)"},
		fwSOC2:  {"CC6.6", "CC7.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-1188": { // default credentials
		fwPCI:   {"2.2.2 (vendor defaults changed)"},
		fwHIPAA: {"164.312(d)"},
		fwSOC2:  {"CC6.1"},
		fwGDPR:  {"Art. 32"},
	},
	"CWE-1336": { // SSTI
		fwPCI:   {"6.2.4"},
		fwHIPAA: {"164.312(c)(1)"},
		fwSOC2:  {"CC7.1"},
		fwGDPR:  {"Art. 32"},
	},
}
