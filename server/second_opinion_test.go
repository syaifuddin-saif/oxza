package server

import "testing"

func TestParseSecondOpinionReply(t *testing.T) {
	cases := []struct {
		name    string
		text    string
		wantErr bool
		verdict string
	}{
		{"plain", `{"verdict":"supported","reason":"200 with union banner proves injection","confidence":0.8}`, false, "supported"},
		{"fenced", "```json\n{\"verdict\":\"unsupported\",\"reason\":\"evidence is a normal 200 page\",\"confidence\":0.9}\n```", false, "unsupported"},
		{"fenced bare", "```\n{\"verdict\":\"unclear\",\"reason\":\"might be\",\"confidence\":0.4}\n```", false, "unclear"},
		{"prose prefix", "Sure.\n{\"verdict\":\"supported\",\"reason\":\"ok\",\"confidence\":0.5}", true, ""},
		{"bad verdict", `{"verdict":"maybe","reason":"x","confidence":0.5}`, true, ""},
		{"confidence out of range", `{"verdict":"supported","reason":"x","confidence":1.4}`, true, ""},
		{"unknown key", `{"verdict":"supported","reason":"x","confidence":0.5,"mood":"ok"}`, true, ""},
		{"empty reason", `{"verdict":"supported","reason":"","confidence":0.5}`, false, "supported"},
		{"not json", "the finding looks fine", true, ""},
	}
	for _, c := range cases {
		got, err := parseSecondOpinionReply(c.text, "reviewer-2")
		if c.wantErr {
			if err == nil {
				t.Fatalf("%s: want error, got %+v", c.name, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: unexpected error %v", c.name, err)
		}
		if got.Verdict != c.verdict {
			t.Fatalf("%s: verdict %q want %q", c.name, got.Verdict, c.verdict)
		}
		if got.Model != "reviewer-2" {
			t.Fatalf("%s: label not applied: %q", c.name, got.Model)
		}
		if got.Reason == "" {
			t.Fatalf("%s: reason must never be empty", c.name)
		}
	}
}
