package server

import (
	"strings"
	"testing"
)

func hasSecret(secs []scannedSecret, kind, value string) bool {
	for _, s := range secs {
		if s.Kind == kind && s.Value == value {
			return true
		}
	}
	return false
}

func TestScanSecretsFindsCommonShapes(t *testing.T) {
	text := strings.Join([]string{
		"dumped config: AWS key AKIAIOSFODNN7EXAMPLE in the response",
		`Authorization: Bearer abc123.def456_token-XYZ`,
		`Authorization: Basic dXNlcjpwYXNzd29yZA==`,
		`{"api_key":"sk_live_abcdEFGH1234ijkl"}`,
		"login worked with password=Sup3rSecret! on admin",
		"token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N",
	}, "\n")

	secs := scanSecrets(text)
	checks := []struct{ kind, val string }{
		{"api_key", "AKIAIOSFODNN7EXAMPLE"},
		{"token", "abc123.def456_token-XYZ"},
		{"credential", "dXNlcjpwYXNzd29yZA=="},
		{"api_key", "sk_live_abcdEFGH1234ijkl"},
		{"credential", "Sup3rSecret!"},
	}
	for _, c := range checks {
		if !hasSecret(secs, c.kind, c.val) {
			t.Errorf("expected %s %q in %+v", c.kind, c.val, secs)
		}
	}
	// JWT present as a token.
	var jwt bool
	for _, s := range secs {
		if s.Label == "JWT" {
			jwt = true
		}
	}
	if !jwt {
		t.Errorf("expected a JWT hit in %+v", secs)
	}
}

func TestScanSecretsDedupAndEmpty(t *testing.T) {
	if got := scanSecrets(""); got != nil {
		t.Fatalf("empty text should yield nothing, got %+v", got)
	}
	if got := scanSecrets("nothing secret-shaped here, just prose."); len(got) != 0 {
		t.Fatalf("benign text should yield nothing, got %+v", got)
	}
	// The same value twice collapses to one hit.
	dup := "AKIAIOSFODNN7EXAMPLE and again AKIAIOSFODNN7EXAMPLE"
	if got := scanSecrets(dup); len(got) != 1 {
		t.Fatalf("duplicate value should collapse to one, got %+v", got)
	}
}
