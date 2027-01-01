package server

import (
	"regexp"
	"strings"
)

// Secret scanning for the loot backfill. This extracts secret-SHAPED strings
// (keys, tokens, credentials) from text that Hydra already captured — finding
// evidence/reports and bound request/response headers. Every hit is a FACT
// ("a string matching the Slack-token shape appears here"), never a verdict that
// it is valid or exploitable; the operator confirms in the chest. Kept general
// and small on purpose — this is not a vulnerability catalog.

type scannedSecret struct {
	Kind  string // loot kind: credential | api_key | token | secret
	Label string
	Value string
}

type secretRule struct {
	kind  string
	label string
	re    *regexp.Regexp
	group int // capture group holding the value; 0 = whole match
}

var secretRules = []secretRule{
	{"api_key", "AWS access key ID", regexp.MustCompile(`AKIA[0-9A-Z]{16}`), 0},
	{"api_key", "Google API key", regexp.MustCompile(`AIza[0-9A-Za-z_\-]{35}`), 0},
	{"token", "Slack token", regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,48}`), 0},
	{"token", "GitHub token", regexp.MustCompile(`gh[pousr]_[0-9A-Za-z]{36,255}`), 0},
	{"token", "JWT", regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`), 0},
	{"secret", "Private key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`), 0},
	{"token", "Bearer token", regexp.MustCompile(`(?i)authorization:\s*bearer\s+([A-Za-z0-9._\-]{8,})`), 1},
	{"credential", "HTTP Basic credentials", regexp.MustCompile(`(?i)authorization:\s*basic\s+([A-Za-z0-9+/=]{8,})`), 1},
	{"api_key", "API key", regexp.MustCompile(`(?i)(?:api[_-]?key|apikey|access[_-]?token|secret[_-]?key|client[_-]?secret)["']?\s*[:=]\s*["']?([A-Za-z0-9._\-]{12,128})`), 1},
	{"credential", "Password", regexp.MustCompile(`(?i)(?:password|passwd)["']?\s*[:=]\s*["']?([^\s"',;]{4,128})`), 1},
}

// maxScanValue caps a captured value so a runaway match can't bloat the store.
const maxScanValue = 512

// scanSecrets returns the distinct secret-shaped strings found in text. Order is
// stable (rule order, then appearance); duplicates by value are collapsed.
func scanSecrets(text string) []scannedSecret {
	if text == "" {
		return nil
	}
	var out []scannedSecret
	seen := map[string]bool{}
	for _, r := range secretRules {
		for _, m := range r.re.FindAllStringSubmatch(text, -1) {
			val := m[r.group]
			val = strings.TrimSpace(strings.Trim(val, `"'`))
			if val == "" || len(val) > maxScanValue {
				continue
			}
			key := r.kind + "\x00" + val
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, scannedSecret{Kind: r.kind, Label: r.label, Value: val})
		}
	}
	return out
}
