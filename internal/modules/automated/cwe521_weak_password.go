package automated

import (
	"fmt"
	"io"
	"math/rand"
	"net/url"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&weakPasswordModule{}) }

type weakPasswordModule struct{}

func (m *weakPasswordModule) ID() string                { return "CWE-521" }
func (m *weakPasswordModule) Name() string              { return "Weak Password Requirements" }
func (m *weakPasswordModule) OWASP() string             { return "A07 Identification and Authentication Failures" }
func (m *weakPasswordModule) Tier() scanner.Tier        { return scanner.TierAutomated }
func (m *weakPasswordModule) Severity() scanner.Severity { return scanner.SeverityMedium }
func (m *weakPasswordModule) Description() string {
	return "Applications that accept trivially simple passwords (single characters, dictionary words, short strings) allow users to choose credentials that are easily brute-forced or guessed, significantly lowering the cost of an account takeover attack."
}
func (m *weakPasswordModule) Exploitation() string {
	return "An attacker registers an account using a known-weak password like 'password', '123', or a single character. If registration succeeds, the application has no minimum complexity requirement. Credential stuffing and targeted guessing attacks become substantially more effective."
}
func (m *weakPasswordModule) Remediation() string {
	return "Enforce a minimum password length of at least 12 characters. Reject passwords from a common-password blocklist. Consider NIST SP 800-63B guidance: prioritize length over complexity rules. Implement breach-password checking via services like HaveIBeenPwned."
}

var weakPasswords = []string{"a", "123", "password", "12345", "qwerty", "letmein", "abc"}

func (m *weakPasswordModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	regURL := ctx.Target + "/register"
	var evidence []scanner.Evidence
	vulnerable := false

	for _, pass := range weakPasswords {
		testUser := fmt.Sprintf("omniscan-test-%d", rand.Intn(999999))
		resp, err := ctx.Client.PostForm(regURL, url.Values{
			"username": {testUser},
			"password": {pass},
		})
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
		resp.Body.Close()

		bodyLower := strings.ToLower(string(body))
		loc := resp.Header.Get("Location")

		accepted := resp.StatusCode == 302 ||
			(loc != "" && !strings.Contains(loc, "/register")) ||
			strings.Contains(bodyLower, "logout") ||
			strings.Contains(bodyLower, "welcome")

		rejected := strings.Contains(bodyLower, "too short") ||
			strings.Contains(bodyLower, "at least") ||
			strings.Contains(bodyLower, "minimum") ||
			strings.Contains(bodyLower, "weak") ||
			strings.Contains(bodyLower, "invalid password")

		if accepted && !rejected {
			vulnerable = true
			evidence = append(evidence, scanner.Evidence{
				Label:    fmt.Sprintf("Weak password %q accepted on registration", pass),
				Request:  fmt.Sprintf("POST %s\nusername=%s&password=%s", regURL, testUser, pass),
				Response: fmt.Sprintf("HTTP %d Location: %s", resp.StatusCode, loc),
				Note:     "Application accepted a trivially weak password. No complexity enforcement detected.",
			})
			break
		}
	}

	status := scanner.StatusNotDetected
	if vulnerable {
		status = scanner.StatusVulnerable
	}
	return &scanner.Finding{Status: status, Evidence: evidence}, nil
}
