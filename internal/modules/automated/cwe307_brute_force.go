package automated

import (
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync/atomic"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&bruteForceModule{}) }

type bruteForceModule struct{}

func (m *bruteForceModule) ID() string                { return "CWE-307" }
func (m *bruteForceModule) Name() string              { return "Improper Restriction of Excessive Authentication Attempts" }
func (m *bruteForceModule) OWASP() string             { return "A07 Identification and Authentication Failures" }
func (m *bruteForceModule) Tier() scanner.Tier        { return scanner.TierAutomated }
func (m *bruteForceModule) Severity() scanner.Severity { return scanner.SeverityHigh }
func (m *bruteForceModule) Description() string {
	return "Without rate limiting or account lockout on the login endpoint, an attacker can submit unlimited credential pairs in rapid succession, making brute-force and password-spray attacks practical."
}
func (m *bruteForceModule) Exploitation() string {
	return "An attacker scripts 20+ rapid POST requests to /login with common passwords for a known username. If none of the responses indicate throttling (HTTP 429, CAPTCHA challenge, or lockout message), the application is susceptible to automated credential guessing."
}
func (m *bruteForceModule) Remediation() string {
	return "Implement account lockout or progressive delay after N failed attempts (e.g., 5–10). Add IP-based rate limiting at the application or reverse-proxy layer. Consider CAPTCHA for repeated failures. Log all failed authentication attempts for alerting."
}

func (m *bruteForceModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	loginURL := ctx.Target + "/login"

	// Use a target username — prefer one we know exists
	username := "command"
	if ctx.Username != "" {
		username = ctx.Username
	}

	const attempts = 20
	var throttled atomic.Int32

	type result struct {
		status int
		body   string
	}
	results := make([]result, 0, attempts)

	for i := 0; i < attempts; i++ {
		resp, err := ctx.Client.PostForm(loginURL, url.Values{
			"username": {username},
			"password": {fmt.Sprintf("wrong_password_%d", i)},
		})
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024))
		resp.Body.Close()

		bodyLower := strings.ToLower(string(body))
		if resp.StatusCode == 429 ||
			strings.Contains(bodyLower, "too many") ||
			strings.Contains(bodyLower, "locked") ||
			strings.Contains(bodyLower, "throttle") ||
			strings.Contains(bodyLower, "blocked") ||
			strings.Contains(bodyLower, "captcha") {
			throttled.Add(1)
		}
		results = append(results, result{resp.StatusCode, string(body)})
	}

	if throttled.Load() > 0 {
		return &scanner.Finding{
			Status: scanner.StatusNotDetected,
			Evidence: []scanner.Evidence{{
				Note: fmt.Sprintf("Rate limiting detected after %d requests (%d throttled responses).", attempts, throttled.Load()),
			}},
		}, nil
	}

	// All requests returned the same non-locked status
	sample := ""
	if len(results) > 0 {
		sample = truncate(results[len(results)-1].body, 300)
	}
	return &scanner.Finding{
		Status: scanner.StatusVulnerable,
		Evidence: []scanner.Evidence{{
			Label:    fmt.Sprintf("%d rapid login attempts with wrong password — no throttling detected", attempts),
			Request:  fmt.Sprintf("POST %s (×%d) username=%s&password=wrong_*", loginURL, attempts, username),
			Response: fmt.Sprintf("All responses: HTTP %d\nSample body: %s", results[len(results)-1].status, sample),
			Note:     "No rate limiting, lockout, or CAPTCHA triggered after 20 consecutive failed login attempts.",
		}},
	}, nil
}
