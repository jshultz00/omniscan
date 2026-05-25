package automated

import (
	"net/http"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&cleartextModule{}) }

type cleartextModule struct{}

func (m *cleartextModule) ID() string                { return "CWE-319" }
func (m *cleartextModule) Name() string              { return "Cleartext Transmission of Sensitive Information" }
func (m *cleartextModule) OWASP() string             { return "A02 Cryptographic Failures" }
func (m *cleartextModule) Tier() scanner.Tier        { return scanner.TierAutomated }
func (m *cleartextModule) Severity() scanner.Severity { return scanner.SeverityHigh }
func (m *cleartextModule) Description() string {
	return "When a web application is reachable over HTTP (unencrypted), all data transmitted between client and server — including credentials, session tokens, and personal information — can be intercepted by a network observer."
}
func (m *cleartextModule) Exploitation() string {
	return "An attacker on the same network passively captures HTTP traffic and reads credentials or session cookies in plaintext. They replay the session cookie to impersonate the victim without needing the password."
}
func (m *cleartextModule) Remediation() string {
	return "Enforce HTTPS everywhere. Configure the web server to respond to HTTP requests with a 301 redirect to the HTTPS equivalent. Set Strict-Transport-Security with a long max-age and includeSubDomains. Obtain a valid TLS certificate from a trusted CA."
}

func (m *cleartextModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	if !strings.HasPrefix(strings.ToLower(ctx.Target), "http://") {
		return &scanner.Finding{
			Status:   scanner.StatusNotDetected,
			Evidence: []scanner.Evidence{{Note: "Target uses HTTPS."}},
		}, nil
	}

	// Check if the server redirects to HTTPS
	noRedirectClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := noRedirectClient.Get(ctx.Target + "/")
	if err == nil {
		loc := resp.Header.Get("Location")
		resp.Body.Close()
		if strings.HasPrefix(loc, "https://") {
			return &scanner.Finding{
				Status:   scanner.StatusNotDetected,
				Evidence: []scanner.Evidence{{Note: "HTTP → HTTPS redirect detected; cleartext risk mitigated."}},
			}, nil
		}
	}

	return &scanner.Finding{
		Status: scanner.StatusVulnerable,
		Evidence: []scanner.Evidence{{
			Label:   "HTTP target with no HTTPS redirect",
			Request: "GET " + ctx.Target + "/",
			Note:    "Target is served over HTTP with no redirect to HTTPS. Credentials and session tokens are transmitted in cleartext.",
		}},
	}, nil
}
