package semiautomated

import (
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&csrfModule{}) }

type csrfModule struct{}

func (m *csrfModule) ID() string                { return "CWE-352" }
func (m *csrfModule) Name() string              { return "Cross-Site Request Forgery (CSRF)" }
func (m *csrfModule) OWASP() string             { return "A01 Broken Access Control" }
func (m *csrfModule) Tier() scanner.Tier        { return scanner.TierSemiAutomated }
func (m *csrfModule) Severity() scanner.Severity { return scanner.SeverityMedium }
func (m *csrfModule) Description() string {
	return "CSRF forces an authenticated user's browser to make unwanted requests to a web application. If the application does not validate a unique, unpredictable CSRF token on state-changing requests, an attacker's page can silently submit forms on behalf of a logged-in victim."
}
func (m *csrfModule) Exploitation() string {
	return "Host an HTML page with a hidden form whose action points to the target app (e.g., POST /comms). The form auto-submits when a logged-in user visits. If the server processes the request without verifying a CSRF token, the attacker's content is submitted under the victim's identity."
}
func (m *csrfModule) Remediation() string {
	return "Require a CSRF token in all state-changing POST, PUT, PATCH, DELETE requests. Generate the token server-side, store it in the session, and validate it on each submission. Use SameSite=Strict on session cookies as a defense-in-depth measure."
}

func (m *csrfModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	// Step 1: Fetch the comms form and check for CSRF token fields
	resp, err := ctx.Client.Get(ctx.Target + "/comms")
	if err != nil {
		return &scanner.Finding{Status: scanner.StatusNotDetected, Evidence: []scanner.Evidence{{Note: "GET /comms failed: " + err.Error()}}}, nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	resp.Body.Close()
	bodyStr := string(body)
	bodyLower := strings.ToLower(bodyStr)

	hasCsrfField := strings.Contains(bodyLower, "csrf") ||
		strings.Contains(bodyLower, "_token") ||
		strings.Contains(bodyLower, "authenticity_token") ||
		strings.Contains(bodyLower, "x-csrf")

	// Step 2: Submit without CSRF token
	resp2, err := ctx.Client.PostForm(ctx.Target+"/comms", url.Values{
		"author": {"omniscan-csrf-test"},
		"body":   {"CSRF test from omniscan"},
	})
	if err != nil {
		return &scanner.Finding{Status: scanner.StatusNotDetected, Evidence: []scanner.Evidence{{Note: "POST /comms failed: " + err.Error()}}}, nil
	}
	body2, _ := io.ReadAll(io.LimitReader(resp2.Body, 16*1024))
	resp2.Body.Close()
	bodyStr2 := string(body2)

	accepted := resp2.StatusCode == 200 || resp2.StatusCode == 302
	rejected := strings.Contains(strings.ToLower(bodyStr2), "forbidden") ||
		strings.Contains(strings.ToLower(bodyStr2), "csrf") ||
		strings.Contains(strings.ToLower(bodyStr2), "invalid token") ||
		resp2.StatusCode == 403

	note := fmt.Sprintf("CSRF token in form: %v\nSubmission without token: HTTP %d\nAuto-detected accepted: %v, rejected: %v",
		hasCsrfField, resp2.StatusCode, accepted, rejected)

	return &scanner.Finding{
		Status: scanner.StatusNeedsReview,
		Evidence: []scanner.Evidence{
			{
				Label:    "GET /comms — CSRF token presence check",
				Request:  "GET " + ctx.Target + "/comms",
				Response: fmt.Sprintf("HTTP %d — CSRF field in form: %v", resp.StatusCode, hasCsrfField),
				Note:     "Checked for csrf/token/authenticity_token input fields in the form HTML.",
			},
			{
				Label:    "POST /comms without CSRF token",
				Request:  fmt.Sprintf("POST %s/comms\nauthor=omniscan-csrf-test&body=CSRF+test", ctx.Target),
				Response: fmt.Sprintf("HTTP %d\n\n%s", resp2.StatusCode, truncate(bodyStr2, 600)),
				Note:     note,
			},
		},
		ConfirmationPrompt: fmt.Sprintf("Was the POST /comms request accepted without a CSRF token? (auto: accepted=%v, rejected=%v, hasCsrf=%v). If accepted and no CSRF token is required, this is VULNERABLE.", accepted, rejected, hasCsrfField),
	}, nil
}
