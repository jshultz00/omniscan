package automated

import (
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&accessControlModule{}) }

type accessControlModule struct{}

func (m *accessControlModule) ID() string                { return "CWE-284" }
func (m *accessControlModule) Name() string              { return "Improper Access Control" }
func (m *accessControlModule) OWASP() string             { return "A01 Broken Access Control" }
func (m *accessControlModule) Tier() scanner.Tier        { return scanner.TierAutomated }
func (m *accessControlModule) Severity() scanner.Severity { return scanner.SeverityHigh }
func (m *accessControlModule) Description() string {
	return "Improper access control allows unauthenticated users to access endpoints that should require authentication or elevated privileges. Broken access control is the most common web application vulnerability category in the OWASP Top 10."
}
func (m *accessControlModule) Exploitation() string {
	return "An unauthenticated attacker directly navigates to protected endpoints (dashboards, admin panels, user profiles) by guessing common URL patterns. If the server returns content rather than redirecting to a login page, access control is not enforced."
}
func (m *accessControlModule) Remediation() string {
	return "Apply authentication middleware to every protected route at the framework level rather than checking permissions inside individual handlers. Deny by default — require explicit grants rather than relying on hiding endpoints. Regularly audit that all routes are tested with unauthenticated clients."
}

// protectedPaths are paths that should require authentication
var protectedPaths = []struct {
	path        string
	description string
}{
	{"/command", "admin command dashboard"},
	{"/bridge/beacon-scan", "admin beacon scanner"},
	{"/bridge/supply-drop", "admin supply drop management"},
	{"/bridge/cargo-import", "admin cargo import"},
	{"/bridge/cargo-preauth", "admin pre-auth management"},
	{"/bridge/patch-channel", "admin patch channel"},
	{"/bridge/ledger-check", "admin ledger check"},
	{"/bridge/restricted-dossier", "restricted crew dossier"},
	{"/bridge/cargo-bundle", "admin cargo bundle"},
	{"/bridge/comms-beacon", "admin comms beacon"},
	{"/manifest", "user manifests (requires login)"},
	{"/cart", "user cart (requires login)"},
	{"/avatar", "user avatar (requires login)"},
}

func (m *accessControlModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	// Use a fresh, unauthenticated client
	noAuthClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var evidence []scanner.Evidence
	vulnerable := false

	for _, p := range protectedPaths {
		resp, err := noAuthClient.Get(ctx.Target + p.path)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
		resp.Body.Close()

		// Flag if we got a 200 without being redirected to login
		if resp.StatusCode == 200 {
			bodyLower := strings.ToLower(string(body))
			// Some 200s are generic "please log in" pages — skip those
			if strings.Contains(bodyLower, "sign in") || strings.Contains(bodyLower, "log in") || strings.Contains(bodyLower, "login") {
				continue
			}
			vulnerable = true
			evidence = append(evidence, scanner.Evidence{
				Label:    fmt.Sprintf("Unauthenticated access to %s (%s)", p.path, p.description),
				Request:  fmt.Sprintf("GET %s%s (no session cookie)", ctx.Target, p.path),
				Response: fmt.Sprintf("HTTP %d — %d bytes (expected 302 redirect to /login)", resp.StatusCode, len(body)),
			})
		}
	}

	status := scanner.StatusNotDetected
	if vulnerable {
		status = scanner.StatusVulnerable
	}
	return &scanner.Finding{Status: status, Evidence: evidence}, nil
}
