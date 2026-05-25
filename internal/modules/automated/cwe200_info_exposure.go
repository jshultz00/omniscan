package automated

import (
	"fmt"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&infoExposureModule{}) }

type infoExposureModule struct{}

func (m *infoExposureModule) ID() string          { return "CWE-200" }
func (m *infoExposureModule) Name() string        { return "Sensitive Data Exposure via Headers" }
func (m *infoExposureModule) OWASP() string       { return "A02 Cryptographic Failures" }
func (m *infoExposureModule) Tier() scanner.Tier  { return scanner.TierAutomated }
func (m *infoExposureModule) Severity() scanner.Severity { return scanner.SeverityLow }
func (m *infoExposureModule) Description() string {
	return "HTTP response headers can reveal the server software, framework version, and runtime in use, giving attackers a head start in selecting exploits. Missing security headers (HSTS, X-Frame-Options, CSP, X-Content-Type-Options) leave browsers unprotected against common client-side attacks."
}
func (m *infoExposureModule) Exploitation() string {
	return "An attacker issues any request and inspects Server: and X-Powered-By: headers to fingerprint the technology stack. They then search for known CVEs or default configurations for that version. Absent security headers allow clickjacking, MIME-sniffing attacks, and cross-site scripting escalation."
}
func (m *infoExposureModule) Remediation() string {
	return "Remove Server and X-Powered-By headers at the web server/reverse-proxy level. Add Strict-Transport-Security, X-Content-Type-Options: nosniff, X-Frame-Options: DENY (or SAMEORIGIN), and a Content-Security-Policy header to all responses."
}

func (m *infoExposureModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	resp, err := ctx.Client.Get(ctx.Target + "/")
	if err != nil {
		return &scanner.Finding{Status: scanner.StatusNotDetected, Evidence: []scanner.Evidence{{Note: "request failed: " + err.Error()}}}, nil
	}
	resp.Body.Close()

	var issues []string
	var headerDump strings.Builder

	leaky := []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"}
	for _, h := range leaky {
		if v := resp.Header.Get(h); v != "" {
			issues = append(issues, fmt.Sprintf("%s: %s (reveals technology stack)", h, v))
		}
	}

	required := []string{"Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy"}
	for _, h := range required {
		if resp.Header.Get(h) == "" {
			issues = append(issues, fmt.Sprintf("%s: MISSING", h))
		}
	}

	for k, vals := range resp.Header {
		fmt.Fprintf(&headerDump, "%s: %s\n", k, strings.Join(vals, ", "))
	}

	if len(issues) == 0 {
		return &scanner.Finding{Status: scanner.StatusNotDetected}, nil
	}

	note := strings.Join(issues, "\n")
	return &scanner.Finding{
		Status: scanner.StatusVulnerable,
		Evidence: []scanner.Evidence{{
			Label:    "Response header analysis",
			Request:  "GET " + ctx.Target + "/",
			Response: headerDump.String(),
			Note:     note,
		}},
	}, nil
}
