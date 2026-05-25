package automated

import (
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&xssModule{}) }

type xssModule struct{}

func (m *xssModule) ID() string                { return "CWE-79" }
func (m *xssModule) Name() string              { return "Cross-Site Scripting (XSS)" }
func (m *xssModule) OWASP() string             { return "A03 Injection" }
func (m *xssModule) Tier() scanner.Tier        { return scanner.TierAutomated }
func (m *xssModule) Severity() scanner.Severity { return scanner.SeverityHigh }
func (m *xssModule) Description() string {
	return "Cross-Site Scripting allows an attacker to inject client-side scripts into web pages viewed by other users. Stored XSS persists in the database; reflected XSS is delivered via a crafted URL. Both allow session hijacking, credential theft, and UI redressing."
}
func (m *xssModule) Exploitation() string {
	return "Submit <script>alert(document.cookie)</script> to a user-visible text field. If the app renders it without escaping, the script executes in every viewer's browser, leaking their session cookies to the attacker's server. Stored variants are more dangerous because they run automatically without phishing."
}
func (m *xssModule) Remediation() string {
	return "Escape all user-supplied data before rendering it in HTML using context-aware output encoding. Use a Content-Security-Policy header to block inline script execution. Prefer template engines that escape by default (Go's html/template, React JSX) over manual string concatenation."
}

var xssPayloads = []string{
	`<script>alert(1)</script>`,
	`<img src=x onerror=alert(1)>`,
	`"><script>alert(1)</script>`,
}

func (m *xssModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	var evidence []scanner.Evidence
	vulnerable := false

	for _, payload := range xssPayloads {
		// Submit to comms log
		resp, err := ctx.Client.PostForm(ctx.Target+"/comms", url.Values{
			"author": {"omniscan"},
			"body":   {payload},
		})
		if err != nil {
			continue
		}
		resp.Body.Close()

		// Fetch the comms page and check if payload is unescaped
		resp2, err := ctx.Client.Get(ctx.Target + "/comms")
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp2.Body, 64*1024))
		resp2.Body.Close()

		bodyStr := string(body)
		// The payload is present unescaped if we find the raw script tag
		if strings.Contains(bodyStr, "<script>alert(1)</script>") ||
			strings.Contains(bodyStr, "<img src=x onerror=alert(1)>") ||
			strings.Contains(bodyStr, payload) {
			vulnerable = true
			evidence = append(evidence, scanner.Evidence{
				Label:    fmt.Sprintf("Stored XSS via POST /comms body field: %q", payload[:min(len(payload), 40)]),
				Request:  fmt.Sprintf("POST %s/comms\nbody=%s", ctx.Target, url.QueryEscape(payload)),
				Response: fmt.Sprintf("GET /comms returned payload unescaped in body (%d bytes)", len(body)),
				Note:     "Payload appeared in the /comms page without HTML escaping. Stored XSS confirmed.",
			})
			break
		}
	}

	// Also check reflected XSS via search
	for _, payload := range xssPayloads {
		resp, err := ctx.Client.Get(ctx.Target + "/catalog?q=" + url.QueryEscape(payload))
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
		resp.Body.Close()

		if strings.Contains(string(body), "<script>alert(1)</script>") || strings.Contains(string(body), payload) {
			vulnerable = true
			evidence = append(evidence, scanner.Evidence{
				Label:    "Reflected XSS via GET /catalog?q= parameter",
				Request:  fmt.Sprintf("GET %s/catalog?q=%s", ctx.Target, url.QueryEscape(payload)),
				Response: fmt.Sprintf("HTTP %d — payload reflected unescaped in response", resp.StatusCode),
				Note:     "Payload appeared in search results page without HTML escaping.",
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

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
