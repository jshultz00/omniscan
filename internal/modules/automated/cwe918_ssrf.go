package automated

import (
	"fmt"
	"io"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&ssrfModule{}) }

type ssrfModule struct{}

func (m *ssrfModule) ID() string                { return "CWE-918" }
func (m *ssrfModule) Name() string              { return "Server-Side Request Forgery (SSRF)" }
func (m *ssrfModule) OWASP() string             { return "A10 Server-Side Request Forgery" }
func (m *ssrfModule) Tier() scanner.Tier        { return scanner.TierAutomated }
func (m *ssrfModule) Severity() scanner.Severity { return scanner.SeverityCritical }
func (m *ssrfModule) Description() string {
	return "SSRF occurs when an application fetches a user-supplied URL without validating that the destination is an allowed external host. An attacker can direct the server to make requests to internal services, cloud metadata endpoints, or loopback addresses that are inaccessible from outside."
}
func (m *ssrfModule) Exploitation() string {
	return "Submit a URL like http://169.254.169.254/latest/meta-data/ or http://127.0.0.1/admin to any URL-accepting input. The server fetches the URL and returns the response body. On cloud hosts this leaks IAM credentials; on any host it enables pivoting to internal services not exposed to the internet."
}
func (m *ssrfModule) Remediation() string {
	return "Validate user-supplied URLs against a strict allowlist of permitted hosts and schemes. Block requests to loopback addresses, RFC-1918 ranges, and cloud metadata endpoints at the network or application layer. Use an outbound proxy to enforce the allowlist rather than relying on application-layer checks alone."
}

type ssrfProbe struct {
	label   string
	url     string
	markers []string
}

var ssrfProbes = []ssrfProbe{
	{
		label:   "Loopback SSRF: http://127.0.0.1/",
		url:     "http://127.0.0.1/",
		markers: []string{"html", "nginx", "apache", "welcome", "server", "localhost", "200"},
	},
	{
		label:   "Cloud metadata SSRF: http://169.254.169.254/",
		url:     "http://169.254.169.254/",
		markers: []string{"latest", "meta-data", "ami", "instance", "iam", "security-credentials"},
	},
	{
		label:   "Internal RFC-1918 SSRF: http://192.168.1.1/",
		url:     "http://192.168.1.1/",
		markers: []string{"html", "router", "gateway", "admin", "login"},
	},
	{
		label:   "Localhost admin SSRF: http://localhost/admin",
		url:     "http://localhost/admin",
		markers: []string{"admin", "dashboard", "command", "station"},
	},
}

func (m *ssrfModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	var evidence []scanner.Evidence
	vulnerable := false

	for _, probe := range ssrfProbes {
		reqURL := ctx.Target + "/bridge/beacon-scan?url=" + probe.url
		resp, err := ctx.Client.Get(reqURL)
		if err != nil {
			evidence = append(evidence, scanner.Evidence{
				Label: probe.label,
				Note:  "request failed: " + err.Error(),
			})
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
		resp.Body.Close()
		bodyLower := strings.ToLower(string(body))

		hit := false
		var hitMarker string
		for _, marker := range probe.markers {
			if strings.Contains(bodyLower, marker) {
				hit = true
				hitMarker = marker
				vulnerable = true
				break
			}
		}

		// Even a non-error response from the beacon endpoint suggests the request was forwarded
		if resp.StatusCode == 200 && strings.Contains(bodyLower, "status") {
			hit = true
			vulnerable = true
		}

		evidence = append(evidence, scanner.Evidence{
			Label:    probe.label,
			Request:  fmt.Sprintf("GET %s", reqURL),
			Response: fmt.Sprintf("HTTP %d — %d bytes\n\n%s", resp.StatusCode, len(body), truncate(string(body), 800)),
			Note:     fmt.Sprintf("SSRF hit: %v (marker: %q)", hit, hitMarker),
		})
	}

	status := scanner.StatusNotDetected
	if vulnerable {
		status = scanner.StatusVulnerable
	}
	return &scanner.Finding{Status: status, Evidence: evidence}, nil
}
