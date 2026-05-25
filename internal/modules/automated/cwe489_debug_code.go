package automated

import (
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&debugCodeModule{}) }

type debugCodeModule struct{}

func (m *debugCodeModule) ID() string          { return "CWE-489" }
func (m *debugCodeModule) Name() string        { return "Active Debug Code" }
func (m *debugCodeModule) OWASP() string       { return "A05 Security Misconfiguration" }
func (m *debugCodeModule) Tier() scanner.Tier  { return scanner.TierAutomated }
func (m *debugCodeModule) Severity() scanner.Severity { return scanner.SeverityMedium }
func (m *debugCodeModule) Description() string {
	return "Debug endpoints, diagnostic panels, and developer tools left active in production expose internal application state, configuration, environment variables, and stack traces to anyone who can reach the server."
}
func (m *debugCodeModule) Exploitation() string {
	return "An attacker navigates to common debug paths (/debug, /diagnostics, /status, /health, /console). If the server returns 200 with diagnostic content — database query counts, memory usage, request logs, or environment variables — the attacker gains privileged insight into the application internals that aids further attacks."
}
func (m *debugCodeModule) Remediation() string {
	return "Remove or gate all debug and diagnostic routes behind authentication and IP allowlists before deploying to any environment reachable from untrusted networks. Use environment-specific build flags or configuration to ensure debug code is never compiled into production artifacts."
}

var debugPaths = []struct {
	path    string
	markers []string
}{
	{"/debug", []string{"diagnostic", "debug", "engineering", "query", "environment", "memory", "uptime"}},
	{"/diagnostics", []string{"diagnostic", "debug", "health"}},
	{"/status", []string{"status", "ok", "alive", "uptime"}},
	{"/health", []string{"health", "ok", "alive"}},
	{"/console", []string{"console", "repl", "eval"}},
	{"/phpinfo.php", []string{"phpinfo", "php version", "configuration"}},
}

func (m *debugCodeModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	var evidence []scanner.Evidence
	vulnerable := false

	for _, p := range debugPaths {
		reqURL := ctx.Target + p.path
		resp, err := ctx.Client.Get(reqURL)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
		resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			continue
		}
		bodyLower := strings.ToLower(string(body))
		hit := false
		for _, marker := range p.markers {
			if strings.Contains(bodyLower, marker) {
				hit = true
				vulnerable = true
				break
			}
		}
		if hit {
			evidence = append(evidence, scanner.Evidence{
				Label:    fmt.Sprintf("Debug endpoint: %s → HTTP %d", p.path, resp.StatusCode),
				Request:  fmt.Sprintf("GET %s", reqURL),
				Response: fmt.Sprintf("HTTP %d — %d bytes\n\n%s", resp.StatusCode, len(body), truncate(string(body), 1000)),
			})
		}
	}

	status := scanner.StatusNotDetected
	if vulnerable {
		status = scanner.StatusVulnerable
	}
	return &scanner.Finding{Status: status, Evidence: evidence}, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n... [truncated]"
}
