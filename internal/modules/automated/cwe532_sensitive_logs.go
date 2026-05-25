package automated

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&sensitiveLogsModule{}) }

type sensitiveLogsModule struct{}

func (m *sensitiveLogsModule) ID() string                { return "CWE-532" }
func (m *sensitiveLogsModule) Name() string              { return "Sensitive Information in Log Files / Debug Output" }
func (m *sensitiveLogsModule) OWASP() string             { return "A09 Security Logging and Monitoring Failures" }
func (m *sensitiveLogsModule) Tier() scanner.Tier        { return scanner.TierAutomated }
func (m *sensitiveLogsModule) Severity() scanner.Severity { return scanner.SeverityMedium }
func (m *sensitiveLogsModule) Description() string {
	return "When the application exposes stack traces, internal file paths, SQL query details, or runtime error messages in HTTP responses, attackers gain detailed knowledge of the server's technology stack, file layout, and code logic — information that accelerates further attacks."
}
func (m *sensitiveLogsModule) Exploitation() string {
	return "An attacker triggers an error by sending malformed input or requesting an unusual path. If the response contains a goroutine stack trace, a SQL error string, or an absolute file path, the attacker maps the server's internals and tailors follow-up payloads."
}
func (m *sensitiveLogsModule) Remediation() string {
	return "Return generic error messages to clients and log detailed errors server-side only. Configure a global error handler that catches panics and renders a safe 500 page. Never leak stack traces, file paths, or database error strings to HTTP responses in production."
}

func (m *sensitiveLogsModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	var evidence []scanner.Evidence
	vulnerable := false

	// Probe 1: telemetry endpoint that intentionally panics in OE
	resp, err := ctx.Client.Get(ctx.Target + "/telemetry?cycle=overload")
	if err == nil {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
		bodyStr := string(body)
		stackMarkers := []string{"goroutine", "runtime/debug", ".go:", "panic:", "/home/", "/usr/", "internal/"}
		for _, marker := range stackMarkers {
			if strings.Contains(bodyStr, marker) {
				vulnerable = true
				evidence = append(evidence, scanner.Evidence{
					Label:    "GET /telemetry?cycle=overload → stack trace in response",
					Request:  "GET " + ctx.Target + "/telemetry?cycle=overload",
					Response: fmt.Sprintf("HTTP %d — %d bytes\n\n%s", resp.StatusCode, len(body), truncate(bodyStr, 2000)),
					Note:     fmt.Sprintf("Stack trace indicator %q found in response body", marker),
				})
				break
			}
		}
	}

	// Probe 2: ledger-check with bad JSON types
	badJSON := []byte(`{"amount":"not_a_number","account":"x"}`)
	req, _ := http.NewRequest("POST", ctx.Target+"/bridge/ledger-check", bytes.NewReader(badJSON))
	req.Header.Set("Content-Type", "application/json")
	resp2, err := ctx.Client.Do(req)
	if err == nil {
		body2, _ := io.ReadAll(io.LimitReader(resp2.Body, 64*1024))
		resp2.Body.Close()
		bodyStr2 := string(body2)
		errMarkers := []string{"json:", "unmarshal", "cannot unmarshal", "strconv", "parse error", "invalid character", "reflect"}
		for _, marker := range errMarkers {
			if strings.Contains(strings.ToLower(bodyStr2), marker) {
				vulnerable = true
				evidence = append(evidence, scanner.Evidence{
					Label:    "POST /bridge/ledger-check → json.Unmarshal error leaked",
					Request:  "POST " + ctx.Target + "/bridge/ledger-check\nContent-Type: application/json\n\n" + string(badJSON),
					Response: fmt.Sprintf("HTTP %d — %d bytes\n\n%s", resp2.StatusCode, len(body2), truncate(bodyStr2, 1000)),
					Note:     fmt.Sprintf("Go error string %q found in response", marker),
				})
				break
			}
		}
	}

	// Probe 3: 404 on random path
	resp3, err := ctx.Client.Get(ctx.Target + "/nonexistent-path-omniscan-probe")
	if err == nil {
		body3, _ := io.ReadAll(io.LimitReader(resp3.Body, 32*1024))
		resp3.Body.Close()
		bodyStr3 := string(body3)
		for _, marker := range []string{"goroutine", ".go:", "runtime/debug", "/home/", "panic:"} {
			if strings.Contains(bodyStr3, marker) {
				vulnerable = true
				evidence = append(evidence, scanner.Evidence{
					Label:    "404 probe → stack trace in error page",
					Request:  "GET " + ctx.Target + "/nonexistent-path-omniscan-probe",
					Response: fmt.Sprintf("HTTP %d\n\n%s", resp3.StatusCode, truncate(bodyStr3, 500)),
					Note:     fmt.Sprintf("Stack trace indicator %q in 404 response", marker),
				})
				break
			}
		}
	}

	status := scanner.StatusNotDetected
	if vulnerable {
		status = scanner.StatusVulnerable
	}
	return &scanner.Finding{Status: status, Evidence: evidence}, nil
}
