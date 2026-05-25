package automated

import (
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&logInjectionModule{}) }

type logInjectionModule struct{}

func (m *logInjectionModule) ID() string                { return "CWE-117" }
func (m *logInjectionModule) Name() string              { return "Improper Output Neutralization for Logs (Log Injection / CRLF)" }
func (m *logInjectionModule) OWASP() string             { return "A09 Security Logging and Monitoring Failures" }
func (m *logInjectionModule) Tier() scanner.Tier        { return scanner.TierAutomated }
func (m *logInjectionModule) Severity() scanner.Severity { return scanner.SeverityMedium }
func (m *logInjectionModule) Description() string {
	return "When user-supplied data is written to log files without stripping newline characters, an attacker can inject fake log entries by embedding CRLF sequences (\\r\\n). This can forge audit trails, hide malicious activity in log noise, or break log parsers."
}
func (m *logInjectionModule) Exploitation() string {
	return "Inject the string test%0d%0aINJECTED: attacker_was_here into a field that is logged (e.g., a username, comment body, or search term). If the server writes the log entry without stripping \\r\\n, the injected text appears as a separate log line, making it indistinguishable from legitimate entries."
}
func (m *logInjectionModule) Remediation() string {
	return "Strip or encode newline characters (\\r, \\n) from any user-supplied data before writing it to log files. Use structured logging (JSON) which naturally prevents CRLF injection by encoding special characters. Validate that log parsers are not susceptible to escape sequence injection."
}

func (m *logInjectionModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	crlfPayloads := []string{
		"test\r\nINJECTED: omniscan-log-injection",
		"test%0d%0aINJECTED:%20omniscan",
		"test\nINJECTED: omniscan",
	}

	var evidence []scanner.Evidence
	vulnerable := false

	for _, payload := range crlfPayloads {
		// Submit to comms — if body is logged, this would inject
		resp, err := ctx.Client.PostForm(ctx.Target+"/comms", url.Values{
			"author": {"omniscan"},
			"body":   {payload},
		})
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		resp.Body.Close()

		bodyStr := string(body)

		// Check if CRLF was echoed in response
		if strings.Contains(bodyStr, "INJECTED") || strings.Contains(bodyStr, "\r\nINJECTED") {
			vulnerable = true
			evidence = append(evidence, scanner.Evidence{
				Label:    "CRLF injection via POST /comms body: payload echoed in response",
				Request:  fmt.Sprintf("POST %s/comms\nbody=%s", ctx.Target, url.QueryEscape(payload)),
				Response: fmt.Sprintf("HTTP %d — CRLF payload echoed in response body", resp.StatusCode),
				Note:     "CRLF sequence appeared in the server response, indicating insufficient log sanitization.",
			})
			break
		}

		// Also check the response headers for CRLF injection
		for hname, hvals := range resp.Header {
			for _, hval := range hvals {
				if strings.Contains(hval, "INJECTED") {
					vulnerable = true
					evidence = append(evidence, scanner.Evidence{
						Label: "CRLF injected into response header",
						Note:  fmt.Sprintf("Header %s: %s", hname, hval),
					})
				}
			}
		}
	}

	// Also probe the search endpoint
	for _, payload := range crlfPayloads {
		resp, err := ctx.Client.Get(ctx.Target + "/catalog?q=" + url.QueryEscape(payload))
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		resp.Body.Close()

		if strings.Contains(string(body), "INJECTED") {
			vulnerable = true
			evidence = append(evidence, scanner.Evidence{
				Label:    "CRLF injection via GET /catalog?q= — echoed in response",
				Request:  fmt.Sprintf("GET %s/catalog?q=%s", ctx.Target, url.QueryEscape(payload)),
				Response: fmt.Sprintf("HTTP %d — INJECTED marker present in body", resp.StatusCode),
			})
			break
		}
	}

	if !vulnerable {
		evidence = append(evidence, scanner.Evidence{
			Note: "CRLF payloads submitted to /comms and /catalog; no CRLF echoed in HTTP responses. Server-side log injection cannot be confirmed via HTTP response alone — manual log review required.",
		})
	}

	status := scanner.StatusNotDetected
	if vulnerable {
		status = scanner.StatusVulnerable
	}
	return &scanner.Finding{Status: status, Evidence: evidence}, nil
}
