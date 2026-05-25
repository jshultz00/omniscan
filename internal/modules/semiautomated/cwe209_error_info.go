package semiautomated

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&errorInfoModule{}) }

type errorInfoModule struct{}

func (m *errorInfoModule) ID() string                { return "CWE-209" }
func (m *errorInfoModule) Name() string              { return "Generation of Error Message Containing Sensitive Information" }
func (m *errorInfoModule) OWASP() string             { return "A05 Security Misconfiguration" }
func (m *errorInfoModule) Tier() scanner.Tier        { return scanner.TierSemiAutomated }
func (m *errorInfoModule) Severity() scanner.Severity { return scanner.SeverityMedium }
func (m *errorInfoModule) Description() string {
	return "Verbose error messages returned to the client reveal internal implementation details: stack traces, file paths, database schema, library versions, and SQL query fragments. This information directly assists attackers in crafting more targeted exploits."
}
func (m *errorInfoModule) Exploitation() string {
	return "Trigger an application error by sending malformed input, referencing non-existent resources, or submitting invalid data types. Inspect the full response body for stack traces, absolute file paths (/home/user/app/...), database error strings, or version numbers that reveal exploitable components."
}
func (m *errorInfoModule) Remediation() string {
	return "Implement a global error handler that returns a generic 500 page to the client while logging the full error detail server-side only. Never pass raw error objects or exception messages directly to template renderers. Disable debug mode in production configuration."
}

func (m *errorInfoModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	var evidence []scanner.Evidence

	// Probe 1: telemetry panic
	resp, err := ctx.Client.Get(ctx.Target + "/telemetry?cycle=overload")
	if err == nil {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
		bodyStr := string(body)
		stackHit := strings.Contains(bodyStr, "goroutine") || strings.Contains(bodyStr, ".go:")
		evidence = append(evidence, scanner.Evidence{
			Label:    "GET /telemetry?cycle=overload — panic-triggered error response",
			Request:  "GET " + ctx.Target + "/telemetry?cycle=overload",
			Response: fmt.Sprintf("HTTP %d — %d bytes\n\n%s", resp.StatusCode, len(body), truncate(bodyStr, 2000)),
			Note:     fmt.Sprintf("Stack trace indicators present: %v", stackHit),
		})
	}

	// Probe 2: ledger-check bad JSON
	badJSON := []byte(`{"amount":"oops","account":null}`)
	req, _ := http.NewRequest("POST", ctx.Target+"/bridge/ledger-check", bytes.NewReader(badJSON))
	req.Header.Set("Content-Type", "application/json")
	resp2, err := ctx.Client.Do(req)
	if err == nil {
		body2, _ := io.ReadAll(io.LimitReader(resp2.Body, 16*1024))
		resp2.Body.Close()
		bodyStr2 := string(body2)
		errHit := strings.Contains(strings.ToLower(bodyStr2), "json") ||
			strings.Contains(strings.ToLower(bodyStr2), "unmarshal") ||
			strings.Contains(strings.ToLower(bodyStr2), "parse")
		evidence = append(evidence, scanner.Evidence{
			Label:    "POST /bridge/ledger-check with malformed JSON — error leak",
			Request:  "POST " + ctx.Target + "/bridge/ledger-check\nContent-Type: application/json\n\n" + string(badJSON),
			Response: fmt.Sprintf("HTTP %d — %d bytes\n\n%s", resp2.StatusCode, len(body2), truncate(bodyStr2, 1000)),
			Note:     fmt.Sprintf("Go error string indicators in response: %v", errHit),
		})
	}

	return &scanner.Finding{
		Status:             scanner.StatusNeedsReview,
		Evidence:           evidence,
		ConfirmationPrompt: "Do the error responses above contain stack traces, file paths, SQL fragments, or internal Go error strings that would assist an attacker? (Look for goroutine dumps, .go: line references, or json.Unmarshal error text.)",
	}, nil
}
