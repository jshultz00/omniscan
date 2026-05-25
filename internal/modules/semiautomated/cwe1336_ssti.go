package semiautomated

import (
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&sstiModule{}) }

type sstiModule struct{}

func (m *sstiModule) ID() string                { return "CWE-1336" }
func (m *sstiModule) Name() string              { return "Improper Neutralization of Special Elements Used in a Template Engine (SSTI)" }
func (m *sstiModule) OWASP() string             { return "A03 Injection" }
func (m *sstiModule) Tier() scanner.Tier        { return scanner.TierSemiAutomated }
func (m *sstiModule) Severity() scanner.Severity { return scanner.SeverityCritical }
func (m *sstiModule) Description() string {
	return "Server-Side Template Injection occurs when user input is embedded directly into a template string rather than passed as a template variable. The template engine evaluates the injected expression, potentially allowing arbitrary code execution on the server."
}
func (m *sstiModule) Exploitation() string {
	return "Inject {{7*7}} into a text field. If the server responds with 49 rather than the literal string {{7*7}}, the template engine is evaluating user input. Further payloads can read environment variables, list files, or execute system commands depending on the template engine."
}
func (m *sstiModule) Remediation() string {
	return "Pass user data as template variables, never as template strings. Use html/template (Go), Jinja2 auto-escaping (Python), or equivalent safe rendering pipelines. Audit any use of template.Must(template.New(\"\").Parse(userInput)) patterns."
}

var sstiPayloads = []struct {
	input    string
	expected string
}{
	{"{{7*7}}", "49"},
	{"${7*7}", "49"},
	{"<%= 7*7 %>", "49"},
	{"#{7*7}", "49"},
}

func (m *sstiModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	var evidence []scanner.Evidence

	for _, payload := range sstiPayloads {
		// Submit to comms body
		resp, err := ctx.Client.PostForm(ctx.Target+"/comms", url.Values{
			"author": {"omniscan"},
			"body":   {payload.input},
		})
		if err != nil {
			continue
		}
		resp.Body.Close()

		// Fetch comms and check for rendered output
		resp2, err := ctx.Client.Get(ctx.Target + "/comms")
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp2.Body, 32*1024))
		resp2.Body.Close()
		bodyStr := string(body)

		// If 49 appears but not the literal payload, template was rendered
		rendered := strings.Contains(bodyStr, payload.expected) && !strings.Contains(bodyStr, payload.input)
		echoed := strings.Contains(bodyStr, payload.input)

		evidence = append(evidence, scanner.Evidence{
			Label:    fmt.Sprintf("SSTI probe: %q → looking for %q", payload.input, payload.expected),
			Request:  fmt.Sprintf("POST %s/comms\nbody=%s", ctx.Target, url.QueryEscape(payload.input)),
			Response: fmt.Sprintf("GET /comms: rendered=%v, echoed-literally=%v", rendered, echoed),
			Note:     fmt.Sprintf("If rendered=true, the template engine evaluated user input. If echoed-literally=true, input was passed as a variable (safe)."),
		})
	}

	return &scanner.Finding{
		Status:             scanner.StatusNeedsReview,
		Evidence:           evidence,
		ConfirmationPrompt: "Did any of the template payloads above render as 49 in the response (rather than appearing literally as {{7*7}})? If yes, SSTI is confirmed.",
	}, nil
}
