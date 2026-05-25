package automated

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&cookieCleartextModule{}) }

type cookieCleartextModule struct{}

func (m *cookieCleartextModule) ID() string                { return "CWE-315" }
func (m *cookieCleartextModule) Name() string              { return "Cleartext Storage of Sensitive Information in a Cookie" }
func (m *cookieCleartextModule) OWASP() string             { return "A02 Cryptographic Failures" }
func (m *cookieCleartextModule) Tier() scanner.Tier        { return scanner.TierAutomated }
func (m *cookieCleartextModule) Severity() scanner.Severity { return scanner.SeverityMedium }
func (m *cookieCleartextModule) Description() string {
	return "Cookies containing sensitive data (usernames, roles, email addresses, authentication tokens) stored in cleartext or only base64-encoded provide no confidentiality guarantee. Base64 is an encoding, not encryption — anyone who obtains the cookie value can decode it instantly."
}
func (m *cookieCleartextModule) Exploitation() string {
	return "An attacker who intercepts network traffic or reads a victim's cookie (via XSS or physical access) decodes the base64 value and obtains plaintext credentials or role information. They can forge a new cookie with an elevated role or impersonate any user whose credentials appear in the cookie."
}
func (m *cookieCleartextModule) Remediation() string {
	return "Never store sensitive data in cookies. Use opaque, random session identifiers that reference server-side state. If client-side tokens are required, use signed and encrypted JWT (JWE) or a MAC-protected format. Always set HttpOnly, Secure, and SameSite=Strict on session cookies."
}

func (m *cookieCleartextModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	var evidence []scanner.Evidence
	vulnerable := false

	// Try to trigger remember-me cookie by logging in
	if ctx.Username != "" && ctx.Password != "" {
		loginURL := ctx.Target + "/login"
		resp, err := ctx.Client.PostForm(loginURL, url.Values{
			"username":  {ctx.Username},
			"password":  {ctx.Password},
			"remember":  {"on"},
		})
		if err == nil {
			resp.Body.Close()
			// Check for oe_remember cookie
			targetURL, _ := url.Parse(ctx.Target)
			for _, c := range ctx.Client.Jar.Cookies(targetURL) {
				if strings.Contains(strings.ToLower(c.Name), "remember") {
					decoded, err := base64.StdEncoding.DecodeString(c.Value)
					if err != nil {
						// try RawStdEncoding
						decoded, err = base64.RawStdEncoding.DecodeString(c.Value)
					}
					decodedStr := string(decoded)
					if err == nil && strings.Contains(decodedStr, ":") {
						vulnerable = true
						evidence = append(evidence, scanner.Evidence{
							Label:    fmt.Sprintf("Cookie %s contains base64-encoded plaintext", c.Name),
							Request:  "POST " + loginURL,
							Response: fmt.Sprintf("Set-Cookie: %s=%s", c.Name, c.Value),
							Note:     fmt.Sprintf("Decoded value: %q — contains username:station_key in plaintext", decodedStr),
						})
					}
					// Check missing flags
					var flagIssues []string
					if !c.HttpOnly {
						flagIssues = append(flagIssues, "HttpOnly missing")
					}
					if !c.Secure {
						flagIssues = append(flagIssues, "Secure missing")
					}
					if len(flagIssues) > 0 {
						evidence = append(evidence, scanner.Evidence{
							Label: fmt.Sprintf("Cookie %s missing security flags: %s", c.Name, strings.Join(flagIssues, ", ")),
							Note:  "Missing HttpOnly allows XSS cookie theft; missing Secure allows transmission over HTTP.",
						})
					}
				}
			}
		}
	}

	// Also check GET /remember-me to confirm info disclosure
	resp2, err := ctx.Client.Get(ctx.Target + "/remember-me")
	if err == nil {
		body, _ := io.ReadAll(io.LimitReader(resp2.Body, 16*1024))
		resp2.Body.Close()
		bodyStr := strings.ToLower(string(body))
		if strings.Contains(bodyStr, "station key") || strings.Contains(bodyStr, "decoded") || strings.Contains(bodyStr, "remember") {
			vulnerable = true
			evidence = append(evidence, scanner.Evidence{
				Label:    "GET /remember-me discloses decoded cookie contents",
				Request:  "GET " + ctx.Target + "/remember-me",
				Response: fmt.Sprintf("HTTP %d — %d bytes\n\n%s", resp2.StatusCode, len(body), truncate(string(body), 800)),
				Note:     "The /remember-me endpoint reveals the decoded username and station key from the cookie.",
			})
		}
	}

	status := scanner.StatusNotDetected
	if vulnerable {
		status = scanner.StatusVulnerable
	}
	return &scanner.Finding{Status: status, Evidence: evidence}, nil
}
