package automated

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&defaultCredsModule{}) }

type defaultCredsModule struct{}

func (m *defaultCredsModule) ID() string                { return "CWE-1392" }
func (m *defaultCredsModule) Name() string              { return "Use of Default Credentials" }
func (m *defaultCredsModule) OWASP() string             { return "A07 Identification and Authentication Failures" }
func (m *defaultCredsModule) Tier() scanner.Tier        { return scanner.TierAutomated }
func (m *defaultCredsModule) Severity() scanner.Severity { return scanner.SeverityCritical }
func (m *defaultCredsModule) Description() string {
	return "Applications shipped with factory-default or well-known credentials (admin/admin, admin/password, root/root) allow any attacker who knows the default to authenticate without any prior reconnaissance."
}
func (m *defaultCredsModule) Exploitation() string {
	return "An attacker tries a short list of well-known credential pairs against the login endpoint. If any succeed, they gain access to the application — often with administrative privileges — without exploiting any code vulnerability."
}
func (m *defaultCredsModule) Remediation() string {
	return "Remove all default accounts before deployment. Force credential change on first login. Ensure the deployment process generates unique credentials per installation. Add default-credential pairs to your automated test suite to catch regressions."
}

var defaultCredPairs = []struct{ user, pass string }{
	{"command", "stationcommand"}, // OE-specific seeded admin
	{"admin", "admin"},
	{"admin", "password"},
	{"admin", "password123"},
	{"root", "root"},
	{"root", "toor"},
	{"root", "password"},
	{"guest", "guest"},
	{"test", "test"},
	{"administrator", "administrator"},
}

func (m *defaultCredsModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	var evidence []scanner.Evidence
	vulnerable := false

	loginURL := ctx.Target + "/login"

	for _, pair := range defaultCredPairs {
		jar, _ := cookiejar.New(nil)
		client := &http.Client{
			Jar: jar,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		resp, err := client.PostForm(loginURL, url.Values{
			"username": {pair.user},
			"password": {pair.pass},
		})
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
		resp.Body.Close()

		// Success indicators: redirect away from /login, or success keywords in body
		isRedirect := resp.StatusCode == 302 || resp.StatusCode == 301
		loc := resp.Header.Get("Location")
		bodyStr := strings.ToLower(string(body))
		bodySuccess := strings.Contains(bodyStr, "logout") || strings.Contains(bodyStr, "dashboard") || strings.Contains(bodyStr, "welcome")

		if (isRedirect && !strings.Contains(loc, "/login")) || bodySuccess {
			vulnerable = true
			evidence = append(evidence, scanner.Evidence{
				Label:    fmt.Sprintf("Default credentials accepted: %s / %s", pair.user, pair.pass),
				Request:  fmt.Sprintf("POST %s\nusername=%s&password=%s", loginURL, pair.user, pair.pass),
				Response: fmt.Sprintf("HTTP %d Location: %s", resp.StatusCode, loc),
				Note:     "Authentication succeeded with a well-known default credential pair.",
			})
		}
	}

	status := scanner.StatusNotDetected
	if vulnerable {
		status = scanner.StatusVulnerable
	}
	return &scanner.Finding{Status: status, Evidence: evidence}, nil
}
