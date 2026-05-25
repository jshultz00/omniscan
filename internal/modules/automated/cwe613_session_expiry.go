package automated

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&sessionExpiryModule{}) }

type sessionExpiryModule struct{}

func (m *sessionExpiryModule) ID() string                { return "CWE-613" }
func (m *sessionExpiryModule) Name() string              { return "Insufficient Session Expiration" }
func (m *sessionExpiryModule) OWASP() string             { return "A07 Identification and Authentication Failures" }
func (m *sessionExpiryModule) Tier() scanner.Tier        { return scanner.TierAutomated }
func (m *sessionExpiryModule) Severity() scanner.Severity { return scanner.SeverityMedium }
func (m *sessionExpiryModule) Description() string {
	return "When a session token remains valid after logout, an attacker who obtained it (via XSS, traffic interception, or log access) can continue to use it long after the legitimate user believes they have ended their session."
}
func (m *sessionExpiryModule) Exploitation() string {
	return "Capture a session token while it is active. Trigger logout. Replay the captured token in a request to a protected endpoint. If the server still honors the token and returns a 200, the session was not properly invalidated on the server side."
}
func (m *sessionExpiryModule) Remediation() string {
	return "Invalidate session tokens server-side on logout. Maintain a server-side session store and delete the session record on logout. Do not rely solely on client-side cookie deletion — the server must reject any token after logout regardless of whether the cookie is still present."
}

func (m *sessionExpiryModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	if ctx.Username == "" || ctx.Password == "" {
		return &scanner.Finding{
			Status:   scanner.StatusNotDetected,
			Evidence: []scanner.Evidence{{Note: "Credentials required. Supply --username and --password."}},
		}, nil
	}

	// Step 1: Log in with a fresh client to get a clean session
	jar, _ := cookiejar.New(nil)
	freshClient := &http.Client{
		Jar: jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	_, err := freshClient.PostForm(ctx.Target+"/login", url.Values{
		"username": {ctx.Username},
		"password": {ctx.Password},
	})
	if err != nil {
		return &scanner.Finding{Status: scanner.StatusNotDetected, Evidence: []scanner.Evidence{{Note: "Login failed: " + err.Error()}}}, nil
	}

	// Capture the session cookie value
	targetURL, _ := url.Parse(ctx.Target)
	sessionCookieValue := ""
	var sessionCookieName string
	for _, c := range jar.Cookies(targetURL) {
		if strings.Contains(strings.ToLower(c.Name), "session") {
			sessionCookieValue = c.Value
			sessionCookieName = c.Name
			break
		}
	}
	if sessionCookieValue == "" {
		return &scanner.Finding{Status: scanner.StatusNotDetected, Evidence: []scanner.Evidence{{Note: "No session cookie found after login."}}}, nil
	}

	// Step 2: Logout
	freshClient.Post(ctx.Target+"/logout", "application/x-www-form-urlencoded", strings.NewReader(""))

	// Step 3: Replay the old token using a bare client (no jar)
	noJarClient := &http.Client{}
	req, _ := http.NewRequest("GET", ctx.Target+"/manifest", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionCookieValue})
	resp, err := noJarClient.Do(req)
	if err != nil {
		return &scanner.Finding{Status: scanner.StatusNotDetected, Evidence: []scanner.Evidence{{Note: "Replay request failed: " + err.Error()}}}, nil
	}
	resp.Body.Close()

	isRedirect := resp.StatusCode == 302 || resp.StatusCode == 301
	loc := resp.Header.Get("Location")
	redirectsToLogin := isRedirect && strings.Contains(loc, "/login")

	if redirectsToLogin || resp.StatusCode == 401 || resp.StatusCode == 403 {
		return &scanner.Finding{
			Status: scanner.StatusNotDetected,
			Evidence: []scanner.Evidence{{
				Note: fmt.Sprintf("Session token invalidated after logout. Replay returned HTTP %d.", resp.StatusCode),
			}},
		}, nil
	}

	return &scanner.Finding{
		Status: scanner.StatusVulnerable,
		Evidence: []scanner.Evidence{{
			Label:    "Session token still valid after logout",
			Request:  fmt.Sprintf("GET %s/manifest\nCookie: %s=%s (post-logout replay)", ctx.Target, sessionCookieName, maskToken(sessionCookieValue)),
			Response: fmt.Sprintf("HTTP %d — token was not invalidated server-side", resp.StatusCode),
			Note:     "The session token remained valid after logout. An attacker who captured it before logout can continue using the account.",
		}},
	}, nil
}
