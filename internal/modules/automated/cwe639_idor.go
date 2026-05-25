package automated

import (
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&idorModule{}) }

type idorModule struct{}

func (m *idorModule) ID() string                { return "CWE-639" }
func (m *idorModule) Name() string              { return "Authorization Bypass Through User-Controlled Key (IDOR)" }
func (m *idorModule) OWASP() string             { return "A01 Broken Access Control" }
func (m *idorModule) Tier() scanner.Tier        { return scanner.TierAutomated }
func (m *idorModule) Severity() scanner.Severity { return scanner.SeverityHigh }
func (m *idorModule) Description() string {
	return "Insecure Direct Object Reference occurs when an application uses a user-controllable identifier (ID, slug, filename) to access a resource without verifying that the requesting user owns or has permission to access it."
}
func (m *idorModule) Exploitation() string {
	return "An attacker authenticates as user A and requests /manifest/1, /manifest/2, etc. If the server returns records owned by other users without checking ownership, the attacker can enumerate and exfiltrate other users' private data by iterating through IDs."
}
func (m *idorModule) Remediation() string {
	return "Enforce ownership checks on every resource request: verify that the authenticated user's ID matches the resource owner before returning data. Use indirect references (random UUIDs instead of sequential integers) as a defense-in-depth measure, but do not rely on obscurity alone."
}

func (m *idorModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	if ctx.Username == "" || ctx.Password == "" {
		return &scanner.Finding{
			Status:   scanner.StatusNotDetected,
			Evidence: []scanner.Evidence{{Note: "Credentials required for IDOR check. Supply --username and --password."}},
		}, nil
	}

	// Register a second account to create resources owned by a different user
	user2 := fmt.Sprintf("omniscan-idor-%d", rand.Intn(999999))
	pass2 := "Omniscan!2025"

	jar2, _ := cookiejar.New(nil)
	client2 := &http.Client{
		Jar: jar2,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 { return http.ErrUseLastResponse }
			return nil
		},
	}
	client2.PostForm(ctx.Target+"/register", url.Values{"username": {user2}, "password": {pass2}})

	// User 2: add to cart and checkout to generate a manifest
	client2.PostForm(ctx.Target+"/cart", url.Values{"product_id": {"1"}})
	resp, err := client2.PostForm(ctx.Target+"/cart/checkout", url.Values{})
	var manifestID string
	if err == nil {
		loc := resp.Header.Get("Location")
		if strings.Contains(loc, "/manifest/") {
			parts := strings.Split(strings.TrimRight(loc, "/"), "/")
			manifestID = parts[len(parts)-1]
		}
		resp.Body.Close()
	}

	var evidence []scanner.Evidence
	vulnerable := false

	// Try accessing manifests 1–5 as user 1 (our main authenticated user)
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("%d", i)
		reqURL := fmt.Sprintf("%s/manifest/%s", ctx.Target, id)
		req, _ := http.NewRequest("GET", reqURL, nil)

		// Use main client's jar (authenticated as ctx.Username)
		targetURL, _ := url.Parse(ctx.Target)
		for _, c := range ctx.Client.Jar.Cookies(targetURL) {
			req.AddCookie(c)
		}
		noRedirect := &http.Client{}
		resp2, err := noRedirect.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp2.Body, 16*1024))
		resp2.Body.Close()

		bodyStr := string(body)
		// If we got a non-redirect 200 with actual manifest content for another user's ID
		if resp2.StatusCode == 200 && (strings.Contains(bodyStr, "manifest") || strings.Contains(bodyStr, "items") || strings.Contains(bodyStr, "order")) {
			vulnerable = true
			note := "User 1 can view manifest ID " + id
			if manifestID == id {
				note += " (created by user 2 — confirmed cross-user access)"
			}
			evidence = append(evidence, scanner.Evidence{
				Label:    fmt.Sprintf("IDOR: GET /manifest/%s accessible without ownership check", id),
				Request:  fmt.Sprintf("GET %s (authenticated as %s)", reqURL, ctx.Username),
				Response: fmt.Sprintf("HTTP %d — %d bytes\n\n%s", resp2.StatusCode, len(body), truncate(bodyStr, 600)),
				Note:     note,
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
