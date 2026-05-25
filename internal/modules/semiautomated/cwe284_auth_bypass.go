package semiautomated

import (
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&authBypassModule{}) }

type authBypassModule struct{}

func (m *authBypassModule) ID() string                { return "CWE-284" }
func (m *authBypassModule) Name() string              { return "Improper Access Control (Forced Browsing)" }
func (m *authBypassModule) OWASP() string             { return "A01 Broken Access Control" }
func (m *authBypassModule) Tier() scanner.Tier        { return scanner.TierSemiAutomated }
func (m *authBypassModule) Severity() scanner.Severity { return scanner.SeverityHigh }
func (m *authBypassModule) Description() string {
	return "Forced browsing (directory traversal of URL space) allows an unauthenticated attacker to directly access pages, functions, or APIs that should be gated behind authentication or authorization checks. The attacker enumerates URL patterns rather than exploiting a code vulnerability."
}
func (m *authBypassModule) Exploitation() string {
	return "Using a link-following spider, discover all application routes. Test each route with an unauthenticated client. Routes that return 200 with meaningful content rather than a login redirect are accessible without authentication. Admin-tier routes accessible this way represent privilege escalation."
}
func (m *authBypassModule) Remediation() string {
	return "Audit every route in the application and classify it as public, authenticated, or admin-only. Apply authentication middleware globally, then explicitly exempt public routes. Never rely on 'security through obscurity' — assume all URLs are discoverable."
}

func (m *authBypassModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	noAuthClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var accessibleRoutes []scanner.Evidence

	for _, route := range ctx.Routes {
		if !strings.HasPrefix(route, ctx.Target) {
			continue
		}
		path := strings.TrimPrefix(route, ctx.Target)
		if path == "" || path == "/" {
			continue
		}

		resp, err := noAuthClient.Get(route)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024))
		resp.Body.Close()

		if resp.StatusCode == 200 {
			bodyLower := strings.ToLower(string(body))
			if strings.Contains(bodyLower, "login") || strings.Contains(bodyLower, "sign in") {
				continue
			}
			accessibleRoutes = append(accessibleRoutes, scanner.Evidence{
				Label:    fmt.Sprintf("Unauthenticated access: %s → HTTP 200", path),
				Request:  fmt.Sprintf("GET %s (no session cookie)", route),
				Response: fmt.Sprintf("HTTP %d — %d bytes", resp.StatusCode, len(body)),
			})
		}
	}

	if len(accessibleRoutes) == 0 {
		return &scanner.Finding{
			Status: scanner.StatusNotDetected,
			Evidence: []scanner.Evidence{{Note: fmt.Sprintf("Tested %d discovered routes; all require authentication or return non-200.", len(ctx.Routes))}},
		}, nil
	}

	return &scanner.Finding{
		Status:             scanner.StatusNeedsReview,
		Evidence:           accessibleRoutes,
		ConfirmationPrompt: fmt.Sprintf("%d routes return HTTP 200 without authentication. Confirm which routes above should require a login but do not.", len(accessibleRoutes)),
	}, nil
}
