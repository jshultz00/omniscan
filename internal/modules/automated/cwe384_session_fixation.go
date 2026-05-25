package automated

import (
	"fmt"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&sessionFixationModule{}) }

type sessionFixationModule struct{}

func (m *sessionFixationModule) ID() string                { return "CWE-384" }
func (m *sessionFixationModule) Name() string              { return "Session Fixation" }
func (m *sessionFixationModule) OWASP() string             { return "A07 Identification and Authentication Failures" }
func (m *sessionFixationModule) Tier() scanner.Tier        { return scanner.TierAutomated }
func (m *sessionFixationModule) Severity() scanner.Severity { return scanner.SeverityHigh }
func (m *sessionFixationModule) Description() string {
	return "Session fixation occurs when the application does not rotate the session identifier upon successful authentication. An attacker can obtain a pre-login session token, trick a victim into authenticating with it, and then use the same token to hijack the now-authenticated session."
}
func (m *sessionFixationModule) Exploitation() string {
	return "The attacker visits the login page and captures the session cookie the server issues before authentication. They share a link containing this session ID with the victim. The victim logs in, which authenticates the attacker's known session token without rotating it. The attacker then uses the unchanged token to access the victim's account."
}
func (m *sessionFixationModule) Remediation() string {
	return "Invalidate the existing session and issue a fresh session identifier immediately after every successful authentication event. Also rotate sessions on privilege escalation (e.g., when a user is granted admin rights)."
}

func (m *sessionFixationModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	if ctx.PreLoginCookie == "" || ctx.AuthCookie == "" {
		return &scanner.Finding{
			Status: scanner.StatusNotDetected,
			Evidence: []scanner.Evidence{{
				Note: "Cannot check session fixation without credentials. Supply --username and --password.",
			}},
		}, nil
	}

	if ctx.PreLoginCookie == ctx.AuthCookie {
		return &scanner.Finding{
			Status: scanner.StatusVulnerable,
			Evidence: []scanner.Evidence{{
				Label: "Session token not rotated on login",
				Note: fmt.Sprintf(
					"Pre-login session token: %s\nPost-login session token: %s\n\nTokens are identical — the server did not issue a new session ID after authentication.",
					maskToken(ctx.PreLoginCookie),
					maskToken(ctx.AuthCookie),
				),
			}},
		}, nil
	}

	return &scanner.Finding{
		Status: scanner.StatusNotDetected,
		Evidence: []scanner.Evidence{{
			Note: fmt.Sprintf(
				"Session token rotated correctly on login.\nPre-login:  %s\nPost-login: %s",
				maskToken(ctx.PreLoginCookie),
				maskToken(ctx.AuthCookie),
			),
		}},
	}, nil
}

func maskToken(t string) string {
	if len(t) <= 8 {
		return t
	}
	return t[:4] + "..." + t[len(t)-4:]
}
