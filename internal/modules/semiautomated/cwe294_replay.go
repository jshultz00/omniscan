package semiautomated

import (
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&replayModule{}) }

type replayModule struct{}

func (m *replayModule) ID() string                { return "CWE-294" }
func (m *replayModule) Name() string              { return "Authentication Bypass by Capture-and-Replay" }
func (m *replayModule) OWASP() string             { return "A07 Identification and Authentication Failures" }
func (m *replayModule) Tier() scanner.Tier        { return scanner.TierSemiAutomated }
func (m *replayModule) Severity() scanner.Severity { return scanner.SeverityHigh }
func (m *replayModule) Description() string {
	return "Single-use tokens (password reset tokens, voucher codes, one-time action confirmations) that are not invalidated after first use allow an attacker who captures the token to replay it indefinitely, re-triggering the same privileged action multiple times."
}
func (m *replayModule) Exploitation() string {
	return "Request a password reset token. Use it once to reset the password. Immediately replay the same token a second time. If the server accepts the replay (responds with success rather than 'token already used' or 'token expired'), the token was not invalidated on first use."
}
func (m *replayModule) Remediation() string {
	return "Mark single-use tokens as consumed immediately upon first successful use. Reject any subsequent request that presents an already-consumed token. Apply the same principle to voucher codes, CSRF tokens, and any one-time action confirmation mechanism."
}

var resetTokenRe = regexp.MustCompile(`[?&]token=([a-zA-Z0-9_\-]+)`)

func (m *replayModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	// Step 1: Request a password reset for a known user
	username := "command"
	if ctx.Username != "" {
		username = ctx.Username
	}

	resp, err := ctx.Client.PostForm(ctx.Target+"/reset", url.Values{"username": {username}})
	if err != nil {
		return &scanner.Finding{Status: scanner.StatusNotDetected, Evidence: []scanner.Evidence{{Note: "POST /reset failed: " + err.Error()}}}, nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	resp.Body.Close()
	bodyStr := string(body)

	// Try to extract token from response body or redirect
	var token string
	matches := resetTokenRe.FindStringSubmatch(bodyStr)
	if len(matches) > 1 {
		token = matches[1]
	}
	// Also check for token in plain text
	if token == "" {
		for _, line := range strings.Split(bodyStr, "\n") {
			if strings.Contains(line, "token") && len(line) > 8 {
				parts := strings.Fields(line)
				for _, p := range parts {
					if len(p) > 16 && !strings.ContainsAny(p, "<>\"'&") {
						token = p
						break
					}
				}
			}
		}
	}

	evidenceStep1 := scanner.Evidence{
		Label:    "POST /reset — request password reset token",
		Request:  fmt.Sprintf("POST %s/reset\nusername=%s", ctx.Target, username),
		Response: fmt.Sprintf("HTTP %d — %d bytes\n\n%s", resp.StatusCode, len(body), truncate(bodyStr, 800)),
		Note:     fmt.Sprintf("Token extracted from response: %q", token),
	}

	if token == "" {
		return &scanner.Finding{
			Status: scanner.StatusNeedsReview,
			Evidence: []scanner.Evidence{
				evidenceStep1,
				{Note: "Could not auto-extract reset token from response. Inspect the response above for the token value, then manually replay it via POST /reset/confirm?token=<value>."},
			},
			ConfirmationPrompt: "Could not auto-extract token. Did you find a reset token in the response? Was replay accepted on a second submission?",
		}, nil
	}

	// Step 2: Use the token once
	resp2, err := ctx.Client.PostForm(ctx.Target+"/reset/confirm", url.Values{
		"token":    {token},
		"password": {"OmniScan!Reset2025"},
	})
	var body2 string
	if err == nil {
		b, _ := io.ReadAll(io.LimitReader(resp2.Body, 16*1024))
		resp2.Body.Close()
		body2 = string(b)
	}

	// Step 3: Replay the same token
	resp3, err := ctx.Client.PostForm(ctx.Target+"/reset/confirm", url.Values{
		"token":    {token},
		"password": {"OmniScan!Replay2025"},
	})
	var body3 string
	var status3 int
	if err == nil {
		b, _ := io.ReadAll(io.LimitReader(resp3.Body, 16*1024))
		resp3.Body.Close()
		body3 = string(b)
		status3 = resp3.StatusCode
	}

	replayAccepted := status3 == 200 || status3 == 302
	if strings.Contains(strings.ToLower(body3), "invalid") ||
		strings.Contains(strings.ToLower(body3), "expired") ||
		strings.Contains(strings.ToLower(body3), "already used") ||
		strings.Contains(strings.ToLower(body3), "not found") {
		replayAccepted = false
	}

	return &scanner.Finding{
		Status: scanner.StatusNeedsReview,
		Evidence: []scanner.Evidence{
			evidenceStep1,
			{
				Label:    "First use of reset token",
				Request:  fmt.Sprintf("POST %s/reset/confirm\ntoken=%s&password=OmniScan!Reset2025", ctx.Target, token),
				Response: fmt.Sprintf("HTTP %d\n\n%s", resp2.StatusCode, truncate(body2, 400)),
			},
			{
				Label:    "Replay of same token (second use)",
				Request:  fmt.Sprintf("POST %s/reset/confirm\ntoken=%s&password=OmniScan!Replay2025", ctx.Target, token),
				Response: fmt.Sprintf("HTTP %d\n\n%s", status3, truncate(body3, 400)),
				Note:     fmt.Sprintf("Replay auto-detected as accepted: %v", replayAccepted),
			},
		},
		ConfirmationPrompt: fmt.Sprintf("Was the reset token accepted a second time (auto-indicator: %v)? Look for success response vs. 'already used'/'expired' error.", replayAccepted),
	}, nil
}
