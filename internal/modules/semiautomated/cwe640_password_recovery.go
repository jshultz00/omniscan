package semiautomated

import (
	"fmt"
	"io"
	"net/url"
	"strings"
	"unicode"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&passwordRecoveryModule{}) }

type passwordRecoveryModule struct{}

func (m *passwordRecoveryModule) ID() string                { return "CWE-640" }
func (m *passwordRecoveryModule) Name() string              { return "Weak Password Recovery Mechanism" }
func (m *passwordRecoveryModule) OWASP() string             { return "A07 Identification and Authentication Failures" }
func (m *passwordRecoveryModule) Tier() scanner.Tier        { return scanner.TierSemiAutomated }
func (m *passwordRecoveryModule) Severity() scanner.Severity { return scanner.SeverityMedium }
func (m *passwordRecoveryModule) Description() string {
	return "Password recovery tokens that are short, sequential, timestamp-derived, or reusable allow an attacker to bypass authentication without knowing the original password. Predictable tokens can be brute-forced; reusable tokens persist indefinitely after use."
}
func (m *passwordRecoveryModule) Exploitation() string {
	return "Request a password reset and inspect the token for low entropy (short length, numeric-only, timestamp patterns). If the token is less than 128 bits of randomness, an attacker can enumerate possible values. If the token is reusable, any observer who sees it once can use it again later."
}
func (m *passwordRecoveryModule) Remediation() string {
	return "Generate reset tokens using a cryptographically secure random number generator with at least 128 bits of entropy (e.g., 32 random hex characters). Set a short expiry (15–60 minutes). Invalidate the token immediately after first use. Rate-limit reset requests per email address."
}

func (m *passwordRecoveryModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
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

	// Try to extract token
	var token string
	matches := resetTokenRe.FindStringSubmatch(bodyStr)
	if len(matches) > 1 {
		token = matches[1]
	}

	var analysis strings.Builder
	analysis.WriteString(fmt.Sprintf("Reset token extracted: %q\n\n", token))

	if token != "" {
		// Analyze entropy
		hexChars := 0
		for _, c := range token {
			if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
				hexChars++
			}
		}
		allHex := hexChars == len(token)
		allNumeric := true
		for _, c := range token {
			if !unicode.IsDigit(c) {
				allNumeric = false
				break
			}
		}

		analysis.WriteString(fmt.Sprintf("Token length: %d characters\n", len(token)))
		analysis.WriteString(fmt.Sprintf("All hex: %v\n", allHex))
		analysis.WriteString(fmt.Sprintf("All numeric: %v\n", allNumeric))

		if len(token) < 16 {
			analysis.WriteString("⚠ Token is SHORT (< 16 chars) — likely low entropy\n")
		} else if len(token) < 32 {
			analysis.WriteString("⚠ Token is MEDIUM length (16–31 chars) — may be insufficient\n")
		} else {
			analysis.WriteString("✓ Token length appears adequate (≥ 32 chars)\n")
		}

		if allNumeric {
			analysis.WriteString("⚠ Token is NUMERIC ONLY — potentially predictable if timestamp-derived\n")
		}
	} else {
		analysis.WriteString("Could not extract token from response — inspect the response body above for the token value.")
	}

	return &scanner.Finding{
		Status: scanner.StatusNeedsReview,
		Evidence: []scanner.Evidence{{
			Label:    "Password reset token analysis",
			Request:  fmt.Sprintf("POST %s/reset\nusername=%s", ctx.Target, username),
			Response: fmt.Sprintf("HTTP %d — %d bytes\n\n%s", resp.StatusCode, len(body), truncate(bodyStr, 1000)),
			Note:     analysis.String(),
		}},
		ConfirmationPrompt: fmt.Sprintf("Is the reset token shown in the response predictable (short, numeric, sequential)? Token: %q — confirm whether entropy is insufficient for a single-use reset mechanism.", token),
	}, nil
}
