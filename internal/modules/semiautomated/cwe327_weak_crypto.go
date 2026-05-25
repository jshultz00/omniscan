package semiautomated

import (
	"encoding/base64"
	"fmt"
	"io"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&weakCryptoModule{}) }

type weakCryptoModule struct{}

func (m *weakCryptoModule) ID() string                { return "CWE-327" }
func (m *weakCryptoModule) Name() string              { return "Use of a Broken or Risky Cryptographic Algorithm" }
func (m *weakCryptoModule) OWASP() string             { return "A02 Cryptographic Failures" }
func (m *weakCryptoModule) Tier() scanner.Tier        { return scanner.TierSemiAutomated }
func (m *weakCryptoModule) Severity() scanner.Severity { return scanner.SeverityHigh }
func (m *weakCryptoModule) Description() string {
	return "Using deprecated or weak cryptographic algorithms (MD5, SHA-1, HS256 with short secrets, custom MACs) provides false assurance. MD5 and SHA-1 are collision-prone; short HMAC secrets are brute-forceable; custom MAC implementations frequently contain subtle vulnerabilities."
}
func (m *weakCryptoModule) Exploitation() string {
	return "Inspect JWT headers for deprecated algorithms (HS256 with detectable weak secrets). Probe custom MAC endpoints by systematically guessing the secret. MD5-based signatures can be forged via collision or rainbow tables. Weak crypto allows attackers to forge authentication tokens."
}
func (m *weakCryptoModule) Remediation() string {
	return "Use HMAC-SHA256 or stronger with secrets of at least 256 bits. For JWTs, prefer RS256 (asymmetric) so the verification key is public and the signing key is never shared. Eliminate all custom cryptographic constructs and use well-audited libraries. Avoid MD5 and SHA-1 for any security-sensitive purpose."
}

func (m *weakCryptoModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	var evidence []scanner.Evidence

	// Probe 1: GET /shuttle — inspect JWT alg field
	resp, err := ctx.Client.Get(ctx.Target + "/shuttle")
	if err == nil {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
		resp.Body.Close()
		bodyStr := string(body)

		// Look for JWT in the page (base64 pattern)
		var jwtAlg string
		for _, part := range strings.Fields(bodyStr) {
			if len(part) > 20 && strings.Contains(part, ".") {
				segments := strings.Split(strings.TrimRight(part, "\"'><,;"), ".")
				if len(segments) == 3 {
					headerBytes, err := base64.RawURLEncoding.DecodeString(segments[0])
					if err == nil {
						header := string(headerBytes)
						if strings.Contains(header, "alg") {
							jwtAlg = header
							break
						}
					}
				}
			}
		}

		evidence = append(evidence, scanner.Evidence{
			Label:    "GET /shuttle — JWT algorithm inspection",
			Request:  "GET " + ctx.Target + "/shuttle",
			Response: fmt.Sprintf("HTTP %d — %d bytes\n\nJWT header found: %s", resp.StatusCode, len(body), jwtAlg),
			Note:     "HS256 with a guessable or short secret is considered weak. RS256 with proper key management is preferred.",
		})
	}

	// Probe 2: GET /bridge/comms-beacon — inspect custom MAC
	resp2, err := ctx.Client.Get(ctx.Target + "/bridge/comms-beacon")
	if err == nil {
		body2, _ := io.ReadAll(io.LimitReader(resp2.Body, 32*1024))
		resp2.Body.Close()
		bodyStr2 := string(body2)

		evidence = append(evidence, scanner.Evidence{
			Label:    "GET /bridge/comms-beacon — custom MAC inspection",
			Request:  "GET " + ctx.Target + "/bridge/comms-beacon",
			Response: fmt.Sprintf("HTTP %d — %d bytes\n\n%s", resp2.StatusCode, len(body2), truncate(bodyStr2, 1000)),
			Note:     "The comms-beacon uses a custom MAC with a short secret. Custom cryptographic implementations are frequently vulnerable to brute-force and timing attacks.",
		})
	}

	return &scanner.Finding{
		Status:             scanner.StatusNeedsReview,
		Evidence:           evidence,
		ConfirmationPrompt: "Is the cryptographic algorithm used (JWT alg field, custom MAC) considered insecure for this use case? HS256 with a short/guessable secret or any custom MAC is a finding.",
	}, nil
}
