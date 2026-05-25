package semiautomated

import (
	"fmt"
	"io"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&weakCryptoStorageModule{}) }

type weakCryptoStorageModule struct{}

func (m *weakCryptoStorageModule) ID() string                { return "CWE-311" }
func (m *weakCryptoStorageModule) Name() string              { return "Missing Encryption of Sensitive Data / Weak Password Hash Storage" }
func (m *weakCryptoStorageModule) OWASP() string             { return "A02 Cryptographic Failures" }
func (m *weakCryptoStorageModule) Tier() scanner.Tier        { return scanner.TierSemiAutomated }
func (m *weakCryptoStorageModule) Severity() scanner.Severity { return scanner.SeverityHigh }
func (m *weakCryptoStorageModule) Description() string {
	return "Storing passwords with no encryption (plaintext) or with weak/fast hashing (MD5, SHA-1 without salt) means a single database breach exposes all user credentials. Modern adaptive algorithms (bcrypt, argon2id) are designed to be slow enough to resist offline cracking."
}
func (m *weakCryptoStorageModule) Exploitation() string {
	return "Obtain the password database via SQL injection. Load the hashes into Hashcat. MD5 hashes crack at billions per second on modern GPUs — common passwords are recovered in seconds. Bcrypt at cost 12 cracks at roughly 10-100 hashes/second, making it infeasible for long random passwords."
}
func (m *weakCryptoStorageModule) Remediation() string {
	return "Migrate all password hashes to bcrypt (cost ≥ 12) or argon2id. Never store plaintext passwords. For the transition, re-hash on next login when you can verify the cleartext. Immediately invalidate any sessions linked to accounts with plaintext or MD5 passwords after migrating."
}

func (m *weakCryptoStorageModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	resp, err := ctx.Client.Get(ctx.Target + "/archive")
	if err != nil {
		return &scanner.Finding{Status: scanner.StatusNotDetected, Evidence: []scanner.Evidence{{Note: "GET /archive failed: " + err.Error()}}}, nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	resp.Body.Close()
	bodyStr := string(body)
	bodyLower := strings.ToLower(bodyStr)

	hasMD5 := md5Re.FindString(bodyStr) != ""
	hasPlaintext := strings.Contains(bodyLower, "plaintext") || strings.Contains(bodyLower, "plain text")
	hasBcrypt := strings.Contains(bodyStr, "$2a$") || strings.Contains(bodyStr, "$2b$") || strings.Contains(bodyStr, "$argon2")

	note := fmt.Sprintf("MD5 hashes found: %v\nPlaintext references: %v\nBcrypt/argon2 found: %v\n\nFull archive response shown above.", hasMD5, hasPlaintext, hasBcrypt)

	return &scanner.Finding{
		Status: scanner.StatusNeedsReview,
		Evidence: []scanner.Evidence{{
			Label:    "GET /archive — password storage format inspection",
			Request:  "GET " + ctx.Target + "/archive",
			Response: fmt.Sprintf("HTTP %d — %d bytes\n\n%s", resp.StatusCode, len(body), truncate(bodyStr, 1500)),
			Note:     note,
		}},
		ConfirmationPrompt: fmt.Sprintf("Does the archive page reveal passwords stored as MD5 hashes (32-char hex, no $2a$ prefix) or plaintext? auto-indicators: MD5=%v, bcrypt=%v. Confirm the hash format.", hasMD5, hasBcrypt),
	}, nil
}
