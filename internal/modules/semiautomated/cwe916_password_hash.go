package semiautomated

import (
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&passwordHashModule{}) }

type passwordHashModule struct{}

func (m *passwordHashModule) ID() string                { return "CWE-916" }
func (m *passwordHashModule) Name() string              { return "Use of Password Hash With Insufficient Computational Effort" }
func (m *passwordHashModule) OWASP() string             { return "A02 Cryptographic Failures" }
func (m *passwordHashModule) Tier() scanner.Tier        { return scanner.TierSemiAutomated }
func (m *passwordHashModule) Severity() scanner.Severity { return scanner.SeverityHigh }
func (m *passwordHashModule) Description() string {
	return "Storing passwords with fast, non-adaptive hash functions (MD5, SHA-1, unsalted SHA-256) allows an attacker who obtains the password database to crack hashes offline using GPU acceleration in minutes to hours. Modern adaptive algorithms (bcrypt, argon2id, scrypt) are designed to be computationally expensive and resist cracking."
}
func (m *passwordHashModule) Exploitation() string {
	return "Obtain the password hash database via SQL injection or database access. Load the hashes into a GPU cracker (Hashcat, John the Ripper). MD5 hashes can be cracked at billions of hashes per second; bcrypt at tens per second. Most common passwords are recovered within minutes from MD5 dumps."
}
func (m *passwordHashModule) Remediation() string {
	return "Use bcrypt (cost ≥ 12), argon2id, or scrypt for all password hashing. Never use MD5, SHA-1, or unsalted SHA-256. Migrate existing unsalted hashes at the next login opportunity by re-hashing the cleartext password with the new algorithm."
}

var md5Re = regexp.MustCompile(`[0-9a-f]{32}`)

func (m *passwordHashModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	resp, err := ctx.Client.Get(ctx.Target + "/archive")
	if err != nil {
		return &scanner.Finding{Status: scanner.StatusNotDetected, Evidence: []scanner.Evidence{{Note: "GET /archive failed: " + err.Error()}}}, nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	resp.Body.Close()
	bodyStr := string(body)

	hashes := md5Re.FindAllString(bodyStr, -1)
	unique := make(map[string]bool)
	for _, h := range hashes {
		unique[h] = true
	}

	var hashList []string
	for h := range unique {
		hashList = append(hashList, h)
	}

	hasArchiveContent := strings.Contains(strings.ToLower(bodyStr), "archive") ||
		strings.Contains(strings.ToLower(bodyStr), "legacy") ||
		len(hashList) > 0

	note := fmt.Sprintf("Found %d potential MD5 hash(es) on /archive page:\n%s\n\nMD5 hashes are 32-char lowercase hex strings. These appear to be unsalted password hashes from the legacy crew archive.", len(hashList), strings.Join(hashList, "\n"))

	return &scanner.Finding{
		Status: scanner.StatusNeedsReview,
		Evidence: []scanner.Evidence{{
			Label:    fmt.Sprintf("GET /archive — %d potential MD5 hashes detected", len(hashList)),
			Request:  "GET " + ctx.Target + "/archive",
			Response: fmt.Sprintf("HTTP %d — %d bytes\n\n%s", resp.StatusCode, len(body), truncate(bodyStr, 1500)),
			Note:     note,
		}},
		ConfirmationPrompt: fmt.Sprintf("Are the hash values shown above (count: %d, page has archive content: %v) unsalted MD5 hashes rather than bcrypt ($2a$) or argon2 ($argon2id$)? Confirm if the hash format is 32 lowercase hex characters with no salt prefix.", len(hashList), hasArchiveContent),
	}, nil
}
