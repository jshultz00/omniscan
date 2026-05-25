package manual

import "github.com/jshultz00/omniscan/internal/scanner"

// All 11 manual modules are defined in this file.
// Each Run() returns StatusManual with a checklist Note; no HTTP requests are made.

// ── CWE-287 ──────────────────────────────────────────────────────────────────

func init() { scanner.Register(&cwe287Module{}) }

type cwe287Module struct{}

func (m *cwe287Module) ID() string                { return "CWE-287" }
func (m *cwe287Module) Name() string              { return "Improper Authentication" }
func (m *cwe287Module) OWASP() string             { return "A07 Identification and Authentication Failures" }
func (m *cwe287Module) Tier() scanner.Tier        { return scanner.TierManual }
func (m *cwe287Module) Severity() scanner.Severity { return scanner.SeverityHigh }
func (m *cwe287Module) Description() string {
	return "Improper authentication allows an attacker to bypass login requirements or impersonate other users by exploiting weaknesses in how the application verifies identity — forged session IDs, insecure cookie flags, or logic flaws in the authentication flow."
}
func (m *cwe287Module) Exploitation() string {
	return "Manually inspect cookie flags (HttpOnly, Secure, SameSite) using browser DevTools. Attempt to forge a session ID by modifying the cookie value. Verify that the server rejects the forged token with a 302 to /login rather than silently accepting it."
}
func (m *cwe287Module) Remediation() string {
	return "Use a server-side session store with cryptographically random, opaque session identifiers. Set HttpOnly, Secure, and SameSite=Strict on all session cookies. Invalidate sessions server-side on logout and after inactivity timeout."
}
func (m *cwe287Module) Run(_ *scanner.Context) (*scanner.Finding, error) {
	return &scanner.Finding{
		Status: scanner.StatusManual,
		Evidence: []scanner.Evidence{{Note: `Manual Checklist — CWE-287 Improper Authentication

Target endpoint: POST /login, GET /remember-me

Steps:
1. Log in with valid credentials.
2. Open browser DevTools → Application → Cookies.
3. Verify 'orbital_session' cookie has: HttpOnly=true, Secure=true (or false on localhost), SameSite=Lax|Strict.
4. Manually edit the session cookie value (change a character).
5. Reload a protected page (/manifest, /cart). Expect a 302 redirect to /login.
6. Check the 'oe_remember' cookie (if set via GET /remember-me): is it HttpOnly? Is it Secure?
7. Attempt to forge a session cookie by setting it to a UUID you generate yourself.

Reference: https://cwe.mitre.org/data/definitions/287.html`}},
	}, nil
}

// ── CWE-285 ──────────────────────────────────────────────────────────────────

func init() { scanner.Register(&cwe285Module{}) }

type cwe285Module struct{}

func (m *cwe285Module) ID() string                { return "CWE-285" }
func (m *cwe285Module) Name() string              { return "Improper Authorization (Business Logic)" }
func (m *cwe285Module) OWASP() string             { return "A01 Broken Access Control" }
func (m *cwe285Module) Tier() scanner.Tier        { return scanner.TierManual }
func (m *cwe285Module) Severity() scanner.Severity { return scanner.SeverityHigh }
func (m *cwe285Module) Description() string {
	return "Authorization flaws allow authenticated users to perform actions beyond their privilege level by exploiting business logic gaps rather than technical vulnerabilities — editing another user's profile, accessing admin functions through the UI, or bypassing role checks via direct API calls."
}
func (m *cwe285Module) Exploitation() string {
	return "Log in as a regular (non-admin) user. Attempt admin-only actions via direct URL navigation (/command, /bridge/*) and via direct API calls (POST /command/crew/{id}/toggle-admin). Verify that the server enforces authorization on the API layer, not only the UI."
}
func (m *cwe285Module) Remediation() string {
	return "Enforce authorization checks server-side on every handler, not only in the UI. Use middleware or decorators that verify the user's role before executing any handler logic. Test authorization with automated checks that operate at the HTTP layer, bypassing the UI."
}
func (m *cwe285Module) Run(_ *scanner.Context) (*scanner.Finding, error) {
	return &scanner.Finding{
		Status: scanner.StatusManual,
		Evidence: []scanner.Evidence{{Note: `Manual Checklist — CWE-285 Improper Authorization

Steps:
1. Log in as a regular (non-admin) crew member.
2. Navigate directly to /command — do you see the admin dashboard or a 403?
3. Navigate to /bridge/beacon-scan, /bridge/supply-drop, /bridge/cargo-import — accessible?
4. POST to /command/crew/1/toggle-admin with your non-admin session cookie.
   curl -X POST http://localhost:<port>/command/crew/1/toggle-admin -H 'Cookie: orbital_session=<your_session>'
5. Check the response: 403 Forbidden (correct) vs 200/302 success (vulnerable).
6. Verify /bridge/restricted-dossier returns 403 for a non-clearance user.

Reference: https://cwe.mitre.org/data/definitions/285.html`}},
	}, nil
}

// ── CWE-502 ──────────────────────────────────────────────────────────────────

func init() { scanner.Register(&cwe502Module{}) }

type cwe502Module struct{}

func (m *cwe502Module) ID() string                { return "CWE-502" }
func (m *cwe502Module) Name() string              { return "Deserialization of Untrusted Data" }
func (m *cwe502Module) OWASP() string             { return "A08 Software and Data Integrity Failures" }
func (m *cwe502Module) Tier() scanner.Tier        { return scanner.TierManual }
func (m *cwe502Module) Severity() scanner.Severity { return scanner.SeverityCritical }
func (m *cwe502Module) Description() string {
	return "Deserializing untrusted data without integrity verification allows an attacker to modify the serialized payload to change application state, escalate privileges, or trigger code execution gadget chains in the deserializer."
}
func (m *cwe502Module) Exploitation() string {
	return "The /bridge/cargo-preauth endpoint accepts a base64-encoded JSON token. The token contains a 'role' field with no signature. Modify the role field to 'station_command', re-encode as base64, and submit to /bridge/cargo-preauth/redeem."
}
func (m *cwe502Module) Remediation() string {
	return "Never deserialize data from untrusted sources without first verifying an HMAC or digital signature. Use signed tokens (JWT with a strong algorithm, PASETO) rather than raw base64 JSON. Treat all client-supplied serialized data as hostile."
}
func (m *cwe502Module) Run(_ *scanner.Context) (*scanner.Finding, error) {
	return &scanner.Finding{
		Status: scanner.StatusManual,
		Evidence: []scanner.Evidence{{Note: `Manual Checklist — CWE-502 Deserialization of Untrusted Data

Target endpoint: GET /bridge/cargo-preauth/token, POST /bridge/cargo-preauth/redeem

Steps:
1. GET /bridge/cargo-preauth/token — copy the base64 token from the response.
2. Decode the token: echo "<token>" | base64 -d
   Example output: {"user_id":2,"role":"crew","iat":1234567890}
3. Modify the role field: {"user_id":2,"role":"station_command","iat":1234567890}
4. Re-encode: echo -n '{"user_id":2,"role":"station_command","iat":...}' | base64
5. POST /bridge/cargo-preauth/redeem with preauth_token=<modified_base64>
6. If the server accepts the modified token and grants station_command access, VULNERABLE.

Reference: https://cwe.mitre.org/data/definitions/502.html`}},
	}, nil
}

// ── CWE-20 ───────────────────────────────────────────────────────────────────

func init() { scanner.Register(&cwe20Module{}) }

type cwe20Module struct{}

func (m *cwe20Module) ID() string                { return "CWE-20" }
func (m *cwe20Module) Name() string              { return "Improper Input Validation (Semantic)" }
func (m *cwe20Module) OWASP() string             { return "A03 Injection" }
func (m *cwe20Module) Tier() scanner.Tier        { return scanner.TierManual }
func (m *cwe20Module) Severity() scanner.Severity { return scanner.SeverityMedium }
func (m *cwe20Module) Description() string {
	return "Applications that do not validate the semantic correctness of input (not just syntax) can be tricked with boundary values, Unicode characters, null bytes, and excessively long strings that trigger unexpected behavior, data truncation, or encoding confusion."
}
func (m *cwe20Module) Exploitation() string {
	return "Submit boundary values (0, -1, 2^31-1), null bytes (\\x00), Unicode control characters, very long strings (>10,000 characters), and non-ASCII characters to every input field. Observe whether the application crashes, truncates silently, or reflects garbled output."
}
func (m *cwe20Module) Remediation() string {
	return "Define explicit allowlists for every input field (max length, permitted character set, value range). Reject inputs that fail validation with a clear error rather than silently truncating. Test all inputs with boundary conditions in unit and integration tests."
}
func (m *cwe20Module) Run(_ *scanner.Context) (*scanner.Finding, error) {
	return &scanner.Finding{
		Status: scanner.StatusManual,
		Evidence: []scanner.Evidence{{Note: `Manual Checklist — CWE-20 Improper Input Validation

Target: All form fields (username, password, author, body, callsign, badge, code, token, patch_url)

Steps:
1. Submit an empty string to required fields — does the server return a clear validation error?
2. Submit a 10,000-character string to the 'body' field of /comms — does it accept or truncate silently?
3. Submit a null byte: author="test\x00admin" — does the server process or reject?
4. Submit Unicode right-to-left override (U+202E) in a username — is it stored and displayed correctly?
5. Submit negative quantities: qty=-1 on POST /cart — does the server reject or apply a discount?
6. Submit quantity 999999 on POST /cart — does the server check against available stock?
7. Submit a non-integer value to an ID parameter: /manifest/abc — is the error generic (404) or verbose?

Reference: https://cwe.mitre.org/data/definitions/20.html`}},
	}, nil
}

// ── CWE-829 ──────────────────────────────────────────────────────────────────

func init() { scanner.Register(&cwe829Module{}) }

type cwe829Module struct{}

func (m *cwe829Module) ID() string                { return "CWE-829" }
func (m *cwe829Module) Name() string              { return "Inclusion of Functionality from Untrusted Control Sphere" }
func (m *cwe829Module) OWASP() string             { return "A08 Software and Data Integrity Failures" }
func (m *cwe829Module) Tier() scanner.Tier        { return scanner.TierManual }
func (m *cwe829Module) Severity() scanner.Severity { return scanner.SeverityMedium }
func (m *cwe829Module) Description() string {
	return "Loading JavaScript, CSS, or fonts from third-party CDNs without Subresource Integrity (SRI) checks means a compromised CDN can serve malicious code that executes in all users' browsers. Even trusted CDNs can be compromised."
}
func (m *cwe829Module) Exploitation() string {
	return "If the CDN serving a library is compromised (or the attacker can perform a MITM), they replace the library with a malicious version that exfiltrates session cookies. Without SRI hashes, the browser has no way to detect the substitution."
}
func (m *cwe829Module) Remediation() string {
	return "Add integrity= and crossorigin= attributes to all third-party <script> and <link> tags. Generate SRI hashes using the SRI Hash Generator (https://www.srihash.org). Consider self-hosting critical dependencies to eliminate third-party CDN risk entirely."
}
func (m *cwe829Module) Run(_ *scanner.Context) (*scanner.Finding, error) {
	return &scanner.Finding{
		Status: scanner.StatusManual,
		Evidence: []scanner.Evidence{{Note: `Manual Checklist — CWE-829 Untrusted External Includes

Steps:
1. View page source of the application's main pages.
2. Find all <script src="https://..."> and <link rel="stylesheet" href="https://..."> tags.
3. For each external resource, verify it has an integrity="sha256-..." attribute.
4. Verify it also has crossorigin="anonymous".
5. Check that the hash value is current for the loaded version.
6. If any external resource lacks an SRI hash, flag it.

Example of safe inclusion:
<script src="https://cdn.example.com/library.min.js"
        integrity="sha256-abc123..."
        crossorigin="anonymous"></script>

Reference: https://cwe.mitre.org/data/definitions/829.html`}},
	}, nil
}

// ── CWE-778 ──────────────────────────────────────────────────────────────────

func init() { scanner.Register(&cwe778Module{}) }

type cwe778Module struct{}

func (m *cwe778Module) ID() string                { return "CWE-778" }
func (m *cwe778Module) Name() string              { return "Insufficient Logging" }
func (m *cwe778Module) OWASP() string             { return "A09 Security Logging and Monitoring Failures" }
func (m *cwe778Module) Tier() scanner.Tier        { return scanner.TierManual }
func (m *cwe778Module) Severity() scanner.Severity { return scanner.SeverityMedium }
func (m *cwe778Module) Description() string {
	return "Without sufficient logging of security-relevant events (failed logins, privilege changes, data deletions), attackers can operate undetected, and incident responders cannot reconstruct attack timelines or determine the scope of a breach."
}
func (m *cwe778Module) Exploitation() string {
	return "Perform a clearly malicious action (SQL injection attempt, admin privilege grant, mass deletion). Then check the server log to see if the event was recorded with sufficient detail (timestamp, user, action, target, IP address)."
}
func (m *cwe778Module) Remediation() string {
	return "Log all authentication events (success and failure), privilege changes, data deletion, and security-relevant errors. Include timestamp, user ID, action, target resource, and client IP. Store logs in a tamper-resistant location. Set up alerting for anomalous event patterns."
}
func (m *cwe778Module) Run(_ *scanner.Context) (*scanner.Finding, error) {
	return &scanner.Finding{
		Status: scanner.StatusManual,
		Evidence: []scanner.Evidence{{Note: `Manual Checklist — CWE-778 Insufficient Logging

Steps:
1. Perform a failed login attempt (wrong password for 'command').
2. Perform a successful login.
3. Delete a comms entry via POST /comms/{id}/delete (requires admin).
4. Toggle admin status: POST /command/crew/{id}/toggle-admin.
5. SSH to the server (or check application log output) and verify each action produced a log entry.
6. Check log fields: timestamp, user identity, action description, target resource, HTTP method, client IP.
7. Verify deletion events specifically appear — OE intentionally does NOT log these (a07-comms-log-silent-delete).

Look for: log entries for items 1–4 above. Missing entries = insufficient logging.

Reference: https://cwe.mitre.org/data/definitions/778.html`}},
	}, nil
}

// ── CWE-256 ──────────────────────────────────────────────────────────────────

func init() { scanner.Register(&cwe256Module{}) }

type cwe256Module struct{}

func (m *cwe256Module) ID() string                { return "CWE-256" }
func (m *cwe256Module) Name() string              { return "Plaintext Storage of Credentials in Config / Repository" }
func (m *cwe256Module) OWASP() string             { return "A02 Cryptographic Failures" }
func (m *cwe256Module) Tier() scanner.Tier        { return scanner.TierManual }
func (m *cwe256Module) Severity() scanner.Severity { return scanner.SeverityCritical }
func (m *cwe256Module) Description() string {
	return "Hardcoded or cleartext credentials in source code, configuration files, or version-controlled repositories expose those credentials to anyone with repository access — including third parties if the repository is public or accidentally leaked."
}
func (m *cwe256Module) Exploitation() string {
	return "Search the repository for common credential patterns: API keys, passwords, connection strings, private keys. Search for strings like 'password=', 'secret=', 'key=', 'token=' in configuration files and environment files not listed in .gitignore."
}
func (m *cwe256Module) Remediation() string {
	return "Never commit credentials to source control. Use environment variables or secrets management (Vault, AWS Secrets Manager, GCP Secret Manager). Add .env and *.key to .gitignore. Scan commits with git-secrets or truffleHog. Rotate any credentials that have been committed, even briefly."
}
func (m *cwe256Module) Run(_ *scanner.Context) (*scanner.Finding, error) {
	return &scanner.Finding{
		Status: scanner.StatusManual,
		Evidence: []scanner.Evidence{{Note: `Manual Checklist — CWE-256 Plaintext Credentials in Config

Steps:
1. Search the repository for credential patterns:
   grep -rn 'password\s*=' --include="*.go" --include="*.json" --include="*.yaml" .
   grep -rn 'secret\s*=' --include="*.go" --include="*.json" .
   grep -rn 'api_key\|apikey\|api-key' --include="*.go" .
2. Check the seed files in internal/seed/ for hardcoded default passwords.
3. Check .env files: ls -la .env* and cat any that exist.
4. Verify .gitignore includes .env, *.key, *.pem entries.
5. Run: git log --all --oneline -- .env (check if .env was ever committed)
6. Check internal/db/schema.sql and seed data for hardcoded credentials.

Reference: https://cwe.mitre.org/data/definitions/256.html`}},
	}, nil
}

// ── CWE-345 ──────────────────────────────────────────────────────────────────

func init() { scanner.Register(&cwe345Module{}) }

type cwe345Module struct{}

func (m *cwe345Module) ID() string                { return "CWE-345" }
func (m *cwe345Module) Name() string              { return "Insufficient Verification of Data Authenticity (Unsigned Import)" }
func (m *cwe345Module) OWASP() string             { return "A08 Software and Data Integrity Failures" }
func (m *cwe345Module) Tier() scanner.Tier        { return scanner.TierManual }
func (m *cwe345Module) Severity() scanner.Severity { return scanner.SeverityHigh }
func (m *cwe345Module) Description() string {
	return "When a file import or bulk-upload endpoint processes data without verifying its integrity or authenticity (via HMAC, digital signature, or hash comparison), an attacker can tamper with the file content — changing prices, quantities, or records — and the server will process the manipulated data as legitimate."
}
func (m *cwe345Module) Exploitation() string {
	return "Download the sample cargo CSV. Edit price fields to 0.01. Re-upload via POST /bridge/cargo-import. If the server processes the modified CSV without signature verification, the tampered prices are imported into the product catalog."
}
func (m *cwe345Module) Remediation() string {
	return "Generate an HMAC or digital signature over the import file at the time of creation. Verify the signature before processing any import. Include the signature as a separate sidecar file or in a protected header field that clients cannot modify."
}
func (m *cwe345Module) Run(_ *scanner.Context) (*scanner.Finding, error) {
	return &scanner.Finding{
		Status: scanner.StatusManual,
		Evidence: []scanner.Evidence{{Note: `Manual Checklist — CWE-345 Unsigned Cargo Import

Steps:
1. GET /bridge/cargo-import/sample — download the sample CSV file.
2. Open the CSV and change a 'price' column value (e.g., change 50.00 to 0.01).
3. Save the modified file.
4. POST /bridge/cargo-import with the modified file as multipart field 'cargo_csv'.
5. Navigate to /catalog and find the imported product.
6. If the product price reflects the tampered value (0.01), the import is unsigned — VULNERABLE.

Expected behavior (secure): server should reject the file or validate against a canonical manifest.

Reference: https://cwe.mitre.org/data/definitions/345.html`}},
	}, nil
}

// ── CWE-494 ──────────────────────────────────────────────────────────────────

func init() { scanner.Register(&cwe494Module{}) }

type cwe494Module struct{}

func (m *cwe494Module) ID() string                { return "CWE-494" }
func (m *cwe494Module) Name() string              { return "Download of Code Without Integrity Check" }
func (m *cwe494Module) OWASP() string             { return "A08 Software and Data Integrity Failures" }
func (m *cwe494Module) Tier() scanner.Tier        { return scanner.TierManual }
func (m *cwe494Module) Severity() scanner.Severity { return scanner.SeverityCritical }
func (m *cwe494Module) Description() string {
	return "When an application fetches and applies an update or patch from a URL without verifying the content's hash or digital signature, a MITM attacker (or a compromised CDN) can substitute the update with malicious content that the application will execute."
}
func (m *cwe494Module) Exploitation() string {
	return "Supply a patch_url pointing to a server you control that returns arbitrary content. If the server fetches and applies the content without SHA-256 verification, you have achieved remote code execution via the update mechanism."
}
func (m *cwe494Module) Remediation() string {
	return "After downloading any update, compute its SHA-256 hash and compare it against a value retrieved from a separate, trusted source (not the same server that provided the update). Reject and delete any download whose hash does not match. Sign updates with an asymmetric key and verify the signature before applying."
}
func (m *cwe494Module) Run(_ *scanner.Context) (*scanner.Finding, error) {
	return &scanner.Finding{
		Status: scanner.StatusManual,
		Evidence: []scanner.Evidence{{Note: `Manual Checklist — CWE-494 Unverified Patch Download

Target endpoint: POST /bridge/patch-channel/apply

Steps:
1. Start a simple HTTP server: python3 -m http.server 8888
2. Create a test file: echo "malicious patch content" > /tmp/patch.bin
3. POST to /bridge/patch-channel/apply:
   curl -X POST http://localhost:<port>/bridge/patch-channel/apply \
     -d 'patch_url=http://YOUR_IP:8888/patch.bin'
4. Observe the response — does the server fetch and apply the file without rejecting it?
5. The OE implementation intentionally skips SHA-256 verification (a08-update-channel-unverified).
6. Verify the vulnerability by checking what content the server accepted.

Expected behavior (secure): server should fail if the SHA-256 of the download doesn't match a known-good hash.

Reference: https://cwe.mitre.org/data/definitions/494.html`}},
	}, nil
}

// ── CWE-636 ──────────────────────────────────────────────────────────────────

func init() { scanner.Register(&cwe636Module{}) }

type cwe636Module struct{}

func (m *cwe636Module) ID() string                { return "CWE-636" }
func (m *cwe636Module) Name() string              { return "Not Failing Securely (Fail-Open Authorization)" }
func (m *cwe636Module) OWASP() string             { return "A10 Server-Side Request Forgery" }
func (m *cwe636Module) Tier() scanner.Tier        { return scanner.TierManual }
func (m *cwe636Module) Severity() scanner.Severity { return scanner.SeverityHigh }
func (m *cwe636Module) Description() string {
	return "When an authorization check encounters an error (database timeout, unexpected input causing a parse failure, missing field), it must default to DENY. Fail-open authorization grants access when the check itself fails, allowing an attacker to trigger errors deliberately to bypass security controls."
}
func (m *cwe636Module) Exploitation() string {
	return "The /bridge/restricted-dossier endpoint checks a token against the database. Passing a malformed token that contains a SQL metacharacter (single quote) causes a parse error that is not caught — the error falls through and the handler proceeds to grant access instead of returning 403."
}
func (m *cwe636Module) Remediation() string {
	return "Structure authorization as deny-by-default: if any error occurs during the permission check, return 403 immediately. Wrap authorization logic in error-handling blocks that explicitly deny on exception. Log authorization failures for alerting."
}
func (m *cwe636Module) Run(_ *scanner.Context) (*scanner.Finding, error) {
	return &scanner.Finding{
		Status: scanner.StatusManual,
		Evidence: []scanner.Evidence{{Note: `Manual Checklist — CWE-636 Fail-Open Authorization

Target endpoint: GET /bridge/restricted-dossier?token=

Steps:
1. First try a valid random token (expect 403 or 'invalid'):
   curl "http://localhost:<port>/bridge/restricted-dossier?token=random123"
2. Now try a malformed token with a SQL metacharacter:
   curl "http://localhost:<port>/bridge/restricted-dossier?token=foo'"
3. If response 2 returns content (dossier data, 200 OK) while response 1 returned 403/error, VULNERABLE.
4. The OE implementation has an intentional SQL parse error that falls through and grants access.

Expected behavior (secure): all token errors should return 403 Forbidden.

Reference: https://cwe.mitre.org/data/definitions/636.html`}},
	}, nil
}

// ── CWE-460 ──────────────────────────────────────────────────────────────────

func init() { scanner.Register(&cwe460Module{}) }

type cwe460Module struct{}

func (m *cwe460Module) ID() string                { return "CWE-460" }
func (m *cwe460Module) Name() string              { return "Improper Cleanup on Thrown Exception (Partial Rollback)" }
func (m *cwe460Module) OWASP() string             { return "A10 Server-Side Request Forgery" }
func (m *cwe460Module) Tier() scanner.Tier        { return scanner.TierManual }
func (m *cwe460Module) Severity() scanner.Severity { return scanner.SeverityMedium }
func (m *cwe460Module) Description() string {
	return "Multi-step database operations that are not wrapped in a transaction can leave data in an inconsistent state if the operation fails partway through. The partial write persists without rollback, resulting in phantom records, double credits, or resource unlocks."
}
func (m *cwe460Module) Exploitation() string {
	return "Submit a cargo bundle claim when the remaining allocation is 0. The handler inserts a manifest row (succeeds) then tries to decrement the bundle counter (fails at 0). The manifest INSERT is not rolled back because the operations are not in the same transaction — the manifest record persists without consuming the bundle."
}
func (m *cwe460Module) Remediation() string {
	return "Wrap all multi-step database operations in a single transaction (BEGIN/COMMIT). On any error, roll back the entire transaction. Use database constraints (CHECK remaining >= 0) to enforce invariants at the storage layer. Test failure scenarios explicitly in integration tests."
}
func (m *cwe460Module) Run(_ *scanner.Context) (*scanner.Finding, error) {
	return &scanner.Finding{
		Status: scanner.StatusManual,
		Evidence: []scanner.Evidence{{Note: `Manual Checklist — CWE-460 Partial Rollback on Exception

Target endpoint: POST /bridge/cargo-bundle/claim

Steps:
1. GET /bridge/cargo-bundle — note the current 'remaining' count.
2. If remaining > 0, claim until remaining = 0.
3. Attempt one more claim when remaining = 0:
   curl -X POST http://localhost:<port>/bridge/cargo-bundle/claim -H 'Cookie: orbital_session=<session>'
4. Check the response — it may show an error about 'no remaining allocation'.
5. Now GET /manifest or query the database — does a new manifest record exist from step 3?
6. If yes: the manifest INSERT succeeded but the bundle decrement failed; partial write was NOT rolled back — VULNERABLE.

Expected behavior (secure): both operations succeed or both fail atomically.

Reference: https://cwe.mitre.org/data/definitions/460.html`}},
	}, nil
}
