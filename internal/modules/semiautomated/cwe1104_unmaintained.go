package semiautomated

import (
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&unmaintainedModule{}) }

type unmaintainedModule struct{}

func (m *unmaintainedModule) ID() string                { return "CWE-1104" }
func (m *unmaintainedModule) Name() string              { return "Use of Unmaintained Third-Party Components" }
func (m *unmaintainedModule) OWASP() string             { return "A06 Vulnerable and Outdated Components" }
func (m *unmaintainedModule) Tier() scanner.Tier        { return scanner.TierSemiAutomated }
func (m *unmaintainedModule) Severity() scanner.Severity { return scanner.SeverityMedium }
func (m *unmaintainedModule) Description() string {
	return "Including unmaintained, end-of-life, or known-vulnerable third-party components (libraries, frameworks, server software) introduces publicly-documented vulnerabilities that attackers can exploit with off-the-shelf tools and public PoCs."
}
func (m *unmaintainedModule) Exploitation() string {
	return "Parse response headers and inline script tags for library names and version strings. Cross-reference against known vulnerable version lists (NVD, Snyk, GitHub Advisories). If a detected version has public exploits (ImageMagick 6.9.x, old jQuery, etc.), attempt the documented exploit."
}
func (m *unmaintainedModule) Remediation() string {
	return "Maintain a software bill of materials (SBOM) for all dependencies. Subscribe to vulnerability feeds for components in use. Automate dependency scanning in CI/CD (Dependabot, Snyk, OWASP Dependency-Check). Remove headers that reveal version information."
}

var versionRe = regexp.MustCompile(`([a-zA-Z][\w\-\.]*)[/ ](\d+\.\d+[\.\d]*)`)

func (m *unmaintainedModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	resp, err := ctx.Client.Get(ctx.Target + "/")
	if err != nil {
		return &scanner.Finding{Status: scanner.StatusNotDetected, Evidence: []scanner.Evidence{{Note: "GET / failed: " + err.Error()}}}, nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	resp.Body.Close()
	bodyStr := string(body)

	var findings []string

	// Check headers
	headerTargets := []string{"Server", "X-Powered-By", "X-Generator", "Via"}
	for _, h := range headerTargets {
		if v := resp.Header.Get(h); v != "" {
			findings = append(findings, fmt.Sprintf("Header %s: %s", h, v))
		}
	}

	// Scan script tags for src with version numbers
	scriptSrcRe := regexp.MustCompile(`<script[^>]+src=["']([^"']+)["']`)
	scriptMatches := scriptSrcRe.FindAllStringSubmatch(bodyStr, -1)
	for _, m := range scriptMatches {
		src := m[1]
		vMatch := versionRe.FindStringSubmatch(src)
		if vMatch != nil {
			findings = append(findings, fmt.Sprintf("Script src version: %s %s (in %s)", vMatch[1], vMatch[2], src))
		}
	}

	// Check for known vulnerable version strings in page body
	knownVulnerable := []struct{ name, ver, cve string }{
		{"ImageMagick", "6.9", "CVE-2016-3714 (ImageTragick)"},
		{"jQuery", "1.", "multiple XSS CVEs in jQuery <3.x"},
		{"jQuery", "2.", "multiple XSS CVEs in jQuery <3.x"},
		{"Bootstrap", "3.", "XSS in Bootstrap tooltip/popover <4.x"},
	}
	bodyLower := strings.ToLower(bodyStr)
	for _, kv := range knownVulnerable {
		if strings.Contains(bodyLower, strings.ToLower(kv.name)) &&
			strings.Contains(bodyLower, kv.ver) {
			findings = append(findings, fmt.Sprintf("⚠ Potentially vulnerable: %s %s+ — %s", kv.name, kv.ver, kv.cve))
		}
	}

	note := strings.Join(findings, "\n")
	if note == "" {
		note = "No version strings detected in headers or script tags. Version information may be deliberately hidden, or components may not expose versions."
	}

	return &scanner.Finding{
		Status: scanner.StatusNeedsReview,
		Evidence: []scanner.Evidence{{
			Label:    "Component version fingerprinting",
			Request:  "GET " + ctx.Target + "/",
			Response: fmt.Sprintf("HTTP %d", resp.StatusCode),
			Note:     note,
		}},
		ConfirmationPrompt: "Do any of the detected component versions have known public vulnerabilities (check NVD, Snyk, or GitHub Advisories)? Confirm if any detected version is end-of-life or has unpatched CVEs.",
	}, nil
}
