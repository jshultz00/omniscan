package automated

import (
	"fmt"
	"io"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&dirListingModule{}) }

type dirListingModule struct{}

func (m *dirListingModule) ID() string                { return "CWE-548" }
func (m *dirListingModule) Name() string              { return "Exposure of Information Through Directory Listing" }
func (m *dirListingModule) OWASP() string             { return "A05 Security Misconfiguration" }
func (m *dirListingModule) Tier() scanner.Tier        { return scanner.TierAutomated }
func (m *dirListingModule) Severity() scanner.Severity { return scanner.SeverityMedium }
func (m *dirListingModule) Description() string {
	return "When a web server is configured to display the contents of directories that lack an index file, attackers can enumerate all files in that directory — including backup files, configuration files, and source code that were never intended to be public."
}
func (m *dirListingModule) Exploitation() string {
	return "Navigate to a directory path like /static/ or /uploads/. If the server returns an HTML listing of files rather than a 403 or redirect, the attacker can download any file in the directory, potentially including sensitive data, application source, or uploaded user files."
}
func (m *dirListingModule) Remediation() string {
	return "Disable directory listing in your web server configuration (e.g., remove Indexes from Apache Options, set autoindex off in Nginx). Ensure every publicly accessible directory contains an index file or returns a 403/404. Audit static file serving middleware configuration."
}

var dirPaths = []string{"/static/", "/public/", "/uploads/", "/assets/", "/files/", "/media/"}

func (m *dirListingModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	var evidence []scanner.Evidence
	vulnerable := false

	for _, path := range dirPaths {
		resp, err := ctx.Client.Get(ctx.Target + path)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		resp.Body.Close()

		if resp.StatusCode != 200 {
			continue
		}
		bodyLower := strings.ToLower(string(body))
		if strings.Contains(bodyLower, "index of /") ||
			strings.Contains(bodyLower, "directory listing") ||
			strings.Contains(bodyLower, "<td><a href=") {
			vulnerable = true
			evidence = append(evidence, scanner.Evidence{
				Label:    fmt.Sprintf("Directory listing enabled at %s", path),
				Request:  fmt.Sprintf("GET %s%s", ctx.Target, path),
				Response: fmt.Sprintf("HTTP %d — %d bytes\n\n%s", resp.StatusCode, len(body), truncate(string(body), 600)),
			})
		}
	}

	status := scanner.StatusNotDetected
	if vulnerable {
		status = scanner.StatusVulnerable
	}
	return &scanner.Finding{Status: status, Evidence: evidence}, nil
}
