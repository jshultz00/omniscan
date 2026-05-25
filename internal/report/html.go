package report

import (
	_ "embed"
	"html/template"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jshultz00/omniscan/internal/scanner"
)

//go:embed template.html
var htmlTemplate string

type EvidenceRow struct {
	Label    string
	Request  string
	Response string
	Note     string
}

type ResultRow struct {
	CWEID       string
	CWENum      string
	Name        string
	OWASP       string
	Tier        string
	Severity    string
	Status      string
	StatusRaw   string
	Description string
	Exploitation string
	Remediation  string
	Evidence    []EvidenceRow
	Checklist   string
}

type Summary struct {
	Total       int
	Vulnerable  int
	NeedsReview int
	NotDetected int
	Manual      int
}

type ReportData struct {
	Target    string
	Timestamp string
	Results   []ResultRow
	Summary   Summary
}

func Build(target, timestamp string, results []scanner.Result) *ReportData {
	// Sort: VULNERABLE → NEEDS_REVIEW → NOT_DETECTED → MANUAL
	order := map[scanner.Status]int{
		scanner.StatusVulnerable:  0,
		scanner.StatusNeedsReview: 1,
		scanner.StatusNotDetected: 2,
		scanner.StatusManual:      3,
	}

	// Stable sort by collecting into buckets
	buckets := make([][]scanner.Result, 4)
	for _, r := range results {
		if r.Finding == nil {
			continue
		}
		i := order[r.Finding.Status]
		buckets[i] = append(buckets[i], r)
	}

	var rows []ResultRow
	for _, bucket := range buckets {
		for _, r := range bucket {
			if r.Finding == nil {
				continue
			}
			row := ResultRow{
				CWEID:        r.Module.ID(),
				CWENum:       cweNum(r.Module.ID()),
				Name:         r.Module.Name(),
				OWASP:        r.Module.OWASP(),
				Tier:         string(r.Module.Tier()),
				Severity:     string(r.Module.Severity()),
				Status:       statusLabel(r.Finding.Status),
				StatusRaw:    string(r.Finding.Status),
				Description:  r.Module.Description(),
				Exploitation: r.Module.Exploitation(),
				Remediation:  r.Module.Remediation(),
			}
			for _, ev := range r.Finding.Evidence {
				row.Evidence = append(row.Evidence, EvidenceRow{
					Label:    ev.Label,
					Request:  ev.Request,
					Response: ev.Response,
					Note:     ev.Note,
				})
			}
			// Manual modules surface their checklist as the first evidence note
			if r.Finding.Status == scanner.StatusManual && len(r.Finding.Evidence) > 0 {
				row.Checklist = r.Finding.Evidence[0].Note
				row.Evidence = nil
			}
			rows = append(rows, row)
		}
	}

	sum := Summary{Total: len(rows)}
	for _, r := range rows {
		switch r.StatusRaw {
		case string(scanner.StatusVulnerable):
			sum.Vulnerable++
		case string(scanner.StatusNeedsReview):
			sum.NeedsReview++
		case string(scanner.StatusNotDetected):
			sum.NotDetected++
		case string(scanner.StatusManual):
			sum.Manual++
		}
	}

	ts := timestamp
	if ts == "" {
		ts = time.Now().Format("2006-01-02T15:04:05Z07:00")
	}

	return &ReportData{
		Target:    target,
		Timestamp: ts,
		Results:   rows,
		Summary:   sum,
	}
}

func WriteHTML(data *ReportData, outPath string) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	tmpl, err := template.New("report").Parse(htmlTemplate)
	if err != nil {
		return err
	}
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer f.Close()
	return tmpl.Execute(f, data)
}

func LinkLatest(reportPath string) {
	dir := filepath.Dir(reportPath)
	latest := filepath.Join(dir, "latest.html")
	_ = os.Remove(latest)
	_ = os.Symlink(filepath.Base(reportPath), latest)
}

func cweNum(id string) string {
	return strings.TrimPrefix(id, "CWE-")
}

func statusLabel(s scanner.Status) string {
	switch s {
	case scanner.StatusVulnerable:
		return "VULNERABLE"
	case scanner.StatusNotDetected:
		return "NOT DETECTED"
	case scanner.StatusNeedsReview:
		return "NEEDS REVIEW"
	case scanner.StatusManual:
		return "MANUAL"
	}
	return string(s)
}
