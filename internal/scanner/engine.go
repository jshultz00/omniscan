package scanner

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

type Result struct {
	Module  Module
	Finding *Finding
	Err     error
}

func Run(ctx *Context, modules []Module) []Result {
	reader := bufio.NewReader(os.Stdin)
	var results []Result

	for _, m := range modules {
		if ctx.Verbose {
			fmt.Printf("[*] Running %s — %s\n", m.ID(), m.Name())
		}

		if m.Tier() == TierManual {
			f := &Finding{Status: StatusManual}
			// Manual modules return their checklist via Run
			f2, err := m.Run(ctx)
			if err != nil {
				results = append(results, Result{Module: m, Err: err})
				continue
			}
			_ = f
			results = append(results, Result{Module: m, Finding: f2})
			continue
		}

		finding, err := m.Run(ctx)
		if err != nil {
			results = append(results, Result{Module: m, Err: err})
			continue
		}

		if finding.Status == StatusNeedsReview && finding.ConfirmationPrompt != "" {
			fmt.Printf("\n[?] %s — %s\n", m.ID(), m.Name())
			for _, ev := range finding.Evidence {
				if ev.Label != "" {
					fmt.Printf("    Evidence: %s\n", ev.Label)
				}
				if ev.Note != "" {
					fmt.Printf("    %s\n", ev.Note)
				}
				if ctx.Verbose && ev.Response != "" {
					fmt.Printf("    Response: %s\n", ev.Response)
				}
			}
			fmt.Printf("\n    %s\n", finding.ConfirmationPrompt)
			fmt.Printf("    Confirm vulnerability? [y/N]: ")
			line, _ := reader.ReadString('\n')
			if strings.ToLower(strings.TrimSpace(line)) == "y" {
				finding.Status = StatusVulnerable
				finding.OperatorConfirmed = true
			} else {
				finding.Status = StatusNotDetected
			}
		}

		results = append(results, Result{Module: m, Finding: finding})
	}

	return results
}
