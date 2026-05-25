package semiautomated

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&raceModule{}) }

type raceModule struct{}

func (m *raceModule) ID() string                { return "CWE-367" }
func (m *raceModule) Name() string              { return "TOCTOU Race Condition" }
func (m *raceModule) OWASP() string             { return "A07 Identification and Authentication Failures" }
func (m *raceModule) Tier() scanner.Tier        { return scanner.TierSemiAutomated }
func (m *raceModule) Severity() scanner.Severity { return scanner.SeverityMedium }
func (m *raceModule) Description() string {
	return "Time-of-Check Time-of-Use (TOCTOU) race conditions occur when the window between checking a condition (e.g., 'has this voucher been claimed?') and updating state (marking it claimed) is wide enough that concurrent requests can both pass the check before either commits the update."
}
func (m *raceModule) Exploitation() string {
	return "Send N concurrent identical requests to a state-changing endpoint (redeem voucher, claim supply drop, submit order). If the check and update are not atomic (wrapped in a single database transaction), multiple requests may all pass the check before any of them commits, resulting in the action being applied multiple times."
}
func (m *raceModule) Remediation() string {
	return "Wrap all check-then-update operations in a single database transaction with appropriate isolation level. Use SELECT ... FOR UPDATE or database-level constraints (UNIQUE, CHECK) to enforce single-claim semantics at the storage layer rather than relying on application-level checks."
}

func (m *raceModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	if ctx.AuthCookie == "" {
		return &scanner.Finding{
			Status:   scanner.StatusNotDetected,
			Evidence: []scanner.Evidence{{Note: "Authentication required. Supply --username and --password."}},
		}, nil
	}

	// Probe supply drop endpoint
	claimURL := ctx.Target + "/bridge/supply-drop/claim"

	const concurrency = 10
	var wg sync.WaitGroup
	var successCount atomic.Int32
	var responses []string
	var mu sync.Mutex

	targetURL, _ := url.Parse(ctx.Target)
	cookies := ctx.Client.Jar.Cookies(targetURL)

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client := &http.Client{
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			req, _ := http.NewRequest("POST", claimURL, strings.NewReader(""))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for _, c := range cookies {
				req.AddCookie(c)
			}
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024))
			resp.Body.Close()

			bodyStr := string(body)
			loc := resp.Header.Get("Location")

			isSuccess := (resp.StatusCode == 302 && !strings.Contains(loc, "supply-drop")) ||
				strings.Contains(strings.ToLower(bodyStr), "claimed") ||
				strings.Contains(strings.ToLower(bodyStr), "success") ||
				strings.Contains(strings.ToLower(bodyStr), "allocated")

			if isSuccess {
				successCount.Add(1)
			}
			mu.Lock()
			responses = append(responses, fmt.Sprintf("HTTP %d Location: %s | success=%v", resp.StatusCode, loc, isSuccess))
			mu.Unlock()
		}()
	}
	wg.Wait()

	total := int(successCount.Load())
	summary := strings.Join(responses, "\n")

	return &scanner.Finding{
		Status: scanner.StatusNeedsReview,
		Evidence: []scanner.Evidence{{
			Label:    fmt.Sprintf("%d concurrent POST /bridge/supply-drop/claim — %d appear successful", concurrency, total),
			Request:  fmt.Sprintf("POST %s (×%d concurrent)", claimURL, concurrency),
			Response: summary,
			Note:     fmt.Sprintf("If more than 1 claim succeeded for a single supply drop, the race condition is confirmed. auto-detected successes: %d", total),
		}},
		ConfirmationPrompt: fmt.Sprintf("Did multiple concurrent claims succeed (auto-detected: %d successes out of %d requests)? Check the OE supply drop page to see if allocation was duplicated.", total, concurrency),
	}, nil
}
