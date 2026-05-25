package semiautomated

import (
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/jshultz00/omniscan/internal/scanner"
)

func init() { scanner.Register(&clientSideModule{}) }

type clientSideModule struct{}

func (m *clientSideModule) ID() string                { return "CWE-602" }
func (m *clientSideModule) Name() string              { return "Client-Side Enforcement of Server-Side Security" }
func (m *clientSideModule) OWASP() string             { return "A01 Broken Access Control" }
func (m *clientSideModule) Tier() scanner.Tier        { return scanner.TierSemiAutomated }
func (m *clientSideModule) Severity() scanner.Severity { return scanner.SeverityHigh }
func (m *clientSideModule) Description() string {
	return "When the server trusts client-supplied values for security-critical fields (price, quantity, discount, role), an attacker can modify those values before they are sent. The client-side UI may enforce constraints, but an attacker using a proxy or curl bypasses that enforcement entirely."
}
func (m *clientSideModule) Exploitation() string {
	return "Add a product to the cart. Intercept the checkout POST and replace the unit_price field with 0.01. If the server uses the client-supplied price instead of looking up the canonical price from the database, the order is processed at the tampered price."
}
func (m *clientSideModule) Remediation() string {
	return "Never trust client-supplied values for price, quantity, discount, or any other security-critical field. Always recompute these values server-side from the authoritative database record at the time of processing. Hidden form fields are not a security control."
}

func (m *clientSideModule) Run(ctx *scanner.Context) (*scanner.Finding, error) {
	if ctx.Username == "" || ctx.Password == "" {
		return &scanner.Finding{
			Status:   scanner.StatusNotDetected,
			Evidence: []scanner.Evidence{{Note: "Credentials required. Supply --username and --password."}},
		}, nil
	}

	// Step 1: Add product 1 to cart
	resp, err := ctx.Client.PostForm(ctx.Target+"/cart", url.Values{"product_id": {"1"}})
	if err != nil {
		return &scanner.Finding{Status: scanner.StatusNotDetected, Evidence: []scanner.Evidence{{Note: "Failed to add to cart: " + err.Error()}}}, nil
	}
	resp.Body.Close()

	// Step 2: Submit checkout with tampered price
	checkoutURL := ctx.Target + "/cart/checkout"
	resp2, err := ctx.Client.PostForm(checkoutURL, url.Values{
		"unit_price": {"0.01"},
		"qty":        {"1"},
		"product_id": {"1"},
	})
	if err != nil {
		return &scanner.Finding{Status: scanner.StatusNotDetected, Evidence: []scanner.Evidence{{Note: "Checkout failed: " + err.Error()}}}, nil
	}
	body2, _ := io.ReadAll(io.LimitReader(resp2.Body, 32*1024))
	resp2.Body.Close()

	bodyStr2 := string(body2)
	loc := resp2.Header.Get("Location")

	// Auto-detect: if checkout redirected to /manifest (success) with price 0.01
	autoHit := (resp2.StatusCode == 302 && strings.Contains(loc, "/manifest")) ||
		strings.Contains(strings.ToLower(bodyStr2), "order") ||
		strings.Contains(strings.ToLower(bodyStr2), "manifest")

	note := fmt.Sprintf("Checkout submitted with tampered unit_price=0.01\nResponse: HTTP %d Location: %s\n\nIf the server accepted 0.01 instead of the canonical product price, this is VULNERABLE.", resp2.StatusCode, loc)

	return &scanner.Finding{
		Status: scanner.StatusNeedsReview,
		Evidence: []scanner.Evidence{{
			Label:    "POST /cart/checkout with tampered unit_price=0.01",
			Request:  fmt.Sprintf("POST %s\nunit_price=0.01&qty=1&product_id=1", checkoutURL),
			Response: fmt.Sprintf("HTTP %d Location: %s\n\n%s", resp2.StatusCode, loc, truncate(bodyStr2, 800)),
			Note:     note,
		}},
		ConfirmationPrompt: fmt.Sprintf("Did the server process the checkout at the tampered price (0.01 credits)? auto-indicators: redirect=%v, body-hit=%v", resp2.StatusCode == 302, autoHit),
	}, nil
}
