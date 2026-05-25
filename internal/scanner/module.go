package scanner

import "net/http"

type Tier string

const (
	TierAutomated     Tier = "automated"
	TierSemiAutomated Tier = "semi-automated"
	TierManual        Tier = "manual"
)

type Severity string

const (
	SeverityCritical      Severity = "Critical"
	SeverityHigh          Severity = "High"
	SeverityMedium        Severity = "Medium"
	SeverityLow           Severity = "Low"
	SeverityInformational Severity = "Informational"
)

type Status string

const (
	StatusVulnerable  Status = "VULNERABLE"
	StatusNotDetected Status = "NOT_DETECTED"
	StatusNeedsReview Status = "NEEDS_REVIEW"
	StatusManual      Status = "MANUAL"
)

type Evidence struct {
	Label    string
	Request  string
	Response string
	Note     string
}

type Finding struct {
	Status             Status
	Evidence           []Evidence
	ConfirmationPrompt string
	OperatorConfirmed  bool
}

type Context struct {
	Target          string
	Username        string
	Password        string
	AuthCookie      string
	PreLoginCookie  string
	Client          *http.Client
	Verbose         bool
	Routes          []string
}

type Module interface {
	ID() string
	Name() string
	OWASP() string
	Tier() Tier
	Severity() Severity
	Description() string
	Exploitation() string
	Remediation() string
	Run(ctx *Context) (*Finding, error)
}
