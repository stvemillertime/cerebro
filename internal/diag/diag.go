// Package diag defines the diagnostic record shared by every stage.
package diag

import "fmt"

const (
	Error   = "error"
	Warning = "warning"
	Info    = "info"
)

// Diagnostic is one problem or note, with a stable machine-readable Code.
type Diagnostic struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Message  string `json:"message"`
	Origin   string `json:"origin"` // "cerebro" or "yara-x"
	Rule     string `json:"rule,omitempty"`
	Pattern  string `json:"pattern,omitempty"`
	Input    string `json:"input,omitempty"`
	Pipeline string `json:"pipeline,omitempty"`
	Line     int    `json:"line,omitempty"`
	Column   int    `json:"column,omitempty"`
}

// New builds a diagnostic that originates in Cerebro itself.
func New(severity, code, format string, args ...any) Diagnostic {
	return Diagnostic{Severity: severity, Code: code, Message: fmt.Sprintf(format, args...), Origin: "cerebro"}
}

// String renders the one-line form printed on stderr.
func (d Diagnostic) String() string {
	s := fmt.Sprintf("%s[%s]", d.Severity, d.Code)
	if d.Rule != "" {
		s += " " + d.Rule
	}
	if d.Pattern != "" {
		s += " " + d.Pattern
	}
	if d.Input != "" || d.Pipeline != "" {
		s += fmt.Sprintf(" (%s | %s)", d.Input, d.Pipeline)
	}
	return s + ": " + d.Message
}
