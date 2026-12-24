package ci

import (
	"fmt"
	"strings"
)

// EnforcementGate defines how the tool behaves in CI/CD when violations are detected.
type EnforcementGate string

const (
	GateStrict     EnforcementGate = "fail_on_any_violation"
	GateRegression EnforcementGate = "fail_on_new_violation"
	GateSLA        EnforcementGate = "fail_on_overdue_upcoming"
)

// AllEnforcementGates returns the supported gate policies.
func AllEnforcementGates() []string {
	return []string{string(GateStrict), string(GateRegression), string(GateSLA)}
}

// SkipsMaxUnsafe reports whether this gate policy bypasses the
// max-unsafe-duration check. The SLA gate evaluates SLA-overdue and
// upcoming-breach signals only, so it ignores max-unsafe; the other
// gates apply it.
func (g EnforcementGate) SkipsMaxUnsafe() bool {
	return g == GateSLA
}

// ParseEnforcementGate validates and normalizes a string into an EnforcementGate.
func ParseEnforcementGate(raw string) (EnforcementGate, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.EqualFold(trimmed, string(GateStrict)) {
		return GateStrict, nil
	}
	if strings.EqualFold(trimmed, string(GateRegression)) {
		return GateRegression, nil
	}
	if strings.EqualFold(trimmed, string(GateSLA)) {
		return GateSLA, nil
	}
	return "", fmt.Errorf("unsupported enforcement gate %q (supported: %s, %s, %s)",
		raw, GateStrict, GateRegression, GateSLA)
}
