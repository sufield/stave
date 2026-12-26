package controldef

// exception.go provides finding-level exception functionality.
// Unlike exemptions (which skip entire assets), exceptions silence
// specific control+asset pairs with an audit trail and expiry date.
// Excepted findings are still evaluated but partitioned into a separate
// output array — nothing is silently dropped.

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/kernel"
)

const dateLayout = "2006-01-02"

// ExpiryDate represents a date-only value for exception lifecycles.
// Zero value means "no expiry".
type ExpiryDate time.Time

// ParseExpiryDate parses YYYY-MM-DD into an ExpiryDate.
// Empty string returns zero ExpiryDate (no expiry).
func ParseExpiryDate(s string) (ExpiryDate, error) {
	if s == "" {
		return ExpiryDate{}, nil
	}
	v, err := time.Parse(dateLayout, s)
	if err != nil {
		return ExpiryDate{}, fmt.Errorf("policy: invalid expiry date %q: %w", s, err)
	}
	return ExpiryDate(v), nil
}

// UnmarshalText implements encoding.TextUnmarshaler for automatic YAML/JSON parsing.
func (d *ExpiryDate) UnmarshalText(text []byte) error {
	s := string(text)
	if s == "" || s == "null" || s == "never" { // "never" is what MarshalText writes for zero
		return nil
	}
	parsed, err := ParseExpiryDate(s)
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}

// IsZero reports whether the date is unset.
func (d ExpiryDate) IsZero() bool {
	return time.Time(d).IsZero()
}

// MarshalText implements encoding.TextMarshaler for JSON/YAML serialization.
func (d ExpiryDate) MarshalText() ([]byte, error) {
	return []byte(d.String()), nil
}

// String returns YYYY-MM-DD or "never" for the zero value.
func (d ExpiryDate) String() string {
	if d.IsZero() {
		return "never"
	}
	return time.Time(d).Format(dateLayout)
}

// IsExpired reports whether the current time has passed the expiry date.
// A date of 2026-01-01 expires at the start of 2026-01-02 UTC, so the
// exception remains active for the entire specified day.
func (d ExpiryDate) IsExpired(now time.Time) bool {
	if d.IsZero() {
		return false
	}
	nowDate := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	expiryBoundary := time.Time(d).AddDate(0, 0, 1)
	return !nowDate.Before(expiryBoundary)
}

// ExceptionRule defines a single exception entry from the acceptance file.
type ExceptionRule struct {
	ControlID kernel.ControlID `json:"control_id" yaml:"control_id"`
	AssetID   asset.ID         `json:"asset_id"   yaml:"asset_id"`
	Reason    string           `json:"reason"     yaml:"reason"`
	Expires   ExpiryDate       `json:"expires"    yaml:"expires"`
}

// Validate ensures the rule has the required identifiers.
func (r ExceptionRule) Validate() error {
	if r.ControlID == "" {
		return errors.New("exception rule: control_id is required")
	}
	if r.AssetID == "" {
		return errors.New("exception rule: asset_id is required")
	}
	return nil
}

func (r ExceptionRule) matches(assetID asset.ID) bool {
	return matchPattern(r.AssetID.String(), assetID.String())
}

// ExceptionConfig holds all exception rules with an indexed lookup.
// Always used as a pointer — sync.Once is safe for thread-safe init.
type ExceptionConfig struct {
	rules []ExceptionRule

	index map[kernel.ControlID][]*ExceptionRule
	once  sync.Once
}

// NewExceptionConfig creates a prepared ExceptionConfig with indexed rules.
func NewExceptionConfig(rules []ExceptionRule) *ExceptionConfig {
	c := &ExceptionConfig{rules: rules}
	c.Prepare()
	return c
}

// Rules returns a defensive copy of the exception rules.
func (c *ExceptionConfig) Rules() []ExceptionRule {
	if c == nil {
		return nil
	}
	return slices.Clone(c.rules)
}

// MarshalJSON writes the rules, in file order. Without it the unexported
// rules marshal to {}, and the assessment cache key would ignore them.
func (c *ExceptionConfig) MarshalJSON() ([]byte, error) {
	return json.Marshal(c.rules)
}

// ShouldExcept checks if a specific control+asset pair should be excepted.
// Returns the matched rule when exception applies; otherwise nil.
// Thread-safe via sync.Once.
func (c *ExceptionConfig) ShouldExcept(controlID kernel.ControlID, assetID asset.ID, now time.Time) *ExceptionRule {
	if c == nil || len(c.rules) == 0 {
		return nil
	}
	c.Prepare()

	for _, rule := range c.index[controlID] {
		if !rule.matches(assetID) {
			continue
		}
		if rule.Expires.IsExpired(now) {
			continue
		}
		return rule
	}
	return nil
}

// Prepare indexes the rules for efficient O(1) control ID lookups.
// Thread-safe and idempotent via sync.Once.
func (c *ExceptionConfig) Prepare() {
	if c == nil {
		return
	}
	c.once.Do(func() {
		c.index = make(map[kernel.ControlID][]*ExceptionRule, len(c.rules))
		for i := range c.rules {
			rule := &c.rules[i]
			c.index[rule.ControlID] = append(c.index[rule.ControlID], rule)
		}
	})
}
