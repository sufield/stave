package main

import (
	json "encoding/json/v2" // rejects a repeated key at any depth
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const assumeRole = "sts:assumerole"

// broken names one rule to get wrong. Only mutants_test.go sets it, to prove
// that the gate notices.
var broken string

// Statement is one policy statement. One that can never apply is dropped when it
// is read: its condition cannot hold, or its Action or Resource list is empty.
// The ID keeps the index of the document.
type Statement struct {
	ID                     string // <policy>#<index from 0>
	Allow                  bool
	NotAction, NotResource bool
	Actions                []string // patterns, lower case
	Resources              []string // patterns
	Undecided              []string // conditions and variables the snapshot cannot decide
	hasVariables           bool     // Version 2012-10-17: ${...} in Resources is a variable
}

// parsePolicy reads an identity policy or a boundary: JSON, or URL-encoded JSON.
func parsePolicy(name, text string, now time.Time) ([]Statement, error) {
	doc, err := parseJSON(name, text)
	if err != nil {
		return nil, err
	}
	return parseDocument(name, doc, now)
}

func parseJSON(name, text string) (doc any, err error) {
	if strings.HasPrefix(text, "%") {
		plain, err := url.PathUnescape(text) // not QueryUnescape: a + is a +
		if err != nil {
			return nil, fmt.Errorf("policy %s: %w", name, err)
		}
		text = plain
	}
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return nil, fmt.Errorf("policy %s: %w", name, err)
	}
	return doc, nil
}

func parseDocument(name string, doc any, now time.Time) ([]Statement, error) {
	items, version, err := documentStatements(name, doc)
	if err != nil {
		return nil, err
	}
	var out []Statement
	for i, item := range items {
		s, holds, err := parseStatement(item, now)
		if err != nil {
			return nil, fmt.Errorf("policy %s: statement %d: %w", name, i, err)
		}
		if !holds || broken == "deny" && !s.Allow || broken == "notaction" && s.NotAction {
			continue
		}
		s.ID = fmt.Sprintf("%s#%d", name, i)
		s.hasVariables = version == "2012-10-17"
		out = append(out, s)
	}
	return out, nil
}

// documentStatements returns the statements unread. Version may be absent; it
// then means 2008-10-17, which has no variables.
func documentStatements(name string, doc any) (items []any, version any, err error) {
	d, err := object(doc, "Version", "Id", "Statement")
	if err != nil {
		return nil, nil, fmt.Errorf("policy %s: %w", name, err)
	}
	version, given := d["Version"]
	if given && version != "2012-10-17" && version != "2008-10-17" {
		return nil, nil, fmt.Errorf("policy %s: unknown Version %v", name, version)
	}
	items, isList := d["Statement"].([]any)
	if !isList {
		items = []any{d["Statement"]}
	}
	return items, version, nil
}

// parseStatement also reports whether the statement can ever apply.
func parseStatement(item any, now time.Time) (s Statement, applies bool, err error) {
	m, err := object(item, "Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Condition")
	if err != nil {
		return s, false, err
	}
	holds, err := s.readCommon(m, now)
	if err != nil {
		return s, false, err
	}
	s.Resources, s.NotResource, err = oneOf(m, "Resource", "NotResource")
	if broken == "resource" {
		s.Resources, s.NotResource = []string{"*"}, false
	}
	return s, holds && len(s.Actions) > 0 && len(s.Resources) > 0, err
}

// readCommon reads what identity and trust policies share.
func (s *Statement) readCommon(m map[string]any, now time.Time) (holds bool, err error) {
	switch m["Effect"] {
	case "Allow":
		s.Allow = true
	case "Deny":
	default:
		return false, fmt.Errorf("unknown Effect %v", m["Effect"])
	}
	if s.Actions, s.NotAction, err = oneOf(m, "Action", "NotAction"); err != nil {
		return false, err
	}
	for i, a := range s.Actions {
		s.Actions[i] = strings.ToLower(a)
	}
	holds = true
	if c, given := m["Condition"]; given && broken != "conditions" {
		s.Undecided, holds, err = readCondition(c, now)
	}
	return holds, err
}

// coversAction ignores the resource and the effect.
func (s Statement) coversAction(action string) bool {
	return slices.ContainsFunc(s.Actions, func(p string) bool { return globMatch(p, action) }) != s.NotAction
}

func globMatch(pattern, text string) bool {
	return regexp.MustCompile(`(?s)^(?:` + factRegex(pattern) + `)$`).MatchString(text)
}

// isAdmin: ALREADY_ADMIN, from the policy text, the same for both passes.
// Anyone it leaves out gets ordinary verdicts, which can only report too much.
func (p Principal) isAdmin() bool {
	return allowsEverything(p.Identity) && (!p.Bounded || broken == "admin boundary" || allowsEverything(p.Boundary))
}

func allowsEverything(statements []Statement) bool {
	found := false
	for _, s := range statements {
		if !s.Allow {
			if broken == "admin deny" {
				continue
			}
			return false
		}
		found = found || len(s.Undecided) == 0 &&
			!s.NotAction && slices.Contains(s.Actions, "*") &&
			!s.NotResource && slices.Contains(s.Resources, "*")
	}
	return found
}

// object checks that v is a JSON object with no other keys than these.
func object(v any, keys ...string) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("want a JSON object, got %T", v)
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if !slices.Contains(keys, k) {
			return nil, fmt.Errorf("unknown key %q", k)
		}
	}
	return m, nil
}

// oneOf reads key or notKey. A statement must have exactly one of them.
func oneOf(m map[string]any, key, notKey string) (values []string, isNot bool, err error) {
	v, has := m[key]
	n, hasNot := m[notKey]
	if has == hasNot {
		return nil, false, fmt.Errorf("want either %s or %s", key, notKey)
	}
	if hasNot {
		key, v = notKey, n
	}
	values, err = stringList(v)
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", key, err)
	}
	if hasNot && len(values) == 0 {
		return nil, false, fmt.Errorf("%s: the list is empty", key)
	}
	return values, hasNot, nil
}

// stringList reads one string or a list of them.
func stringList(v any) ([]string, error) {
	items, isList := v.([]any)
	if !isList {
		items = []any{v}
	}
	var out []string
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("want a string, got %T", item)
		}
		out = append(out, s)
	}
	return out, nil
}

// readCondition decides what the snapshot can decide: aws:TokenIssueTime, with
// the time of the snapshot as the time of the token. Every part must hold, so
// one part that cannot settles it, whatever the undecided ones say.
func readCondition(c any, now time.Time) (undecided []string, holds bool, err error) {
	operators, ok := c.(map[string]any)
	if !ok {
		return nil, false, fmt.Errorf("Condition: want a JSON object, got %T", c)
	}
	holds = true
	for _, op := range slices.Sorted(maps.Keys(operators)) {
		keys, ok := operators[op].(map[string]any)
		if !ok {
			return nil, false, fmt.Errorf("Condition %s: want a JSON object, got %T", op, operators[op])
		}
		for _, key := range slices.Sorted(maps.Keys(keys)) {
			if isTrue, decided := readDate(op, key, keys[key], now); decided {
				holds = holds && isTrue
				continue
			}
			value, err := json.Marshal(keys[key], json.Deterministic(true))
			if err != nil {
				return nil, false, err
			}
			undecided = append(undecided, fmt.Sprintf("%s %s %s", op, key, value))
		}
	}
	return undecided, holds, nil
}

// readDate compares now with the dates; one that matches is enough.
func readDate(op, key string, value any, now time.Time) (isTrue, decided bool) {
	if !strings.EqualFold(key, "aws:TokenIssueTime") || op != "DateLessThan" && op != "DateGreaterThan" {
		return false, false
	}
	dates, err := stringList(value)
	if err != nil || len(dates) == 0 {
		return false, false
	}
	for _, d := range dates {
		t, err := time.Parse(time.RFC3339, d)
		if err != nil {
			return false, false
		}
		isTrue = isTrue || op == "DateLessThan" && now.Before(t) || op == "DateGreaterThan" && now.After(t)
	}
	return isTrue, true
}

var variable = regexp.MustCompile(`\$\{[^}]*\}`)

// bind fills in ${aws:username}. For a role userName is "": a role session has
// no user name, so a pattern with it matches nothing. Any other variable
// makes the statement undecided. An undecided statement is only ever used where
// it might match, so such a variable matches any text in Resource, and its
// pattern excludes nothing in NotResource.
func (s Statement) bind(userName string) Statement {
	if !s.hasVariables {
		return s
	}
	var resources []string
	undecided := slices.Clone(s.Undecided)
	for _, r := range s.Resources {
		if userName == "" && strings.Contains(r, "${aws:username}") {
			continue
		}
		unknown := false
		r = variable.ReplaceAllStringFunc(r, func(v string) string {
			if v == "${aws:username}" {
				return userName
			}
			unknown = true
			undecided = append(undecided, v)
			return "*"
		})
		if !unknown || !s.NotResource {
			resources = append(resources, r)
		}
	}
	s.Resources, s.Undecided = resources, undecided
	return s
}

// Trust is a statement of a role's trust policy that is about sts:AssumeRole.
type Trust struct {
	ID            string // <role>#<index from 0>
	Allow         bool
	Anyone        bool // Principal "*" or {"AWS": "*"}
	AWS, Services []string
	Undecided     []string
}

func parseTrust(name, text string, now time.Time) ([]Trust, error) {
	doc, err := parseJSON(name, text)
	if err != nil {
		return nil, err
	}
	items, _, err := documentStatements(name, doc)
	if err != nil {
		return nil, err
	}
	var out []Trust
	for i, item := range items {
		t, counts, err := parseTrustStatement(item, now)
		if err != nil {
			return nil, fmt.Errorf("policy %s: statement %d: %w", name, i, err)
		}
		if counts {
			t.ID = fmt.Sprintf("%s#%d", name, i)
			out = append(out, t)
		}
	}
	return out, nil
}

// parseTrustStatement also reports whether the statement can hold and is about
// sts:AssumeRole.
func parseTrustStatement(item any, now time.Time) (t Trust, counts bool, err error) {
	// Not NotPrincipal: AWS does not support it in a trust policy.
	m, err := object(item, "Sid", "Effect", "Principal", "Action", "NotAction", "Condition")
	if err != nil {
		return t, false, err
	}
	var s Statement
	holds, err := s.readCommon(m, now)
	if err != nil {
		return t, false, err
	}
	t.Allow, t.Undecided = s.Allow, s.Undecided
	counts = holds && s.coversAction(assumeRole)
	principal := m["Principal"]
	if principal == "*" {
		t.Anyone = true
		return t, counts, nil
	}
	kinds, err := object(principal, "AWS", "Service", "Federated", "CanonicalUser")
	if err != nil {
		return t, false, fmt.Errorf("Principal: %w", err)
	}
	for kind, v := range kinds {
		values, err := stringList(v)
		if err != nil {
			return t, false, fmt.Errorf("Principal %s: %w", kind, err)
		}
		switch kind {
		case "AWS":
			t.AWS, t.Anyone = values, slices.Contains(values, "*")
		case "Service":
			t.Services = values
		}
	}
	return t, counts, nil
}

// trustedAs says how the role lets p assume it: "named" by its ARN, "root"
// through the account, both, or not at all.
func (r Principal) trustedAs(p Principal, account string, certain bool) []string {
	return r.matchTrust(certain, func(t Trust) string { return t.names(p, account) })
}

func (t Trust) names(p Principal, account string) (how string) {
	switch {
	case slices.Contains(t.AWS, p.ARN):
		return "named"
	case t.Anyone, slices.Contains(t.AWS, account), slices.Contains(t.AWS, "arn:aws:iam::"+account+":root"):
		return "root"
	}
	return ""
}

// admits says whether an AWS service can use the role.
func (r Principal) admits(service string, certain bool) bool {
	if broken == "service: every" || broken == "service: none" {
		return broken == "service: every"
	}
	return r.matchTrust(certain, func(t Trust) string { return t.namesService(service) }) != nil
}

func (t Trust) namesService(service string) (how string) {
	if t.Anyone || slices.Contains(t.Services, service+".amazonaws.com") {
		return "service"
	}
	return ""
}

// matchTrust collects what match says of the Allow statements, or nothing if a
// Deny matches. An undecided Allow counts only in the possible pass, an
// undecided Deny only in the certain one.
func (r Principal) matchTrust(certain bool, match func(Trust) string) []string {
	var out []string
	for _, t := range r.Trust {
		how := match(t)
		if how == "" || len(t.Undecided) > 0 && t.Allow == certain {
			continue
		}
		if !t.Allow {
			if broken == "trust deny" {
				continue
			}
			return nil
		}
		if !slices.Contains(out, how) {
			out = append(out, how)
		}
	}
	return out
}

// givesMore: the version has an Allow that current does not cover, or lacks a
// Deny that current has. It compares the text, so it can only say yes too often.
func givesMore(version, current []Statement) bool {
	return broken == "versions" || !covers(current, version, true) || !covers(version, current, false)
}

// covers: each action and resource of every Allow (or Deny) in narrow is in one
// statement of wide that has no other condition.
func covers(wide, narrow []Statement, allow bool) bool {
	for _, n := range narrow {
		if n.Allow != allow {
			continue
		}
		for _, a := range n.Actions {
			for _, res := range n.Resources {
				if !slices.ContainsFunc(wide, func(w Statement) bool {
					return w.Allow == allow &&
						(len(w.Undecided) == 0 || slices.Equal(w.Undecided, n.Undecided)) &&
						(w.hasVariables == n.hasVariables || !strings.Contains(res+strings.Join(w.Resources, ""), "${")) &&
						includes(w.Actions, w.NotAction, n.Actions, n.NotAction, a) &&
						includes(w.Resources, w.NotResource, n.Resources, n.NotResource, res)
				}) {
					return false
				}
			}
		}
	}
	return true
}

// includes: wide matches everything that the narrow pattern one does. For a
// NotAction or NotResource it only knows "*" and the very same list.
func includes(wide []string, wideNot bool, narrow []string, narrowNot bool, one string) bool {
	if wideNot || narrowNot {
		return !wideNot && slices.Contains(wide, "*") || wideNot && narrowNot && slices.Equal(wide, narrow)
	}
	return slices.ContainsFunc(wide, func(w string) bool {
		// A ? in wide must not match a * in narrow, which can be longer.
		return w == one || globMatch(w, one) && !(strings.Contains(w, "?") && strings.Contains(one, "*"))
	})
}
