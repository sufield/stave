package main

import (
	"database/sql"
	json "encoding/json/v2"
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

const schemaVersion = 2

// Principal is a user or a role with every statement that applies to it.
type Principal struct {
	ARN, Name, Kind string // Kind: user | role
	Identity        []Statement
	Bounded         bool
	Boundary        []Statement
	Trust           []Trust  // of a role
	Groups          []string // of a user
	Policies        []string // customer-managed, attached to it or to its groups
}

type Snapshot struct {
	Account    string
	Principals []Principal // by ARN
	Groups     []string
	Switchable map[string]bool // policies with another version that gives more
}

var columns = []struct {
	table string
	names []string
}{
	{"_snapshot_meta", []string{"captured_at", "account_id", "schema_version"}},
	{"iam_user", []string{"arn", "name", "groups", "inline_policies", "attached_policy_arns", "permissions_boundary_arn"}},
	{"iam_role", []string{"arn", "name", "assume_role_policy", "inline_policies", "attached_policy_arns", "permissions_boundary_arn"}},
	{"iam_group", []string{"arn", "inline_policies", "attached_policy_arns"}},
	{"iam_policy", []string{"arn", "policy"}},
	{"iam_policy_version", []string{"policy_arn", "version_id", "is_default", "document"}},
}

func readSnapshot(path string) (*Snapshot, error) {
	snap, err := readDatabase(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return snap, nil
}

func openReadOnly(path string) (*sql.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro&immutable=1"}
	return sql.Open("sqlite3", dsn.String())
}

func readDatabase(path string) (*Snapshot, error) {
	db, err := openReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	for _, c := range columns {
		if err := checkTable(db, c.table, c.names...); err != nil {
			return nil, err
		}
	}
	now, account, err := readMeta(db)
	if err != nil {
		return nil, err
	}
	r := reader{now: now, policies: map[string][]Statement{}, groups: map[string]group{}, switchable: map[string]bool{}}
	if err := r.readPolicies(db); err != nil {
		return nil, err
	}
	if err := r.readVersions(db); err != nil {
		return nil, err
	}
	if err := r.readGroups(db); err != nil {
		return nil, err
	}
	snap := &Snapshot{Account: account, Groups: slices.Sorted(maps.Keys(r.groups)), Switchable: r.switchable}
	for _, q := range []struct{ kind, query string }{
		{"user", `SELECT arn, name, "groups", inline_policies, attached_policy_arns, permissions_boundary_arn, NULL FROM iam_user ORDER BY arn`},
		{"role", `SELECT arn, name, NULL, inline_policies, attached_policy_arns, permissions_boundary_arn, assume_role_policy FROM iam_role ORDER BY arn`},
	} {
		rows, err := textRows(db, q.query, 7)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			p, err := r.principal(q.kind, row)
			if err != nil {
				return nil, err
			}
			snap.Principals = append(snap.Principals, p)
		}
	}
	slices.SortFunc(snap.Principals, func(a, b Principal) int { return strings.Compare(a.ARN, b.ARN) })
	return snap, nil
}

func checkTable(db *sql.DB, table string, names ...string) error {
	rows, err := textRows(db, `SELECT name FROM pragma_table_info('`+table+`')`, 1)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return fmt.Errorf("no table %s", table)
	}
	for _, name := range names {
		if !slices.ContainsFunc(rows, func(r []string) bool { return r[0] == name }) {
			return fmt.Errorf("no column %s.%s", table, name)
		}
	}
	return nil
}

func readMeta(db *sql.DB) (now time.Time, account string, err error) {
	rows, err := textRows(db, `SELECT schema_version, captured_at, account_id FROM _snapshot_meta`, 3)
	if err != nil {
		return now, "", err
	}
	if len(rows) != 1 {
		return now, "", fmt.Errorf("_snapshot_meta has %d rows, want 1", len(rows))
	}
	if v := rows[0][0]; v != fmt.Sprint(schemaVersion) {
		return now, "", fmt.Errorf("schema_version is %q, want %d", v, schemaVersion)
	}
	if now, err = time.Parse(time.RFC3339, rows[0][1]); err != nil {
		return now, "", fmt.Errorf("captured_at: %w", err)
	}
	if rows[0][2] == "" {
		return now, "", fmt.Errorf("_snapshot_meta.account_id is empty")
	}
	return now, rows[0][2], nil
}

// textRows reads every row as text. NULL is "".
func textRows(db *sql.DB, query string, width int) ([][]string, error) {
	rows, err := db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]string
	for rows.Next() {
		cells, to := make([]sql.NullString, width), make([]any, width)
		for i := range cells {
			to[i] = &cells[i]
		}
		if err := rows.Scan(to...); err != nil {
			return nil, err
		}
		row := make([]string, width)
		for i, c := range cells {
			row[i] = c.String
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

type reader struct {
	now      time.Time
	policies map[string][]Statement // by policy ARN
	groups   map[string]group       // by group ARN
	// Every customer-managed policy with a version in the snapshot. True: one
	// that is not the default gives more than the default does.
	switchable map[string]bool
}

type group struct {
	statements []Statement
	policies   []string
}

func (r *reader) readPolicies(db *sql.DB) error {
	rows, err := textRows(db, `SELECT arn, policy FROM iam_policy`, 2)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if r.policies[row[0]], err = parsePolicy(row[0], row[1], r.now); err != nil {
			return err
		}
	}
	return nil
}

func (r *reader) readVersions(db *sql.DB) error {
	rows, err := textRows(db, `SELECT policy_arn, version_id, is_default, document FROM iam_policy_version`, 4)
	if err != nil {
		return err
	}
	for _, row := range rows {
		arn := row[0]
		statements, err := parsePolicy(arn+" "+row[1], row[3], r.now)
		if err != nil {
			return err
		}
		current, err := r.policy("iam_policy_version", arn)
		if err != nil {
			return err
		}
		r.switchable[arn] = r.switchable[arn] || row[2] != "1" && givesMore(statements, current)
	}
	return nil
}

func (r *reader) readGroups(db *sql.DB) error {
	rows, err := textRows(db, `SELECT arn, inline_policies, attached_policy_arns FROM iam_group`, 3)
	if err != nil {
		return err
	}
	for _, row := range rows {
		var g group
		if g.statements, g.policies, err = r.ownStatements(row[0], row[1], row[2]); err != nil {
			return err
		}
		r.groups[row[0]] = g
	}
	return nil
}

func (r *reader) principal(kind string, row []string) (Principal, error) {
	p := Principal{ARN: row[0], Name: row[1], Kind: kind}
	statements, policies, err := r.ownStatements(p.ARN, row[3], row[4])
	if err != nil {
		return p, err
	}
	var groups []struct{ Arn string }
	if err := readList(row[2], &groups); err != nil {
		return p, fmt.Errorf("groups of %s: %w", p.ARN, err)
	}
	for _, g := range groups {
		fromGroup, ok := r.groups[g.Arn]
		if !ok {
			return p, fmt.Errorf("%s is in group %q, which is not in iam_group", p.ARN, g.Arn)
		}
		statements = append(statements, fromGroup.statements...)
		policies = append(policies, fromGroup.policies...)
		p.Groups = append(p.Groups, g.Arn)
	}
	slices.Sort(policies)
	p.Policies = slices.Compact(policies)
	userName := p.Name
	if kind == "role" {
		userName = ""
		if p.Trust, err = parseTrust("(trust) "+p.ARN, row[6], r.now); err != nil {
			return p, err
		}
	}
	for _, s := range statements {
		p.Identity = append(p.Identity, s.bind(userName))
	}
	if boundary := row[5]; boundary != "" && broken != "boundary" {
		statements, err := r.policy(p.ARN, boundary)
		if err != nil {
			return p, err
		}
		p.Bounded = true
		for _, s := range statements {
			p.Boundary = append(p.Boundary, s.bind(userName))
		}
	}
	return p, nil
}

// ownStatements reads the inline and attached policies of a user, role or
// group, and names the attached ones that are customer-managed.
func (r *reader) ownStatements(owner, inline, attached string) (out []Statement, managed []string, err error) {
	var policies []struct {
		PolicyName     string
		PolicyDocument any
	}
	if err := readList(inline, &policies); err != nil {
		return nil, nil, fmt.Errorf("inline policies of %s: %w", owner, err)
	}
	for _, p := range policies {
		statements, err := parseDocument(owner+"/inline/"+p.PolicyName, p.PolicyDocument, r.now)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, statements...)
	}
	var arns []string
	if err := readList(attached, &arns); err != nil {
		return nil, nil, fmt.Errorf("attached policies of %s: %w", owner, err)
	}
	for _, arn := range arns {
		statements, err := r.policy(owner, arn)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, statements...)
		if strings.HasPrefix(arn, "arn:aws:iam::aws:") {
			continue
		}
		if _, ok := r.switchable[arn]; !ok {
			return nil, nil, fmt.Errorf("%s uses policy %q, which has no version in iam_policy_version", owner, arn)
		}
		managed = append(managed, arn)
	}
	return out, managed, nil
}

func (r *reader) policy(owner, arn string) ([]Statement, error) {
	statements, ok := r.policies[arn]
	if !ok {
		return nil, fmt.Errorf("%s uses policy %q, which is not in iam_policy", owner, arn)
	}
	return statements, nil
}

// readList reads a JSON list; a NULL column is an empty one.
func readList(text string, to any) error {
	if text == "" {
		return nil
	}
	return json.Unmarshal([]byte(text), to)
}
