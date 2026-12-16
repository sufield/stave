package smtquery

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// -update rewrites the golden documents. Then pipe each one into a solver
// yourself and record the answers in testdata/answers.txt:
//
//	z3 -in < testdata/<query>.smt2
var update = flag.Bool("update", false, "rewrite testdata/*.smt2 goldens")

const (
	alice  = "arn:aws:iam::111111111111:user/alice"
	hop    = "arn:aws:iam::111111111111:role/hop"
	reader = "arn:aws:iam::111111111111:role/reader"
	vault  = "arn:aws:s3:::vault"
	objs   = "arn:aws:s3:::vault/*"
)

// identityExports gives alice an identity policy that allows GetObject
// on three buckets: vault, whose account the snapshot does not record;
// ledger, recorded in alice's account; and partner, recorded in another.
func identityExports() *Exports {
	return &Exports{Policies: &PolicyExport{
		IdentityPolicies: []PolicyDocument{{SourceAssetID: alice, PolicyType: "identity", Statements: []PolicyStatement{
			{Sid: "Read", Effect: "Allow", Actions: []string{"s3:GetObject"}, Resources: []string{objs, ledgerObjs, partnerObjs}},
		}}},
		ResourceAccounts: map[string]string{
			"arn:aws:s3:::ledger":  "111111111111",
			"arn:aws:s3:::partner": "222222222222",
		},
	}}
}

// assumeByIdentityExports gives alice an identity policy allowing her to
// assume reader, whose trust policy trusts only hop.
func assumeByIdentityExports() *Exports {
	return &Exports{Policies: &PolicyExport{
		IdentityPolicies: []PolicyDocument{{SourceAssetID: alice, PolicyType: "identity", Statements: []PolicyStatement{
			{Sid: "AssumeReader", Effect: "Allow", Actions: []string{"sts:AssumeRole"}, Resources: []string{reader}},
		}}},
		TrustPolicies: []TrustDocument{{SourceAssetID: reader, Statements: []PolicyStatement{
			{Sid: "Trust", Effect: "Allow", Principals: []string{"AWS:" + hop}, Actions: []string{"sts:AssumeRole"}},
		}}},
	}}
}

const (
	ledgerObjs  = "arn:aws:s3:::ledger/*"
	partnerObjs = "arn:aws:s3:::partner/*"
)

// trustDenyExports is a two-hop trust chain (alice -> hop -> reader), a
// GetObject grant to reader, and a delete Allow for alice that a Deny
// overrides.
func trustDenyExports() *Exports {
	trust := func(role, trusted string) TrustDocument {
		return TrustDocument{SourceAssetID: role, Statements: []PolicyStatement{{
			Sid: "Trust", Effect: "Allow", Principals: []string{"AWS:" + trusted}, Actions: []string{"sts:AssumeRole"},
		}}}
	}
	return &Exports{
		Policies: &PolicyExport{
			ResourcePolicies: []PolicyDocument{{SourceAssetID: vault, PolicyType: "s3_bucket", Statements: []PolicyStatement{
				{Sid: "ReaderGet", Effect: "Allow", Principals: []string{"AWS:" + reader}, Actions: []string{"s3:GetObject"}, Resources: []string{objs}},
				{Sid: "AliceDelete", Effect: "Allow", Principals: []string{"AWS:" + alice}, Actions: []string{"s3:DeleteObject"}, Resources: []string{objs}},
				{Sid: "NoDelete", Effect: "Deny", Principals: []string{"*"}, Actions: []string{"s3:DeleteObject"}, Resources: []string{objs}},
			}}},
			TrustPolicies: []TrustDocument{trust(hop, alice), trust(reader, hop)},
		},
		Invariants: &InvariantExport{Invariants: []InvariantDefinition{{
			ID: "CTL.TEST.PUBLIC.001",
			Predicate: PredicateExport{Combine: "all", Children: []PredicateExport{
				{Property: "properties.storage.access.public_read", Operator: "eq", Expected: true},
				{Property: "properties.storage.kind", Operator: "ne", Expected: "bucket"},
			}},
		}}},
	}
}

var goldenQueries = []struct {
	file    string // testdata/<file>.smt2
	q       Query
	exports func() *Exports // nil: trustDenyExports
}{
	{"compatibility", Query{Name: "compatibility", Principal: alice, Action: "s3:DeleteObject", Resource: objs}, nil},
	// Granted only to reader: unsat needs the distinct-constant assertions,
	// without which the solver may equate alice with reader.
	{"compatibility-ungranted", Query{Name: "compatibility", Principal: alice, Action: "s3:GetObject", Resource: objs}, nil},
	{"reachability", Query{Name: "reachability", Principal: alice, Resource: objs}, nil},
	{"conflict", Query{Name: "conflict"}, nil},
	{"choke-point", Query{Name: "choke-point", Principal: alice, Resource: objs}, nil},
	{"invariant", Query{Name: "invariant", InvariantID: "CTL.TEST.PUBLIC.001"}, nil},
	// Identity-policy grants: the bucket's account decides, and when the
	// snapshot does not record it the document says Stave can't tell.
	{"compatibility-identity-unknown-account", Query{Name: "compatibility", Principal: alice, Action: "s3:GetObject", Resource: objs}, identityExports},
	{"compatibility-identity-same-account", Query{Name: "compatibility", Principal: alice, Action: "s3:GetObject", Resource: ledgerObjs}, identityExports},
	{"compatibility-identity-cross-account", Query{Name: "compatibility", Principal: alice, Action: "s3:GetObject", Resource: partnerObjs}, identityExports},
	// Assuming a role needs its trust policy; an identity policy alone does not do it.
	{"compatibility-identity-assume-role", Query{Name: "compatibility", Principal: alice, Action: "sts:AssumeRole", Resource: reader}, assumeByIdentityExports},
}

func write(t *testing.T, e *Exports, q Query) (string, error) {
	t.Helper()
	m, err := Compile(e)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	var buf bytes.Buffer
	err = Write(&buf, m, q)
	return buf.String(), err
}

// TestWrite_Golden pins each query's document byte for byte, and checks
// that the solver answers recorded in testdata/answers.txt were recorded
// against exactly this document.
func TestWrite_Golden(t *testing.T) {
	answers := map[string][2]string{} // file -> sha256, answers
	if !*update {
		answers = loadAnswers(t)
	}
	for _, g := range goldenQueries {
		t.Run(g.file, func(t *testing.T) {
			exports := trustDenyExports
			if g.exports != nil {
				exports = g.exports
			}
			got, err := write(t, exports(), g.q)
			if err != nil {
				t.Fatalf("Write: %v", err)
			}
			path := filepath.Join("testdata", g.file+".smt2")
			if *update {
				if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Skip("golden rewritten; pipe it into a solver and record the answers in testdata/answers.txt")
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Fatalf("%s: output changed; rerun with -update if intended, then re-record answers.txt", path)
			}
			sum := sha256.Sum256(want)
			rec, ok := answers[g.file+".smt2"]
			if !ok {
				t.Fatalf("answers.txt has no entry for %s.smt2", g.file)
			}
			if rec[0] != hex.EncodeToString(sum[:]) {
				t.Fatalf("answers.txt was recorded against a different %s.smt2; pipe it into a solver again and update the entry", g.file)
			}
			if lines := strings.Count(got, "\n(check-sat)\n"); lines != len(strings.Split(rec[1], ",")) {
				t.Fatalf("%s.smt2 has %d check-sat blocks but answers.txt records %q", g.file, lines, rec[1])
			}
		})
	}
}

// loadAnswers reads "<file> <sha256> <answer,answer,...>" lines.
func loadAnswers(t *testing.T) map[string][2]string {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "answers.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string][2]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			t.Fatalf("answers.txt: bad line %q", line)
		}
		out[fields[0]] = [2]string{fields[1], fields[2]}
	}
	return out
}

func TestWrite_UnmodeledWritesNothing(t *testing.T) {
	for _, q := range []Query{
		{Name: "compatibility", Principal: "arn:aws:iam::999999999999:user/nobody", Action: "s3:GetObject", Resource: objs},
		{Name: "reachability", Principal: alice, Resource: "arn:aws:s3:::other"},
		{Name: "choke-point", Principal: alice, Resource: "arn:aws:s3:::other"},
		{Name: "invariant", InvariantID: "CTL.MISSING.001"},
	} {
		got, err := write(t, trustDenyExports(), q)
		var unmodeled *UnmodeledError
		if !errors.As(err, &unmodeled) {
			t.Errorf("%s: err = %v, want UnmodeledError", q.Name, err)
		}
		if got != "" {
			t.Errorf("%s: wrote %d bytes for an unmodeled query, want none", q.Name, len(got))
		}
	}
}

// A '|' or '\' has no SMT-LIB symbol form; emitting it would let snapshot
// text rewrite the solver input, so Compile must refuse.
func TestCompile_RejectsUnrepresentableNames(t *testing.T) {
	e := trustDenyExports()
	e.Policies.ResourcePolicies[0].Statements[0].Principals = []string{"AWS:arn:aws:iam::1:user/x|) (assert false) (|"}
	if _, err := Compile(e); err == nil || !strings.Contains(err.Error(), "cannot be written as SMT-LIB symbols") {
		t.Fatalf("Compile err = %v, want a rejection", err)
	}
}

// A statement Sid reaches comments and labels; a newline in it must not
// start a new line of solver input.
func TestWrite_FlattensNewlinesInSnapshotText(t *testing.T) {
	e := trustDenyExports()
	e.Policies.ResourcePolicies[0].Statements[0].Sid = "x\n(assert false)\n"
	for _, g := range goldenQueries {
		if g.exports != nil {
			continue // these queries name resources only their own exports have
		}
		got, err := write(t, e, g.q)
		if err != nil {
			t.Fatalf("%s: %v", g.file, err)
		}
		for _, line := range strings.Split(got, "\n") {
			if strings.HasPrefix(line, "(assert false)") {
				t.Fatalf("%s: snapshot text became a line of solver input:\n%s", g.file, got)
			}
		}
	}
}

func TestMatchPattern(t *testing.T) {
	for _, c := range []struct {
		value, pattern string
		want           bool
	}{
		{"s3:GetObject", "s3:GetObject", true},
		{"s3:GetObject", "s3:Get*", true},
		{"s3:PutObject", "s3:Get*", false},
		{"arn:aws:s3:::b/k", "arn:aws:s3:::b/*", true},
		{"arn:aws:s3:::b/x/y.txt", "arn:aws:s3:::b/*/*.txt", true},
		{"arn:aws:s3:::b/x/y.csv", "arn:aws:s3:::b/*/*.txt", false},
		{"arn:aws:s3:::b/x/y.txt.bak", "arn:aws:s3:::b/*/*.txt", true}, // multi-star: parts in order, end not anchored
		{"anything", "*", true},
		{"s3:GetObject", "s3:Put*", false},
	} {
		if got := matchPattern(c.value, c.pattern); got != c.want {
			t.Errorf("matchPattern(%q, %q) = %v, want %v", c.value, c.pattern, got, c.want)
		}
	}
}

func TestPrincipalKey(t *testing.T) {
	for in, want := range map[string]string{
		"AWS:222222222222":                   "arn:aws:iam::222222222222:root",
		"222222222222":                       "arn:aws:iam::222222222222:root",
		"AWS:arn:aws:iam::222222222222:root": "arn:aws:iam::222222222222:root",
		"AWS:" + alice:                       alice,
		"Service:lambda.amazonaws.com":       "lambda.amazonaws.com",
		"*":                                  "*",
		"22222222222":                        "22222222222", // 11 digits: not an account ID
		"AWS:22222222222a":                   "22222222222a",
	} {
		if got := principalKey(in); got != want {
			t.Errorf("principalKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// A grant to a bare account ID and one to that account's root ARN name
// the same principal: they must share one constant, or the distinct
// assertion would make the grant miss a query that spells it the other way.
func TestWrite_BareAccountIDIsRootARN(t *testing.T) {
	const root = "arn:aws:iam::222222222222:root"
	e := &Exports{Policies: &PolicyExport{ResourcePolicies: []PolicyDocument{{
		SourceAssetID: vault, PolicyType: "s3_bucket",
		Statements: []PolicyStatement{
			{Sid: "Bare", Effect: "Allow", Principals: []string{"AWS:222222222222"}, Actions: []string{"s3:GetObject"}, Resources: []string{objs}},
			{Sid: "Arn", Effect: "Allow", Principals: []string{"AWS:" + root}, Actions: []string{"s3:PutObject"}, Resources: []string{objs}},
		},
	}}}}
	for _, principal := range []string{root, "222222222222"} {
		got, err := write(t, e, Query{Name: "compatibility", Principal: principal, Action: "s3:GetObject", Resource: objs})
		if err != nil {
			t.Fatalf("principal %q: %v", principal, err)
		}
		if n := strings.Count(got, "(declare-const |p:"); n != 1 {
			t.Errorf("principal %q: %d principal constants, want 1:\n%s", principal, n, got)
		}
	}
}

func TestWrite_AssertsDistinctConstants(t *testing.T) {
	got, err := write(t, trustDenyExports(), Query{Name: "conflict"})
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"(assert (distinct |p:", "(assert (distinct |a:", "(assert (distinct |r:"} {
		if !strings.Contains(got, prefix) {
			t.Errorf("missing %s...)", prefix)
		}
	}
	// An absent property must not also equal a value: the "__absent__"
	// sentinel and real literals are distinct.
	e := trustDenyExports()
	e.Invariants.Invariants[0].Predicate.Children[0] = PredicateExport{Property: "properties.storage.kind", Operator: "absent"}
	got, err = write(t, e, Query{Name: "invariant", InvariantID: "CTL.TEST.PUBLIC.001"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "(assert (distinct |str:__absent__| |str:bucket|))") {
		t.Errorf("invariant literals not asserted distinct:\n%s", got)
	}
}

// A KMS key policy's Resource "*" means the key it is attached to, not
// every resource: the account root it names must not gain the bucket.
func TestCompile_KMSKeyPolicyScopedToKey(t *testing.T) {
	const key = "arn:aws:kms:us-east-1:111111111111:key/k1"
	const root = "arn:aws:iam::111111111111:root"
	e := trustDenyExports()
	e.Policies.KMSKeyPolicies = []PolicyDocument{{
		SourceAssetID: key, PolicyType: "kms_key",
		Statements: []PolicyStatement{{Sid: "Root", Effect: "Allow", Principals: []string{"AWS:" + root}, Actions: []string{"kms:*"}, Resources: []string{"*"}}},
	}}
	m, err := Compile(e)
	if err != nil {
		t.Fatal(err)
	}
	var match string
	for _, s := range m.stmts {
		if strings.Contains(s.assertionName, "|kms_key|Root|") {
			match = s.match
		}
	}
	if match == "" {
		t.Fatal("KMS statement not compiled")
	}
	if want := "(= " + paramResource + " " + m.resources[key] + ")"; !strings.Contains(match, want) {
		t.Errorf("KMS statement does not name its key %s:\n%s", want, match)
	}
	if strings.Contains(match, m.resources[objs]) {
		t.Errorf("KMS statement reaches the bucket objects:\n%s", match)
	}
}

// Every hop of a chain is checked: a Deny on assuming the middle role
// breaks the chain even though the trust edge exists.
func TestWrite_ReachabilityChecksEveryHop(t *testing.T) {
	e := trustDenyExports()
	e.Policies.TrustPolicies[1].Statements = append(e.Policies.TrustPolicies[1].Statements, PolicyStatement{
		Sid: "NoHop", Effect: "Deny", Principals: []string{"AWS:" + hop}, Actions: []string{"sts:AssumeRole"},
	})
	got, err := write(t, e, Query{Name: "reachability", Principal: alice, Resource: objs})
	if err != nil {
		t.Fatal(err)
	}
	// The alice -> hop -> reader block must assert the hop -> reader step.
	want := "(access |p:" + hop + "| |a:sts:AssumeRole| |r:" + reader + "| false)"
	if !strings.Contains(got, want) {
		t.Fatalf("chain block does not check the hop %s:\n%s", want, got)
	}
}
