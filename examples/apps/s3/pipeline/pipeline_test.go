package pipeline

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"

	"github.com/sufield/stave/examples/apps/s3/utils"
)

const (
	bad  = "arn:aws:s3:::b-bad"
	good = "arn:aws:s3:::b-good"
	read = "CTL.S3.PUBLIC.001"
	list = "CTL.S3.PUBLIC.LIST.001"

	fixLine = "aws s3api put-public-access-block --region us-east-1 --bucket b-bad --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

	fixBad = `UPDATE s3_bucket SET block_public_acls = 1, block_public_policy = 1, ignore_public_acls = 1, restrict_public_buckets = 1 WHERE name = 'b-bad';`
	// The ACL no longer lets anyone in, but still counts, so an object can have a public one.
	ownACL   = `UPDATE s3_bucket SET acl = (SELECT acl FROM s3_bucket WHERE name = 'b-good') WHERE name = 'b-bad';`
	noPolicy = `UPDATE s3_bucket SET policy = NULL WHERE name = 'b-bad';`
	// The good bucket is still private, but its objects may not be.
	goodUnsure = `UPDATE s3_bucket SET ignore_public_acls = 0, object_ownership_controls = '{"Rules":[{"ObjectOwnership":"ObjectWriter"}]}' WHERE name = 'b-good';`
)

// evaluateSample runs Run's steps after collect on testdata/sample.sql changed
// by edit, and returns the database's path.
func evaluateSample(t *testing.T, edit string) (path string, _ Result, err error) {
	t.Helper()
	ctx := t.Context()
	sample, err := os.ReadFile("testdata/sample.sql")
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "sample.db")
	db, err := utils.CreateDatabase(ctx, "sqlite3", path, schema)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(string(sample) + edit); err != nil {
		return path, Result{}, err
	}
	settings := utils.Settings{ControlPrefix: "CTL.S3.", Controls: []string{read, list}}
	result, err := analyze(ctx, db, settings, "111122223333", "arn:aws:iam::111122223333:user/admin")
	return path, result, err
}

// query returns the rows of a one-column query, one per line.
func query(t *testing.T, path, q string) string {
	t.Helper()
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var got string
	if err := db.QueryRow(`SELECT coalesce(group_concat(line, char(10)), '') FROM (` + q + `)`).Scan(&got); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return got
}

// screen is what the program prints before the fix. Every screen must be
// easy to read: no ARN or control ID, and 80 columns, commands aside.
func screen(t *testing.T, path string) string {
	t.Helper()
	var b bytes.Buffer
	if err := utils.PrintReport(t.Context(), &b, path); err != nil {
		t.Fatal(err)
	}
	readable(t, b.String())
	return b.String()
}

func readable(t *testing.T, text string) {
	t.Helper()
	t.Log("\n" + text)
	for line := range strings.Lines(text) {
		if strings.Contains(line, "aws ") {
			continue
		}
		if len(strings.TrimSuffix(line, "\n")) > 80 {
			t.Errorf("over 80 columns: %s", line)
		}
		for _, id := range []string{"arn:", "CTL."} {
			if strings.Contains(line, id) {
				t.Errorf("%q in: %s", id, line)
			}
		}
	}
}

// The bad bucket gives both findings and one command. The good one gives
// nothing.
func TestSample(t *testing.T) {
	path, result, err := evaluateSample(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if want := (Result{Problems: 2}); result != want {
		t.Errorf("got %+v, want %+v", result, want)
	}
	for q, want := range map[string]string{
		`SELECT bucket || ' ' || control AS line FROM findings ORDER BY line`:              bad + " " + read + "\n" + bad + " " + list,
		`SELECT control || ' ' || value AS line FROM fixes, json_each(commands)`:           read + " " + fixLine + "\n" + list + " " + fixLine,
		`SELECT DISTINCT value AS line FROM fixes, json_each(closes) ORDER BY fixes.rowid`: read + "\n" + list,
		`SELECT count(*) AS line FROM unchecked`:                                           "0",
	} {
		if got := query(t, path, q); got != want {
			t.Errorf("%s\ngot:\n%s\nwant:\n%s", q, got, want)
		}
	}
	got := query(t, path, `SELECT line FROM details`)
	t.Log("\n" + got)
	for _, want := range []string{
		"  2 buckets collected: 1 at risk, 1 with no problem found\n",
		"  " + bad + "  " + read + "  ",
		"  " + bad + "  " + list + "  ",
		" other S3 controls were not decided",
		"\n  How to fix\n  1. Anyone on the internet can read files in bucket b-bad ",
		"\n     Closes:      " + bad + "  " + read + "\n                  " + bad + "  " + list,
		"\n     Run:         " + fixLine + "\n     Undo:        " + strings.ReplaceAll(fixLine, "true", "false"),
		"\n     Affects:     no other resource\n     Check first: ",
		"The snapshot doesn't have the account-wide Public Access Block.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("details has no %q", want)
		}
	}
	if strings.Contains(got, good) || strings.Count(got, "Run: ") != 1 {
		t.Error("details has the good bucket, or the command more than once")
	}
}

const (
	wantProblems = `PROBLEM  Anyone on the internet can read files in this bucket

  Bucket  b-bad
  Why     They need no AWS login. They get the files through its bucket policy.

PROBLEM  Anyone on the internet can list the files in this bucket

  Bucket  b-bad
  Why     They get the list through its bucket policy and its ACL. It shows the
          names of the files, not their content.

`
	wantFix = `FIX IT

  1. Open the lab shell:
     make shell

  2. Paste this, then type exit:
     ` + fixLine + `

  3. Check that it worked:
     make verify
`
	goodUnchecked = `Could not check: b-good. Its objects can have their own public access, which
this app doesn't read.
`
)

func TestScreen(t *testing.T) {
	const secondBad = `UPDATE s3_bucket SET (block_public_acls, block_public_policy, ignore_public_acls, restrict_public_buckets, object_ownership_controls, acl) = (SELECT 0, 0, 0, 0, object_ownership_controls, acl FROM s3_bucket WHERE name = 'b-bad') WHERE name = 'b-good';`
	twoFixes := strings.Replace(wantFix, fixLine, fixLine+"\n     "+strings.Replace(fixLine, "b-bad", "b-good", 1), 1)
	for _, c := range []struct {
		name, edit string
		want       string
		result     Result
	}{
		{"the lab: two problems, one command", "", wantProblems + wantFix, Result{Problems: 2}},
		{"another bucket is undecided", goodUnsure, wantProblems + wantFix + "\n" + goodUnchecked, Result{Problems: 2, Unchecked: 1}},
		{"no problem, a bucket is undecided", fixBad + goodUnsure, goodUnchecked, Result{Unchecked: 1}},
		{"no problem", fixBad, "", Result{}},
		// The ACL of the second one lets anyone list it, and leaves its objects undecided.
		{"two buckets with a problem", secondBad, wantProblems + `PROBLEM  Anyone on the internet can list the files in this bucket

  Bucket  b-good
  Why     They get the list through its ACL. It shows the names of the files,
          not their content.

` + twoFixes + "\n" + goodUnchecked, Result{Problems: 3, Unchecked: 1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			path, result, err := evaluateSample(t, c.edit)
			if err != nil {
				t.Fatal(err)
			}
			if result != c.result {
				t.Errorf("got %+v, want %+v", result, c.result)
			}
			if got := screen(t, path); got != c.want {
				t.Errorf("want:\n%s", c.want)
			}
		})
	}
}

func TestCompare(t *testing.T) {
	before, _, err := evaluateSample(t, "")
	if err != nil {
		t.Fatal(err)
	}
	const (
		fixed     = "FIXED  Every problem with this bucket is gone\n\n  Bucket      b-bad\n\n  Gone        Anyone can read its files\n  Gone        Anyone can list its files\n"
		unchecked = "\nCould not check: b-bad. Its objects can have their own public access, which this\napp doesn't read.\n"
	)
	for _, c := range []struct {
		name, edit, verdict, screen string
		details                     []string
	}{
		{"fixed", fixBad, utils.Fixed, fixed,
			[]string{"  2 buckets collected: 0 at risk, 2 with no problem found\n", "\nWhat changed\n", "  GONE         " + bad + "  " + read, "  GONE         " + bad + "  " + list}},
		{"not fixed", "", utils.NotFixed,
			"NOT FIXED\n\n  Bucket      b-bad\n\n  Still open  Anyone can read its files\n  Still open  Anyone can list its files\n",
			[]string{"  STILL THERE  " + bad + "  " + read}},
		// The ACL still lets anyone list, so it is not fixed, whatever its objects are.
		{"only the policy is gone", noPolicy, utils.NotFixed,
			"NOT FIXED\n\n  Bucket      b-bad\n\n  Undecided   Anyone can read its files\n  Still open  Anyone can list its files\n" + unchecked, nil},
		{"the policy and the ACL are gone, but its objects are undecided", noPolicy + ownACL, utils.Undecided,
			"UNDECIDED  This app can't tell whether this bucket is fixed\n\n  Bucket      b-bad\n\n  Gone        Anyone can list its files\n  Undecided   Anyone can read its files\n" + unchecked,
			[]string{"  UNDECIDED    " + bad + "  " + read, "  2 buckets collected, 1 of them not fully checked: 0 at risk, 1 with no problem found\n"}},
		{"fixed, and another bucket is undecided", fixBad + goodUnsure, utils.Fixed, fixed + "\n" + goodUnchecked, nil},
		{"deleted", `DELETE FROM s3_bucket WHERE name = 'b-bad'`, utils.NotFound,
			"NOT FOUND  The new snapshot doesn't have this bucket\n\n  Bucket      b-bad\n",
			[]string{"  NOT FOUND    " + bad + "  " + read}},
		{"fixed, but another one opened", fixBad + `UPDATE s3_bucket SET ignore_public_acls = 0, restrict_public_buckets = 0, object_ownership_controls = NULL, policy = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b-good/*"}]}' WHERE name = 'b-good'`, utils.NotFixed,
			"NOT FIXED\n\n  Bucket      b-good\n\n  New         Anyone can read its files\n\n" + fixed,
			[]string{"  NEW          " + good + "  " + read}},
	} {
		t.Run(c.name, func(t *testing.T) {
			after, _, err := evaluateSample(t, c.edit)
			if err != nil {
				t.Fatal(err)
			}
			var b bytes.Buffer
			verdict, err := Compare(t.Context(), &b, before, after)
			if err != nil {
				t.Fatal(err)
			}
			if verdict != c.verdict {
				t.Errorf("verdict %q, want %q", verdict, c.verdict)
			}
			readable(t, b.String())
			if b.String() != c.screen {
				t.Errorf("want:\n%s", c.screen)
			}
			got := query(t, after, `SELECT line FROM details`)
			for _, want := range c.details {
				if !strings.Contains(got, want) {
					t.Errorf("details: no %q in:\n%s", want, got)
				}
			}
		})
	}
}

// Before the fix, objects could not be judged; after it they are, or still are
// not. A bucket that is undecided is never FIXED.
func TestUndecidedBeforeToo(t *testing.T) {
	before, _, err := evaluateSample(t, noPolicy)
	if err != nil {
		t.Fatal(err)
	}
	for edit, want := range map[string]string{noPolicy + fixBad: utils.Fixed, noPolicy + ownACL: utils.Undecided} {
		after, _, err := evaluateSample(t, edit)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := Compare(t.Context(), &bytes.Buffer{}, before, after); err != nil || got != want {
			t.Errorf("%s: %q, %v, want %q", edit, got, err, want)
		}
	}
}

// With several repaired buckets the worst one decides: NOT FIXED, then not
// known, then FIXED.
func TestWorstVerdict(t *testing.T) {
	const both = `UPDATE s3_bucket SET (block_public_acls, block_public_policy, ignore_public_acls, restrict_public_buckets, object_ownership_controls, acl) = (SELECT 0, 0, 0, 0, object_ownership_controls, acl FROM s3_bucket WHERE name = 'b-bad') WHERE name = 'b-good';`
	before, _, err := evaluateSample(t, both)
	if err != nil {
		t.Fatal(err)
	}
	for edit, want := range map[string]string{
		both + fixBad:            utils.NotFixed,
		both + noPolicy + ownACL: utils.NotFixed,
		`DELETE FROM s3_bucket WHERE name = 'b-bad'`: utils.NotFound,
		noPolicy + ownACL: utils.Undecided,
		fixBad:            utils.Fixed,
	} {
		after, _, err := evaluateSample(t, edit)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := Compare(t.Context(), &bytes.Buffer{}, before, after); err != nil || got != want {
			t.Errorf("%s: %q, %v, want %q", edit, got, err, want)
		}
	}
}

// Only what transform says it can't tell may stay undecided. Anything else
// stops the run: it must not read as clean.
func TestUndecided(t *testing.T) {
	undecided := func(control string) *stave.Assessment {
		return &stave.Assessment{Indeterminate: []stave.Finding{{ControlID: stave.ControlID(control), AssetID: good}, {ControlID: "CTL.S3.OTHER.001", AssetID: good}}}
	}
	for _, c := range []struct {
		control    string
		objectACLs []string
		ok         bool
	}{{read, []string{good}, true}, {read, []string{bad}, false}, {list, []string{good}, false}} {
		err := utils.CheckDecided(undecided(c.control), []string{read, list}, c.objectACLs)
		if (err == nil) != c.ok || err != nil && (!strings.Contains(err.Error(), c.control) || strings.Contains(err.Error(), "OTHER")) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if err := utils.CheckDecided(&stave.Assessment{UnevaluatedAssets: []stave.UnevaluatedAsset{{AssetID: good}}}, nil, nil); err == nil {
		t.Error("a bucket that no control evaluated reads as clean")
	}
}

// Only the findings of the controls this app checks are saved and get a fix, and
// the assessment stays as Stave gave it.
func TestOnlyCheckedFindings(t *testing.T) {
	db, err := utils.CreateDatabase(t.Context(), "sqlite3", filepath.Join(t.TempDir(), "x.db"), schema)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	all := []stave.Finding{{ControlID: "CTL.S3.OTHER.001", AssetID: bad}, {ControlID: read, AssetID: bad}}
	assessment := &stave.Assessment{Findings: slices.Clone(all)}
	checked, err := utils.SaveFindings(t.Context(), db, nil, assessment, []string{read, list})
	if err != nil {
		t.Fatal(err)
	}
	var saved string
	if err := db.QueryRow(`SELECT group_concat(control) FROM findings`).Scan(&saved); err != nil {
		t.Fatal(err)
	}
	if len(checked) != 1 || checked[0].ControlID != read || saved != read {
		t.Errorf("checked %v, saved %s, want only %s", checked, saved, read)
	}
	if !reflect.DeepEqual(assessment.Findings, all) {
		t.Errorf("the assessment changed: %v", assessment.Findings)
	}
}

// A fault stops the run at the step that finds it, and the error starts with
// that step's name, once. An empty account must not read as one with no problem.
func TestErrorNamesItsStep(t *testing.T) {
	for edit, want := range map[string][2]string{
		`DELETE FROM s3_bucket`:                                  {"validate collected: ", "nothing was checked"},
		`UPDATE s3_bucket SET account_id = '444455556666'`:       {"validate collected: ", "are not in account"},
		`UPDATE s3_bucket SET restrict_public_buckets = NULL`:    {"validate collected: ", "restrict_public_buckets"},
		`UPDATE s3_bucket SET policy = '{"Statment":[]}'`:        {"transform: ", "E_POLICY_DOCUMENT_INVALID"},
		`UPDATE s3_bucket SET region = NULL WHERE name='b-good'`: {"validate collected: ", "region"},
		`DROP TABLE findings`:                                    {"apply: ", "findings"},
		`DROP TABLE fixes`:                                       {"remediate: ", "fixes"},
	} {
		_, result, err := evaluateSample(t, edit)
		if err == nil || result != (Result{}) || !strings.HasPrefix(err.Error(), want[0]) || strings.Count(err.Error(), want[0]) != 1 || !strings.Contains(err.Error(), want[1]) {
			t.Errorf("%s: %+v, error %v", edit, result, err)
		}
	}
}

// A failed run leaves no file, not even one from a run that was killed.
func TestFailedRunLeavesNoFile(t *testing.T) {
	dir := t.TempDir()
	path, ext := filepath.Join(dir, "account.db"), filepath.Join(dir, "ext") // ext is not a real extension
	for _, f := range []string{ext, path + ".partial"} {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	conn := utils.Connection{Endpoint: "https://127.0.0.1:1", Account: "111122223333", Region: "r", Retries: 1}
	_, err := Run(t.Context(), utils.Settings{Steampipe: utils.Steampipe{Extension: ext}}, conn, path)
	if err == nil || !strings.HasPrefix(err.Error(), "collect: ") {
		t.Errorf("without Steampipe: %v", err)
	}
	if left, _ := filepath.Glob(path + "*"); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}

// Stave's full report names ARNs: a run must not leave it, or anything else, in
// the user's cache folder.
func TestNothingInCacheFolder(t *testing.T) {
	home := t.TempDir()
	// Set, it would hide a Stave that saves its report.
	t.Setenv("STAVE_DISABLE_ASSESSMENT_CACHE", "")
	for _, name := range []string{"HOME", "XDG_CACHE_HOME", "LocalAppData"} { // os.UserCacheDir reads one of these
		t.Setenv(name, home)
	}
	if _, _, err := evaluateSample(t, ""); err != nil {
		t.Fatal(err)
	}
	if left, err := os.ReadDir(home); err != nil || len(left) > 0 {
		t.Errorf("left behind: %v, error %v", left, err)
	}
}
