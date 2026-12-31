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

	"github.com/sufield/stave/examples/apps/ec2/utils"
)

const (
	bad    = "arn:aws:ec2:us-east-1:111122223333:instance/i-bad"
	good   = "arn:aws:ec2:us-east-1:111122223333:instance/i-good"
	imds   = "CTL.EC2.IMDSV2.001"
	public = "CTL.EC2.PUBLIC.001"
	chain  = "ec2_public_credential_exposure"
	fixBad = `UPDATE ec2_instance SET metadata_options = json_set(metadata_options, '$.HttpTokens', 'required')`
)

// evaluateSample runs Run's steps after collect on testdata/sample.sql changed
// by edit, and returns the database's path.
func evaluateSample(t *testing.T, edit string) (path string, _ []stave.ChainFinding, err error) {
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
		return path, nil, err
	}
	settings := utils.Settings{ControlPrefix: "CTL.EC2.", Controls: []string{imds, public}}
	chains, err := analyze(ctx, db, settings, "111122223333", "arn:aws:iam::111122223333:user/admin")
	return path, chains, err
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
// easy to read: no ARN, control ID or chain ID, and 80 columns, commands aside.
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
		if strings.Contains(line, "aws ") || strings.Contains(line, "sqlite3 ") {
			continue
		}
		if len(strings.TrimSuffix(line, "\n")) > 80 {
			t.Errorf("over 80 columns: %s", line)
		}
		for _, id := range []string{"arn:", "CTL.", chain} {
			if strings.Contains(line, id) {
				t.Errorf("%q in: %s", id, line)
			}
		}
	}
}

// The bad instance gives both findings, the chain and a fix. The good one
// gives nothing.
func TestSample(t *testing.T) {
	path, chains, err := evaluateSample(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != 1 || chains[0].ChainID != chain || chains[0].AssetID != bad {
		t.Errorf("chains: %+v", chains)
	}
	for q, want := range map[string]string{
		`SELECT instance || ' ' || control AS line FROM findings ORDER BY line`:  bad + " " + imds + "\n" + bad + " " + public,
		`SELECT instance || ' ' || chain AS line FROM chains`:                    bad + " " + chain,
		`SELECT control AS line FROM chain_controls ORDER BY line`:               imds + "\n" + public,
		`SELECT control || ' ' || value AS line FROM fixes, json_each(commands)`: imds + " aws ec2 modify-instance-metadata-options --region us-east-1 --instance-id i-bad --http-tokens required",
		`SELECT control AS line FROM fixes WHERE no_fix <> ''`:                   public,
	} {
		if got := query(t, path, q); got != want {
			t.Errorf("%s\ngot:\n%s\nwant:\n%s", q, got, want)
		}
	}
	got := query(t, path, `SELECT line FROM details`)
	for _, want := range []string{
		"  2 instances collected: 1 at risk, 1 with no problem found\n",
		"  HIGH      " + bad + "  " + imds,
		"  HIGH      " + bad + "  " + public,
		"  CRITICAL  " + bad + "  " + chain,
		"because of " + imds + " and " + public,
		"the role in instance profile arn:aws:iam::111122223333:instance-profile/web",
		" other EC2 controls were not decided",
		"\n  How to fix\n  1. Instance i-bad ",
		"\n     Closes:      " + bad + "  " + imds,
		"\n     Run:         aws ec2 modify-", "\n     Undo:        aws ec2 modify-",
		"\n     Affects:     no other resource\n     Check first: Software on this instance",
		"\n                  This doesn't cancel keys that were already stolen.",
		"\n  No safe command: " + public + ": there is no command for the public IP of " + bad,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("details has no %q", want)
		}
	}
	if strings.Contains(got, good) {
		t.Error("the good instance is in details")
	}
}

const wantProblem = `PROBLEM  An attacker could steal the keys of this server's role

  Server  i-bad
  Why     It hands out role keys without a token. A software flaw could leak
          them to whoever can reach the server. This app doesn't check which
          ports are open.

`

const wantFix = `FIX IT

  1. Open the lab shell:
     make shell

  2. Paste this, then type exit:
     aws ec2 modify-instance-metadata-options --region us-east-1 --instance-id i-bad --http-tokens required

  3. Check that it worked:
     make verify
`

// The hop limit the lab's instance has.
const hop2 = `UPDATE ec2_instance SET metadata_options = json_set(metadata_options, '$.HttpPutResponseHopLimit', 2);`

func TestScreen(t *testing.T) {
	path, _, err := evaluateSample(t, hop2)
	if err != nil {
		t.Fatal(err)
	}
	if got := screen(t, path); got != wantProblem+wantFix {
		t.Errorf("want:\n%s", wantProblem+wantFix)
	}
}

// Two servers to fix: a problem for each, then the same three steps, with
// both commands in the second. The one with no role has no keys to steal.
func TestSeveralServers(t *testing.T) {
	path, _, err := evaluateSample(t, hop2+`UPDATE ec2_instance SET metadata_options = json_set(metadata_options, '$.HttpTokens', 'optional')`)
	if err != nil {
		t.Fatal(err)
	}
	const command = "     aws ec2 modify-instance-metadata-options --region us-east-1 --instance-id i-bad --http-tokens required\n"
	fix := strings.Replace(wantFix, command, command+strings.Replace(command, "i-bad", "i-good", 1), 1)
	got := screen(t, path)
	if !strings.HasPrefix(got, wantProblem+"PROBLEM  ") || !strings.HasSuffix(got, "\n\n"+fix) ||
		strings.Count(got, "PROBLEM") != 2 || strings.Contains(got, "internet") || !strings.Contains(got, "\n\n  Server  i-good\n  Why     ") {
		t.Errorf("want one problem for each server, then:\n%s", fix)
	}
}

// In details a deleted server is not one with no problem.
func TestNothingFound(t *testing.T) {
	path, _, err := evaluateSample(t, `UPDATE ec2_instance SET state = 'terminated' WHERE instance_id = 'i-bad'`)
	if err != nil {
		t.Fatal(err)
	}
	if got := query(t, path, `SELECT line FROM details`); !strings.HasPrefix(got, "  2 instances collected, 1 of them terminated: 0 at risk, 1 with no problem found\n") {
		t.Errorf("got %s", got)
	}
}

// No instance profile, no role to name: details says so.
func TestNoProfile(t *testing.T) {
	path, _, err := evaluateSample(t, `UPDATE ec2_instance SET instance_profile_arn = NULL`)
	if err != nil {
		t.Fatal(err)
	}
	if got := query(t, path, `SELECT line FROM details`); !strings.Contains(got, "no instance profile") {
		t.Error("details doesn't say there is no role")
	}
	if got := screen(t, path); !strings.Contains(got, "whoever can") || strings.Contains(got, "internet") {
		t.Error("the screen says who can reach the server, but no port was checked")
	}
}

func TestCompare(t *testing.T) {
	before, _, err := evaluateSample(t, "")
	if err != nil {
		t.Fatal(err)
	}
	const decide = "Public IP: Decide whether this server needs a public IP\n"
	for _, c := range []struct {
		name, edit, screen string
		details            []string
	}{
		{"fixed", fixBad,
			"FIXED  An attacker can no longer steal the role's keys without a token\n\n" +
				"  Gone        IMDSv1 allowed\n  Gone        The attack chain\n  Still open  " + decide,
			[]string{"  2 instances collected: 1 at risk, 1 with no problem found\n", "\nWhat changed\n",
				"  GONE         " + bad + "  " + imds + "\n", "  GONE         " + bad + "  " + chain + "\n",
				"  STILL THERE  " + bad + "  " + public + ": there is no command for the public IP", "The attack chain is gone."}},
		{"not fixed", "",
			"NOT FIXED\n\n" +
				"  Still open  IMDSv1 allowed\n  Still open  The attack chain\n  Still open  " + decide,
			[]string{"  STILL THERE  " + bad + "  " + imds + "\n", "  STILL THERE  " + bad + "  " + chain + "\n", "The attack chain is still there."}},
		{"public IP removed", `UPDATE ec2_instance SET public_ip = NULL, network_interfaces = '[{"NetworkInterfaceId":"eni-1"}]'`,
			"NOT FIXED\n\n" +
				"  Gone        The attack chain\n  Gone        Public IP\n  Still open  IMDSv1 allowed\n", nil},
		{"terminated", `UPDATE ec2_instance SET state = 'terminated' WHERE instance_id = 'i-bad'`,
			"FIXED  This server no longer exists\n\n" +
				"  Gone        IMDSv1 allowed\n  Gone        The attack chain\n  Gone        Public IP\n",
			[]string{"  GONE         " + bad + "  " + public + ": the instance no longer exists"}},
		{"fixed, but another one opened", fixBad + `; UPDATE ec2_instance SET metadata_options = json_set(metadata_options, '$.HttpTokens', 'optional') WHERE instance_id = 'i-good'`,
			"NOT FIXED\n\n  Server      i-good\n\n  New         IMDSv1 allowed\n\n" +
				"FIXED  An attacker can no longer steal the role's keys without a token\n\n  Server      i-bad\n\n" +
				"  Gone        IMDSv1 allowed\n  Gone        The attack chain\n  Still open  " + decide,
			[]string{"  NEW          " + good + "  " + imds}},
	} {
		t.Run(c.name, func(t *testing.T) {
			after, _, err := evaluateSample(t, c.edit)
			if err != nil {
				t.Fatal(err)
			}
			var b bytes.Buffer
			fixed, err := Compare(t.Context(), &b, before, after)
			if err != nil {
				t.Fatal(err)
			}
			if want := !strings.Contains(c.screen, "NOT FIXED"); fixed != want {
				t.Errorf("fixed is %v, but the screen says otherwise", fixed)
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

// An undecided control stops the run: it must not read as clean.
func TestUndecided(t *testing.T) {
	undecided := &stave.Assessment{Indeterminate: []stave.Finding{{ControlID: public, AssetID: good}, {ControlID: "CTL.EC2.OTHER.001", AssetID: good}}}
	err := utils.CheckDecided(undecided, []string{imds, public})
	if err == nil || !strings.Contains(err.Error(), public) || strings.Contains(err.Error(), "OTHER") {
		t.Errorf("undecided: %v", err)
	}
}

// An assessment that isn't complete never leaves apply.
func TestUndecidedGivesNoAssessment(t *testing.T) {
	path, _, err := evaluateSample(t, "")
	if err != nil {
		t.Fatal(err)
	}
	obs := []byte(query(t, path, `SELECT json AS line FROM contract`))
	other := query(t, path, `SELECT min(control) AS line FROM undecided`)
	if got, err := apply(t.Context(), obs, "CTL.EC2.", []string{other}); err == nil || got != nil {
		t.Errorf("undecided %s: assessment %v, error %v", other, got, err)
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
	all := []stave.Finding{{ControlID: "CTL.EC2.OTHER.001", AssetID: bad}, {ControlID: imds, AssetID: bad}}
	assessment := &stave.Assessment{Findings: slices.Clone(all)}
	checked, err := utils.SaveFindings(t.Context(), db, nil, assessment, []string{imds, public})
	if err != nil {
		t.Fatal(err)
	}
	var saved string
	if err := db.QueryRow(`SELECT group_concat(control) FROM findings`).Scan(&saved); err != nil {
		t.Fatal(err)
	}
	if len(checked) != 1 || checked[0].ControlID != imds || saved != imds {
		t.Errorf("checked %v, saved %s, want only %s", checked, saved, imds)
	}
	if !reflect.DeepEqual(assessment.Findings, all) {
		t.Errorf("the assessment changed: %v", assessment.Findings)
	}
}

// A fault stops the run at the step that finds it, and the error starts with
// that step's name, once. An empty account must not read as one with no problem.
func TestErrorNamesItsStep(t *testing.T) {
	for edit, want := range map[string][2]string{
		`DELETE FROM ec2_instance`:                                                {"validate collected: ", "nothing was checked"},
		`UPDATE ec2_instance SET state = 'terminated'`:                            {"validate collected: ", "2 of them terminated"},
		`UPDATE ec2_instance SET account_id = '444455556666'`:                     {"validate collected: ", "are not in account"},
		`UPDATE ec2_instance SET metadata_options = '{"HttpEndpoint":"enabled"}'`: {"validate collected: ", "HttpTokens"},
		`DROP TABLE findings`:                                                     {"apply: ", "findings"},
		`DROP TABLE fixes`:                                                        {"remediate: ", "fixes"},
	} {
		_, chains, err := evaluateSample(t, edit)
		if err == nil || chains != nil || !strings.HasPrefix(err.Error(), want[0]) || strings.Count(err.Error(), want[0]) != 1 || !strings.Contains(err.Error(), want[1]) {
			t.Errorf("%s: %d chains, error %v", edit, len(chains), err)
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
