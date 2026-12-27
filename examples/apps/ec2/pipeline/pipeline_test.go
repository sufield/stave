package pipeline

import (
	"bytes"
	"database/sql"
	"log"
	"log/slog"
	"os"
	"path/filepath"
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

// evaluateSample runs Run's calls after preprocess (both contract
// checks, transform, apply, findings, remediate) on testdata/sample.sql
// changed by edit, and returns the database's path.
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
	if err := utils.ValidateCollected(ctx, db); err != nil {
		return path, nil, err
	}
	obs, err := transform(ctx, db, "arn:aws:iam::111122223333:user/admin")
	if err != nil {
		return path, nil, err
	}
	if err := utils.ValidateTransformed(ctx, db, obs); err != nil {
		return path, nil, err
	}
	controls := []string{imds, public}
	assessment, err := apply(ctx, obs, "CTL.EC2.", controls)
	if err != nil {
		return path, nil, err
	}
	if err := utils.SaveFindings(ctx, db, obs, assessment, controls); err != nil {
		return path, nil, err
	}
	fixes, err := remediate(ctx, db, assessment.Findings, controls)
	if err != nil {
		return path, nil, err
	}
	return path, assessment.ChainFindings, utils.SaveFixes(ctx, db, fixes)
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
		`SELECT instance || ' ' || control AS line FROM findings JOIN checked USING (control) ORDER BY line`: bad + " " + imds + "\n" + bad + " " + public,
		`SELECT instance || ' ' || chain AS line FROM chains`:                                                bad + " " + chain,
		`SELECT control AS line FROM chain_controls ORDER BY line`:                                           imds + "\n" + public,
		`SELECT control || ' ' || value AS line FROM fixes, json_each(commands)`:                             imds + " aws ec2 modify-instance-metadata-options --region us-east-1 --instance-id i-bad --http-tokens required",
		`SELECT control AS line FROM fixes WHERE no_fix <> ''`:                                               public,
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
          them to anyone on the internet.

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
		strings.Count(got, "PROBLEM") != 2 || !strings.Contains(got, "\n\n  Server  i-good\n  Why     ") {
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
			fixed, err := utils.PrintChanges(t.Context(), &b, Queries, before, after)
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

// Bad rows and an undecided control stop the run; neither may read as clean.
func TestRefused(t *testing.T) {
	if _, _, err := evaluateSample(t, `UPDATE ec2_instance SET metadata_options = '{"HttpEndpoint":"enabled"}'`); err == nil || !strings.HasPrefix(err.Error(), "validate collected: ") {
		t.Errorf("no HttpTokens: %v", err)
	}
	undecided := &stave.Assessment{Indeterminate: []stave.Finding{{ControlID: public, AssetID: good}, {ControlID: "CTL.EC2.OTHER.001", AssetID: good}}}
	err := utils.CheckDecided(undecided, []string{imds, public})
	if err == nil || !strings.Contains(err.Error(), public) || strings.Contains(err.Error(), "OTHER") {
		t.Errorf("undecided: %v", err)
	}
}

// Stave's real chain warnings about other services are dropped. Every other
// warning still appears, one about a missing EC2 control included.
func TestChainWarningFilter(t *testing.T) {
	var b bytes.Buffer
	log.SetOutput(utils.ChainWarningFilter{Out: &b, Prefix: "CTL.EC2."})
	defer log.SetOutput(os.Stderr)
	if _, _, err := evaluateSample(t, ""); err != nil {
		t.Fatal(err)
	}
	if b.Len() > 0 {
		t.Errorf("not dropped: %.300s", b.String())
	}
	const orphan = "chain references non-existent control — will never fire for this ID"
	slog.Warn(orphan, "chain", "c", "control", "CTL.S3.GONE.001")
	slog.Warn(orphan, "chain", "c", "control", "CTL.EC2.GONE.001")
	slog.Warn("something else", "control", "CTL.S3.PUBLIC.001")
	got := b.String()
	if strings.Count(got, "\n") != 2 || !strings.Contains(got, " WARN "+orphan+" chain=c control=CTL.EC2.GONE.001\n") ||
		!strings.Contains(got, " WARN something else control=CTL.S3.PUBLIC.001\n") {
		t.Errorf("want the EC2 one and the other one, got:\n%s", got)
	}
}
