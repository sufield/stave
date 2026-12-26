package main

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

// evaluateSample runs runPipeline's calls after preprocess (both contract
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

func report(t *testing.T, path string) string {
	t.Helper()
	var b bytes.Buffer
	if err := utils.PrintReport(t.Context(), &b, path); err != nil {
		t.Fatal(err)
	}
	t.Log(b.String())
	return b.String()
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
	got := report(t, path)
	for _, want := range []string{
		"  2 instances collected\n",
		"  HIGH      " + bad + "  " + imds,
		"  HIGH      " + bad + "  " + public,
		"  CRITICAL  " + bad + "  " + chain,
		"because of " + imds + " and " + public,
		"the role in instance profile arn:aws:iam::111122223333:instance-profile/web",
		" other EC2 controls were not decided",
		"\n  How to fix\n  1. Instance i-bad ",
		"\n  No safe command: " + public,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the report has no %q", want)
		}
	}
	if strings.Contains(got, good) {
		t.Error("the good instance is in the report")
	}
}

// No instance profile, no role to name: the report says so.
func TestNoProfile(t *testing.T) {
	path, _, err := evaluateSample(t, `UPDATE ec2_instance SET instance_profile_arn = NULL`)
	if err != nil {
		t.Fatal(err)
	}
	if got := report(t, path); !strings.Contains(got, "no instance profile") {
		t.Error("the report doesn't say there is no role")
	}
}

func TestCompare(t *testing.T) {
	before, _, err := evaluateSample(t, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, edit string
		want       []string
	}{
		{"fixed", fixBad, []string{
			"  2 instances collected this time\n",
			"  GONE         " + bad + "  " + imds + "\n", "  GONE         " + bad + "  " + chain + "\n",
			"  STILL THERE  " + bad + "  " + public + ": there is no command for the public IP", "The attack chain is gone."}},
		{"not fixed", "", []string{"  STILL THERE  " + bad + "  " + imds + "\n", "  STILL THERE  " + bad + "  " + chain + "\n", "The attack chain is still there."}},
		{"terminated", `UPDATE ec2_instance SET state = 'terminated' WHERE instance_id = 'i-bad'`, []string{
			"  GONE         " + bad + "  " + public + ": the instance no longer exists"}},
		{"another one opened", `UPDATE ec2_instance SET metadata_options = json_set(metadata_options, '$.HttpTokens', 'optional')`, []string{
			"  NEW          " + good + "  " + imds}},
	} {
		t.Run(c.name, func(t *testing.T) {
			after, _, err := evaluateSample(t, c.edit)
			if err != nil {
				t.Fatal(err)
			}
			var b bytes.Buffer
			if err := utils.PrintChanges(t.Context(), &b, queries, before, after); err != nil {
				t.Fatal(err)
			}
			t.Log(b.String())
			for _, want := range c.want {
				if !strings.Contains(b.String(), want) {
					t.Errorf("no %q in:\n%s", want, b.String())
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
