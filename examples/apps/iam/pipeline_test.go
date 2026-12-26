package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"
	contract "github.com/sufield/transform"
	"github.com/sufield/transform/iam"

	"github.com/sufield/stave/examples/apps/iam/utils"
)

// evaluateSample runs runPipeline's calls after preprocess (both contract
// checks, transform, apply, findings, remediate) on testdata/sample.sql changed by edit.
func evaluateSample(t *testing.T, edit string) (*sql.DB, []stave.Finding, error) {
	t.Helper()
	ctx := t.Context()
	sample, err := os.ReadFile("testdata/sample.sql")
	if err != nil {
		t.Fatal(err)
	}
	db, err := utils.CreateDatabase(ctx, "sqlite3", filepath.Join(t.TempDir(), "sample.db"), schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(string(sample) + edit); err != nil {
		return db, nil, err
	}
	if err := utils.ValidateCollected(ctx, db); err != nil {
		return db, nil, err
	}
	snap, obs, err := transform(ctx, db, "arn:aws:iam::111122223333:user/admin")
	if err != nil {
		return db, nil, err
	}
	if err := utils.ValidateTransformed(ctx, db, obs); err != nil {
		return db, nil, err
	}
	assessment, err := apply(ctx, obs, "CTL.IAM.ESCALATE.")
	if err != nil {
		return db, nil, err
	}
	if err := utils.SaveFindings(ctx, db, snap, obs, assessment.Findings); err != nil {
		return db, nil, err
	}
	fixes, err := remediate(ctx, db, snap, assessment.Findings)
	if err != nil {
		return db, nil, err
	}
	return db, assessment.Findings, utils.SaveFixes(ctx, db, fixes)
}

// howToFix returns what the program prints under a lab's findings.
func howToFix(t *testing.T, db *sql.DB) string {
	t.Helper()
	var got string
	if err := db.QueryRow(`SELECT group_concat(line, char(10)) FROM how_to_fix`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	t.Log(got)
	return got
}

func TestSample(t *testing.T) {
	db, _, err := evaluateSample(t, "")
	if err != nil {
		t.Fatal(err)
	}
	// A finding without evidence must still be in the report.
	if _, err := db.Exec(`INSERT INTO findings VALUES ('zed', 'CTL.X', 'low', '')`); err != nil {
		t.Fatal(err)
	}
	var got, contract, advice string
	if err := db.QueryRow(`SELECT (SELECT group_concat(line, char(10)) FROM report), (SELECT json FROM contract),
		(SELECT advice FROM findings WHERE principal LIKE '%alice')`).Scan(&got, &contract, &advice); err != nil {
		t.Fatal(err)
	}
	const arn = "arn:aws:iam::111122223333:"
	want := "  CRITICAL  " + arn + "user/alice  CTL.IAM.ESCALATE.CREATEACCESSKEY.001  iam:CreateAccessKey via " + arn + "policy/rotate-keys\n" +
		"  HIGH      " + arn + "user/bob  CTL.IAM.ESCALATE.PASSROLE.RUNINSTANCES.001  " +
		"ec2:RunInstances via " + arn + "policy/start-servers,iam:PassRole via " + arn + "policy/start-servers" +
		" (latent: covers every role; none that trusts ec2.amazonaws.com exists in the snapshot)\n" +
		"  LOW       zed  CTL.X  NO EVIDENCE"
	if got != want {
		t.Errorf("report:\n%s\nwant:\n%s", got, want)
	}
	if !strings.Contains(contract, `"obs.v0.1"`) || !strings.Contains(contract, `"collected_by":"arn:aws:iam::111122223333:user/admin"`) {
		t.Errorf("contract JSON not stored: %.100s", contract)
	}
	if !strings.HasPrefix(advice, "Scope `iam:CreateAccessKey` to") {
		t.Errorf("advice = %q", advice)
	}
}

func TestHowToFix(t *testing.T) {
	db, _, err := evaluateSample(t, "")
	if err != nil {
		t.Fatal(err)
	}
	alice, bob, _ := strings.Cut(howToFix(t, db), "\n  2. ")
	if !strings.HasPrefix(alice, "\n  How to fix\n  1. User alice ") || !strings.Contains(alice, "removes iam:CreateAccessKey from policy rotate-keys") {
		t.Errorf("alice's fix: %s", alice)
	}
	if !strings.Contains(bob, "removes iam:PassRole") || !strings.Contains(bob, `"Action":["ec2:RunInstances"]`) {
		t.Errorf("bob's fix: %s", bob)
	}
	if !strings.Contains(bob, "\n     Affects:     no one else\n     Check first: ") {
		t.Errorf("bob's layout: %s", bob)
	}
}

// bob and carol share the policy, so one command closes both findings.
func TestSameCommandsAreOneFix(t *testing.T) {
	db, _, err := evaluateSample(t, `INSERT INTO iam_user (arn, name, "groups", attached_policy_arns)
		SELECT replace(arn, 'bob', 'carol'), 'carol', "groups", attached_policy_arns FROM iam_user WHERE name = 'bob'`)
	if err != nil {
		t.Fatal(err)
	}
	got := howToFix(t, db)
	const user, control = "arn:aws:iam::111122223333:user/", "  CTL.IAM.ESCALATE.PASSROLE.RUNINSTANCES.001\n"
	if !strings.Contains(got, "     Closes:      "+user+"bob"+control+"                  "+user+"carol"+control+"     Run:         aws ") {
		t.Errorf("not closed by one fix:\n%s", got)
	}
	if !strings.Contains(got, "     Affects:     "+user+"carol\n") {
		t.Errorf("carol, who loses access too, is not in Affects:\n%s", got)
	}
	// Both principals' warnings are kept.
	if !strings.Contains(got, "If "+user+"bob really") || !strings.Contains(got, "If "+user+"carol really") {
		t.Errorf("a warning is missing:\n%s", got)
	}
	if strings.Contains(got, "  3. ") {
		t.Errorf("more than two fixes:\n%s", got)
	}
}

// Two statements with one Sid: which one grants it is unclear, so there is no
// safe command. That is printed, and the other finding still gets its fix.
func TestNoSafeCommand(t *testing.T) {
	db, findings, err := evaluateSample(t, `UPDATE iam_policy SET policy = json_insert(policy, '$.Statement[#]', policy -> '$.Statement[0]') WHERE name = 'rotate-keys';
		UPDATE iam_policy_version SET document = (SELECT policy FROM iam_policy WHERE arn = policy_arn)`)
	if err != nil {
		t.Fatal(err)
	}
	got := howToFix(t, db)
	if !strings.Contains(got, "\n  No safe command: arn:aws:iam::111122223333:user/alice  CTL.IAM.ESCALATE.CREATEACCESSKEY.001: policy ") || !strings.Contains(got, "\n  1. User bob ") {
		t.Errorf("%s", got)
	}

	// Any other error stops the run.
	snap, _, err := transform(t.Context(), db, "arn:aws:iam::111122223333:user/admin")
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := remediate(t.Context(), db, snap, findings); err == nil {
		t.Error("a closed database gave no error")
	}
}

// A single quote reaches the output exactly as the library quoted it.
func TestQuoteInCommand(t *testing.T) {
	db, findings, err := evaluateSample(t, `UPDATE iam_policy SET policy = json_insert(policy, '$.Statement[#]', json('{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::files/o''brien"}')) WHERE name = 'start-servers';
		UPDATE iam_policy_version SET document = (SELECT policy FROM iam_policy WHERE arn = policy_arn)`)
	if err != nil {
		t.Fatal(err)
	}
	snap, _, err := transform(t.Context(), db, "arn:aws:iam::111122223333:user/admin")
	if err != nil {
		t.Fatal(err)
	}
	fixes, err := remediate(t.Context(), db, snap, findings)
	if err != nil {
		t.Fatal(err)
	}
	got, quoted := howToFix(t, db), 0
	for _, f := range fixes {
		for _, c := range f.Commands {
			if strings.Contains(c, `o'\''brien`) {
				quoted++
			}
			if !strings.Contains(got, " "+c+"\n") {
				t.Errorf("not printed as given: %s", c)
			}
		}
	}
	if quoted == 0 {
		t.Error("no command has a quote")
	}
}

// wantNoFixes checks that nothing was saved in fixes and nothing is printed.
func wantNoFixes(t *testing.T, db *sql.DB) {
	t.Helper()
	var saved, printed int
	if err := db.QueryRow(`SELECT (SELECT count(*) FROM fixes), (SELECT count(*) FROM how_to_fix)`).Scan(&saved, &printed); err != nil {
		t.Fatal(err)
	}
	if saved != 0 || printed != 0 {
		t.Errorf("%d fixes and %d printed lines, want none", saved, printed)
	}
}

func TestSaveNoFixes(t *testing.T) {
	for name, fixes := range map[string][]utils.Fix{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			db, err := utils.CreateDatabase(t.Context(), "sqlite3", filepath.Join(t.TempDir(), "none.db"), schema)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := utils.SaveFixes(t.Context(), db, fixes); err != nil {
				t.Fatal(err)
			}
			wantNoFixes(t, db)
		})
	}
}

// An account with no escalation path is a result, not an error.
func TestNoEscalationPath(t *testing.T) {
	db, findings, err := evaluateSample(t, `UPDATE iam_user SET attached_policy_arns = '[]' WHERE name IN ('alice', 'bob')`)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("%d findings, want 0", len(findings))
	}
	wantNoFixes(t, db)
}

// Broken data is an error that names the fault, never "0 paths".
func TestBrokenSnapshotIsAnError(t *testing.T) {
	for want, edit := range map[string]string{
		"iam_policy_version":               `DROP TABLE iam_policy_version`,
		"rotate-keys":                      `DELETE FROM iam_policy WHERE name = 'rotate-keys'`,
		"attached_policy_arns":             `UPDATE iam_user SET attached_policy_arns = '{}'`,
		"/_snapshot_meta/0/schema_version": `UPDATE _snapshot_meta SET schema_version = 99`,
	} {
		if _, findings, err := evaluateSample(t, edit); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %d findings, error %v", edit, len(findings), err)
		}
	}
}

// Rows that break CapturedIAM stop the run before transform, naming the value.
func TestCollectedBreaksContract(t *testing.T) {
	_, _, err := evaluateSample(t, `UPDATE iam_user SET arn = 'not-an-arn' WHERE name = 'alice'`)
	if err == nil || !strings.HasPrefix(err.Error(), "validate collected: ") || !strings.Contains(err.Error(), "not-an-arn") {
		t.Errorf("invalid ARN: %v", err)
	}
	t.Logf("invalid ARN: %v", err)
}

// CapturedIAM types a policy document only as an object, so a bad Effect
// passes the schema; transform's own input check stops it, as an input
// ContractError naming the value.
func TestBadEffectStopsTransform(t *testing.T) {
	_, _, err := evaluateSample(t, `UPDATE iam_policy_version SET document = replace(document, '"Allow"', '"Maybe"') WHERE policy_arn LIKE '%rotate-keys'`)
	var ce *contract.ContractError
	if !errors.As(err, &ce) || ce.Side != "input" || ce.Contract != "CapturedIAM" || !strings.Contains(err.Error(), `"Maybe"`) {
		t.Errorf("Effect Maybe: %v", err)
	}
	t.Logf("Effect Maybe: %v", err)
}

// An answer that breaks IamSnapshot stops the run before apply.
func TestTransformedBreaksContract(t *testing.T) {
	db, _, err := evaluateSample(t, "")
	if err != nil {
		t.Fatal(err)
	}
	_, obs, err := transform(t.Context(), db, "arn:aws:iam::111122223333:user/admin")
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(doc map[string]any){
		"one asset removed":   func(doc map[string]any) { doc["assets"] = doc["assets"].([]any)[1:] },
		"unknown extra field": func(doc map[string]any) { doc["assets"].([]any)[0].(map[string]any)["surprise"] = true },
	} {
		var doc map[string]any
		if err := json.Unmarshal(obs, &doc); err != nil {
			t.Fatal(err)
		}
		edit(doc)
		broken, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := utils.ValidateTransformed(t.Context(), db, broken); err == nil || !strings.HasPrefix(err.Error(), "validate transformed: ") {
			t.Errorf("%s: %v", name, err)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
}

// schema.sql's default schema_version must be the layout transform reads.
func TestSchemaVersion(t *testing.T) {
	db, err := utils.CreateDatabase(t.Context(), "sqlite3", filepath.Join(t.TempDir(), "v.db"), schema)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var got string
	if err := db.QueryRow(`SELECT dflt_value FROM pragma_table_info('_snapshot_meta') WHERE name = 'schema_version'`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := strconv.Itoa(iam.SchemaVersion); got != want {
		t.Errorf("schema.sql writes schema_version %s, transform reads %s", got, want)
	}
}
