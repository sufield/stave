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
// checks, transform, apply, findings) on testdata/sample.sql changed by edit.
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
	return db, assessment.Findings, utils.SaveFindings(ctx, db, snap, obs, assessment.Findings)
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
	var got, contract, fix string
	if err := db.QueryRow(`SELECT (SELECT group_concat(line, char(10)) FROM report), (SELECT json FROM contract),
		(SELECT fix FROM findings WHERE principal LIKE '%alice')`).Scan(&got, &contract, &fix); err != nil {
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
	if !strings.HasPrefix(fix, "Scope `iam:CreateAccessKey` to") {
		t.Errorf("fix = %q", fix)
	}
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
