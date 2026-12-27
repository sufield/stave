package utils

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/sufield/transform"
	"github.com/sufield/transform/iam"
)

// ValidateCollected refuses rows that can't be judged: none, or not from
// account, or, as iam.Captured exports them, not what transform's input
// contract CapturedIAM asks for.
func ValidateCollected(ctx context.Context, db *sql.DB, account string) error {
	if err := checkRows(ctx, db, account); err != nil {
		return err
	}
	captured, err := iam.Captured(ctx, db)
	if err != nil {
		return err
	}
	return checkSchema(captured, "input", "CapturedIAM")
}

// checkRows refuses a snapshot that is empty or not from account.
func checkRows(ctx context.Context, db *sql.DB, account string) error {
	if account == "" {
		return errors.New("no account to check the snapshot against")
	}
	var principals, foreign int
	err := db.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE account_id IS NOT ?)
		FROM (SELECT account_id FROM iam_user UNION ALL SELECT account_id FROM iam_role)`, account).Scan(&principals, &foreign)
	switch {
	case err != nil:
		return err
	case principals == 0:
		return errors.New("no users or roles were collected")
	case foreign > 0:
		return fmt.Errorf("refusing: %d users or roles are not in account %s", foreign, account)
	}
	return nil
}

// ValidateTransformed checks transform's answer obs against its output
// contract IamSnapshot, then runs iam.CheckOutput for what a schema cannot
// express, such as every captured user and role appearing once.
func ValidateTransformed(ctx context.Context, db *sql.DB, obs []byte) error {
	paths, err := iam.Paths()
	if err != nil {
		return err
	}
	// Both checks run, so every fault is reported at once.
	return errors.Join(checkSchema(obs, "output", "IamSnapshot"), iam.CheckOutput(ctx, db, obs, paths))
}

// pipelineSchema is transform.PipelineSchema, compiled once, formats checked.
var pipelineSchema = sync.OnceValues(func() (*jsonschema.Compiler, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(transform.PipelineSchema))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	return c, c.AddResource(schemaURL, doc)
})

const schemaURL = "urn:privesc:schema:pipeline:v0.1"

// checkSchema checks doc against the contract under $defs, and returns
// every fault as one ContractError for side.
func checkSchema(doc []byte, side, contract string) error {
	c, err := pipelineSchema()
	if err != nil {
		return err
	}
	sch, err := c.Compile(schemaURL + "#/$defs/" + contract)
	if err != nil {
		return err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return transform.Errorf(side, contract, "", "not JSON: %v", err)
	}
	var ve *jsonschema.ValidationError
	if err := sch.Validate(inst); !errors.As(err, &ve) {
		return err
	}
	var v transform.Violations
	for _, u := range ve.BasicOutput().Errors {
		if u.Error != nil {
			v = append(v, transform.Violation{Pointer: u.InstanceLocation, Message: u.Error.String()})
		}
	}
	return v.Err(side, contract)
}
