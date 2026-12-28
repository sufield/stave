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
	"github.com/sufield/transform/s3"
)

// ValidateCollected refuses rows that can't be judged: none, or not from
// account, or, as s3.Captured exports them, not what transform's input
// contract CapturedS3 asks for.
func ValidateCollected(ctx context.Context, db *sql.DB, account string) error {
	if err := checkRows(ctx, db, account); err != nil {
		return err
	}
	captured, err := s3.Captured(ctx, db)
	if err != nil {
		return err
	}
	return checkSchema(captured, "input", "CapturedS3")
}

// checkRows refuses a snapshot with no bucket to check, or not from account.
func checkRows(ctx context.Context, db *sql.DB, account string) error {
	if account == "" {
		return errors.New("no account to check the snapshot against")
	}
	var buckets, foreign int
	err := db.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE account_id IS NOT ?) FROM s3_bucket`, account).Scan(&buckets, &foreign)
	switch {
	case err != nil:
		return err
	case buckets == 0:
		return errors.New("0 buckets collected: nothing was checked, so this says nothing about the account")
	case foreign > 0:
		return fmt.Errorf("refusing: %d buckets are not in account %s", foreign, account)
	}
	return nil
}

// ValidateTransformed checks transform's answer obs against its output
// contract S3Snapshot, then runs s3.CheckOutput for what a schema cannot
// express: every captured bucket appears once.
func ValidateTransformed(ctx context.Context, db *sql.DB, obs []byte) error {
	// Both checks run, so every fault is reported at once.
	return errors.Join(checkSchema(obs, "output", "S3Snapshot"), s3.CheckOutput(ctx, db, obs))
}

// pipelineSchema is s3.PipelineSchema, compiled once, formats checked.
var pipelineSchema = sync.OnceValues(func() (*jsonschema.Compiler, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(s3.PipelineSchema))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	return c, c.AddResource(schemaURL, doc)
})

const schemaURL = "urn:transform:schema:s3:v0.1"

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
