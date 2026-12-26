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
	"github.com/sufield/transform/ec2"
)

// ValidateCollected checks the collected rows, as ec2.Captured exports
// them, against transform's input contract CapturedEC2.
func ValidateCollected(ctx context.Context, db *sql.DB) error {
	captured, err := ec2.Captured(ctx, db)
	if err == nil {
		err = checkSchema(captured, "input", "CapturedEC2")
	}
	if err != nil {
		return fmt.Errorf("validate collected: %w", err)
	}
	return nil
}

// ValidateTransformed checks transform's answer obs against its output
// contract Ec2Snapshot, then runs ec2.CheckOutput for what a schema cannot
// express: every captured instance that still exists appears once.
func ValidateTransformed(ctx context.Context, db *sql.DB, obs []byte) error {
	// Both checks run, so every fault is reported at once.
	err := errors.Join(checkSchema(obs, "output", "Ec2Snapshot"), ec2.CheckOutput(ctx, db, obs))
	if err != nil {
		return fmt.Errorf("validate transformed: %w", err)
	}
	return nil
}

// pipelineSchema is ec2.PipelineSchema, compiled once, formats checked.
var pipelineSchema = sync.OnceValues(func() (*jsonschema.Compiler, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(ec2.PipelineSchema))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	return c, c.AddResource(schemaURL, doc)
})

const schemaURL = "urn:transform:schema:ec2:v0.1"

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
