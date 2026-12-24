// Package contract checks the bytes that cross the capture and transform
// boundaries against the pipeline contracts (transform's
// pipeline.schema.json). Each stage validates its input before it works
// and its output before it returns; it never repairs another stage's data.
package contract

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/sufield/transform"
	"github.com/sufield/transform/iam"
)

const base = "urn:privesc:schema:pipeline:v0.1"

var (
	once     sync.Once
	schemas  map[string]*jsonschema.Schema
	errSetup error
)

// compile builds every contract once, with format assertions on so that
// date-time is enforced.
func compile() (map[string]*jsonschema.Schema, error) {
	once.Do(func() {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(transform.PipelineSchema))
		if err != nil {
			errSetup = err
			return
		}
		c := jsonschema.NewCompiler()
		c.AssertFormat()
		if errSetup = c.AddResource(base, doc); errSetup != nil {
			return
		}
		schemas = map[string]*jsonschema.Schema{}
		for _, name := range []string{"CaptureConfig", "CapturedIAM", "IamSnapshot", "ContractError"} {
			s, err := c.Compile(base + "#/$defs/" + name)
			if err != nil {
				errSetup = fmt.Errorf("contract %s: %w", name, err)
				return
			}
			schemas[name] = s
		}
	})
	return schemas, errSetup
}

// Check validates raw, the exact bytes crossing a boundary, against the
// named contract. A failure is a *transform.ContractError with a JSON
// Pointer per bad value.
func Check(stage, side, name string, raw []byte) error {
	all, err := compile()
	if err != nil {
		return err
	}
	s, ok := all[name]
	if !ok {
		return fmt.Errorf("no contract %q", name)
	}
	fail := func(v []transform.Violation) error {
		return &transform.ContractError{Stage: stage, Side: side, Contract: name, Violations: v}
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return fail([]transform.Violation{{Message: "not JSON: " + err.Error()}})
	}
	err = s.Validate(doc)
	var ve *jsonschema.ValidationError
	if errors.As(err, &ve) {
		var v []transform.Violation
		for _, u := range ve.BasicOutput().Errors {
			if u.Error != nil {
				v = append(v, transform.Violation{Pointer: u.InstanceLocation, Message: u.Error.String()})
			}
		}
		if len(v) == 0 {
			v = []transform.Violation{{Message: ve.Error()}}
		}
		return fail(v)
	}
	return err
}

// Transform is the transform stage behind its contracts: CapturedIAM in
// (exported from db), IamSnapshot out, plus the checks a schema cannot
// express. It returns the snapshot and the exact obs.v0.1 bytes, or no
// result at all.
func Transform(ctx context.Context, db *sql.DB, opt iam.Options) (*iam.Snapshot, []byte, error) {
	captured, err := iam.Captured(ctx, db)
	if err != nil {
		return nil, nil, err
	}
	if err := Check("transform", "input", "CapturedIAM", captured); err != nil {
		return nil, nil, err // upstream's bug
	}
	snap, err := iam.Transform(ctx, db, opt)
	if err != nil {
		return nil, nil, err
	}
	r, err := snap.Reader()
	if err != nil {
		return nil, nil, err
	}
	var out bytes.Buffer
	if _, err := out.ReadFrom(r); err != nil {
		return nil, nil, err
	}
	if err := Check("transform", "output", "IamSnapshot", out.Bytes()); err != nil {
		return nil, nil, err // our bug
	}
	paths := opt.Paths
	if paths == nil {
		if paths, err = iam.Paths(); err != nil {
			return nil, nil, err
		}
	}
	if err := iam.CheckOutput(ctx, db, out.Bytes(), paths); err != nil {
		return nil, nil, err
	}
	return snap, out.Bytes(), nil
}

// JSON renders err as a ContractError document when it is one.
func JSON(err error) ([]byte, bool) {
	var ce *transform.ContractError
	if !errors.As(err, &ce) {
		return nil, false
	}
	b, _ := json.Marshal(ce)
	return b, true
}
