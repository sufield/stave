package cel

import (
	"testing"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/predicate"
)

func TestCompile_SimpleAllPredicate(t *testing.T) {
	t.Parallel()
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}

	pred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.storage.kind"), Op: predicate.OpEq, Value: policy.Str("bucket")},
			{Field: predicate.NewFieldPath("properties.storage.versioning.enabled"), Op: predicate.OpEq, Value: policy.Bool(false)},
		},
	}

	cp, err := compiler.Compile(pred)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if cp.Expression == "" {
		t.Fatal("expected non-empty expression")
	}
	t.Logf("expression: %s", cp.Expression)
}

func TestCompile_EvaluateMatching(t *testing.T) {
	t.Parallel()
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}

	pred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.storage.kind"), Op: predicate.OpEq, Value: policy.Str("bucket")},
			{Field: predicate.NewFieldPath("properties.storage.versioning.enabled"), Op: predicate.OpEq, Value: policy.Bool(false)},
		},
	}

	cp, err := compiler.Compile(pred)
	if err != nil {
		t.Fatal(err)
	}

	// Unsafe bucket: versioning disabled
	props := map[string]any{
		"storage": map[string]any{
			"kind": "bucket",
			"versioning": map[string]any{
				"enabled": false,
			},
		},
	}

	result, err := evaluateWithParams(cp, props, nil, nil)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if !result {
		t.Fatal("expected unsafe (true) for bucket with versioning disabled")
	}
}

func TestCompile_EvaluateNonMatching(t *testing.T) {
	t.Parallel()
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}

	pred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.storage.kind"), Op: predicate.OpEq, Value: policy.Str("bucket")},
			{Field: predicate.NewFieldPath("properties.storage.versioning.enabled"), Op: predicate.OpEq, Value: policy.Bool(false)},
		},
	}

	cp, err := compiler.Compile(pred)
	if err != nil {
		t.Fatal(err)
	}

	// Safe bucket: versioning enabled
	props := map[string]any{
		"storage": map[string]any{
			"kind": "bucket",
			"versioning": map[string]any{
				"enabled": true,
			},
		},
	}

	result, err := evaluateWithParams(cp, props, nil, nil)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if result {
		t.Fatal("expected safe (false) for bucket with versioning enabled")
	}
}

func TestCompile_MissingField(t *testing.T) {
	t.Parallel()
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}

	pred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.storage.kind"), Op: predicate.OpEq, Value: policy.Str("bucket")},
			{Field: predicate.NewFieldPath("properties.storage.versioning.enabled"), Op: predicate.OpEq, Value: policy.Bool(false)},
		},
	}

	cp, err := compiler.Compile(pred)
	if err != nil {
		t.Fatal(err)
	}

	// Missing versioning field entirely
	props := map[string]any{
		"storage": map[string]any{
			"kind": "bucket",
		},
	}

	result, err := evaluateWithParams(cp, props, nil, nil)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	// A missing field on an asset that has the storage domain is
	// unknown, not safe: the leaf fires so the finding is classified
	// INDETERMINATE (FieldAbsent evidence) instead of passing silently.
	if !result {
		t.Fatal("expected true (unknown → INDETERMINATE) for missing versioning field (eq false)")
	}

	// An asset without the storage domain at all (e.g. an IAM role) is
	// not a candidate: the leaf stays false.
	result, err = evaluateWithParams(cp, map[string]any{"identity": map[string]any{"kind": "role"}}, nil, nil)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if result {
		t.Fatal("expected false when the asset has no storage domain")
	}
}

func TestCompile_MissingOperator(t *testing.T) {
	t.Parallel()
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}

	pred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.tags.public_list_intended"), Op: predicate.OpMissing, Value: policy.Bool(true)},
		},
	}

	cp, err := compiler.Compile(pred)
	if err != nil {
		t.Fatal(err)
	}

	// Field is absent
	props := map[string]any{}

	result, err := evaluateWithParams(cp, props, nil, nil)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if !result {
		t.Fatal("expected true for missing field with 'missing' operator")
	}
}

func TestCompile_NestedAnyAll(t *testing.T) {
	t.Parallel()
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}

	// all:
	//   - field: properties.storage.kind, op: eq, value: bucket
	//   - field: properties.storage.access.public_list, op: eq, value: true
	//   - any:
	//       - field: properties.storage.tags.intent, op: missing, value: true
	//       - field: properties.storage.tags.intent, op: ne, value: "true"
	pred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.storage.kind"), Op: predicate.OpEq, Value: policy.Str("bucket")},
			{Field: predicate.NewFieldPath("properties.storage.access.public_list"), Op: predicate.OpEq, Value: policy.Bool(true)},
			{
				Any: []policy.PredicateRule{
					{Field: predicate.NewFieldPath("properties.storage.tags.intent"), Op: predicate.OpMissing, Value: policy.Bool(true)},
					{Field: predicate.NewFieldPath("properties.storage.tags.intent"), Op: predicate.OpNe, Value: policy.Str("true")},
				},
			},
		},
	}

	cp, err := compiler.Compile(pred)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("expression: %s", cp.Expression)

	// Public list bucket without intent tag
	props := map[string]any{
		"storage": map[string]any{
			"kind": "bucket",
			"access": map[string]any{
				"public_list": true,
			},
		},
	}

	result, err := evaluateWithParams(cp, props, nil, nil)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if !result {
		t.Fatal("expected unsafe for public list bucket without intent tag")
	}
}

func TestCompile_ContainsOperator(t *testing.T) {
	t.Parallel()
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}

	pred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.name"), Op: predicate.OpContains, Value: policy.Str("public")},
		},
	}

	cp, err := compiler.Compile(pred)
	if err != nil {
		t.Fatal(err)
	}

	props := map[string]any{"name": "my-public-bucket"}
	result, err := evaluateWithParams(cp, props, nil, nil)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if !result {
		t.Fatal("expected true for string containing 'public'")
	}

	props = map[string]any{"name": "my-private-bucket"}
	result, err = evaluateWithParams(cp, props, nil, nil)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if result {
		t.Fatal("expected false for string not containing 'public'")
	}
}

func TestCompile_ContainsOperator_List(t *testing.T) {
	t.Parallel()
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}

	pred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.actions"), Op: predicate.OpContains, Value: policy.Str("s3:GetObject")},
		},
	}

	cp, err := compiler.Compile(pred)
	if err != nil {
		t.Fatal(err)
	}

	// Case 1: Exact match of element in the list -> true
	props := map[string]any{"actions": []any{"s3:GetObject", "s3:PutObject"}}
	result, err := evaluateWithParams(cp, props, nil, nil)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if !result {
		t.Fatal("expected true for list containing 's3:GetObject'")
	}

	// Case 2: Substring of element but not exact match -> false
	predSubstring := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.actions"), Op: predicate.OpContains, Value: policy.Str("s3:Get")},
		},
	}
	cpSubstring, err := compiler.Compile(predSubstring)
	if err != nil {
		t.Fatal(err)
	}
	result, err = evaluateWithParams(cpSubstring, props, nil, nil)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if result {
		t.Fatal("expected false for list where no element exactly matches 's3:Get' (substring matching on lists is a bug)")
	}
}

func TestCompile_MixedFieldAndNestedPredicate(t *testing.T) {
	t.Parallel()
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}

	pred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{
				Field: predicate.NewFieldPath("properties.storage.kind"),
				Op:    predicate.OpEq,
				Value: policy.Str("bucket"),
				Any: []policy.PredicateRule{
					{Field: predicate.NewFieldPath("properties.storage.versioning.enabled"), Op: predicate.OpEq, Value: policy.Bool(false)},
				},
			},
		},
	}

	cp, err := compiler.Compile(pred)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Case 1: Kind is bucket, versioning is disabled -> unsafe (should match / evaluate to true)
	props1 := map[string]any{
		"storage": map[string]any{
			"kind": "bucket",
			"versioning": map[string]any{
				"enabled": false,
			},
		},
	}
	res1, err := evaluateWithParams(cp, props1, nil, nil)
	if err != nil {
		t.Fatalf("eval 1: %v", err)
	}
	if !res1 {
		t.Fatal("expected unsafe (true) for bucket with versioning disabled")
	}

	// Case 2: Kind is database, versioning is disabled -> safe (should NOT match because kind is not bucket / evaluate to false)
	props2 := map[string]any{
		"storage": map[string]any{
			"kind": "database",
			"versioning": map[string]any{
				"enabled": false,
			},
		},
	}
	res2, err := evaluateWithParams(cp, props2, nil, nil)
	if err != nil {
		t.Fatalf("eval 2: %v", err)
	}
	// Under the buggy implementation, kind is discarded, so this would evaluate to true!
	if res2 {
		t.Fatal("expected safe (false) for database with versioning disabled because kind is not bucket (field condition was discarded!)")
	}
}

func TestCompile_CacheHit(t *testing.T) {
	t.Parallel()
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}

	pred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.x"), Op: predicate.OpEq, Value: policy.Bool(true)},
		},
	}

	cp1, err := compiler.Compile(pred)
	if err != nil {
		t.Fatal(err)
	}
	cp2, err := compiler.Compile(pred)
	if err != nil {
		t.Fatal(err)
	}

	if cp1.Expression != cp2.Expression {
		t.Fatalf("expected same expression, got %q vs %q", cp1.Expression, cp2.Expression)
	}
}

func TestCompile_AnyMatch(t *testing.T) {
	t.Parallel()
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}

	// Build predicate matching the canonical CTL.S3.TENANT.ISOLATION.001:
	// all:
	//   - field: properties.storage.kind, op: eq, value: bucket
	//   - field: properties.storage.tags.tenant_mode, op: eq, value: shared
	//   - field: properties.storage.tags.tenant_prefix, op: present, value: true
	//   - field: identities, op: any_match, value:
	//       all:
	//         - field: type, op: eq, value: app_signer
	//         - field: id, op: contains, value: "appsigner:s3:"
	//         - any:
	//             - field: purpose, op: contains, value: "allow_traversal=true"
	//             - field: purpose, op: contains, value: "enforce_prefix=false"
	pred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.storage.kind"), Op: predicate.OpEq, Value: policy.Str("bucket")},
			{Field: predicate.NewFieldPath("properties.storage.tags.tenant_mode"), Op: predicate.OpEq, Value: policy.Str("shared")},
			{Field: predicate.NewFieldPath("properties.storage.tags.tenant_prefix"), Op: predicate.OpPresent, Value: policy.Bool(true)},
			{
				Field: predicate.NewFieldPath("identities"),
				Op:    predicate.OpAnyMatch,
				Value: policy.NewOperand(map[string]any{
					"all": []any{
						map[string]any{"field": "type", "op": "eq", "value": "app_signer"},
						map[string]any{"field": "id", "op": "contains", "value": "appsigner:s3:"},
						map[string]any{
							"any": []any{
								map[string]any{"field": "purpose", "op": "contains", "value": "allow_traversal=true"},
								map[string]any{"field": "purpose", "op": "contains", "value": "enforce_prefix=false"},
							},
						},
					},
				}),
			},
		},
	}

	cp, err := compiler.Compile(pred)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	t.Logf("expression: %s", cp.Expression)

	// Unsafe: shared bucket with unsafe signer
	props := map[string]any{
		"storage": map[string]any{
			"kind": "bucket",
			"tags": map[string]any{
				"tenant_mode":   "shared",
				"tenant_prefix": "org-123/",
			},
		},
	}
	identities := []any{
		map[string]any{
			"id":      "appsigner:s3:uploads",
			"type":    "app_signer",
			"vendor":  "aws",
			"purpose": "enforce_prefix=false allow_traversal=false",
		},
	}

	result, err := evaluateWithParams(cp, props, nil, identities)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if !result {
		t.Fatal("expected unsafe (true) for signer with enforce_prefix=false")
	}

	// Safe: shared bucket with safe signer
	identities = []any{
		map[string]any{
			"id":      "appsigner:s3:uploads",
			"type":    "app_signer",
			"vendor":  "aws",
			"purpose": "enforce_prefix=true allow_traversal=false",
		},
	}

	result, err = evaluateWithParams(cp, props, nil, identities)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if result {
		t.Fatal("expected safe (false) for signer with enforce_prefix=true")
	}

	// Safe: shared bucket with no identities
	result, err = evaluateWithParams(cp, props, nil, nil)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if result {
		t.Fatal("expected safe (false) for empty identities list")
	}

	// Safe: non-shared bucket (tenant_mode not "shared")
	props["storage"].(map[string]any)["tags"].(map[string]any)["tenant_mode"] = "single"
	result, err = evaluateWithParams(cp, props, nil, identities)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if result {
		t.Fatal("expected safe (false) for non-shared bucket")
	}
}

func TestCompile_ParamReferenceInLtOperator(t *testing.T) {
	t.Parallel()
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}

	// Predicate: min_expiration_days < params.min_retention_days
	// Per Phase 14: the legacy `value: "params.foo"` string fallback
	// has been removed; param references must use the documented
	// `value_from_param` field.
	pred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{
				Field:          predicate.NewFieldPath("properties.storage.lifecycle.min_expiration_days"),
				Op:             predicate.OpLt,
				ValueFromParam: predicate.ParamRef("min_retention_days"),
			},
		},
	}

	cp, err := compiler.Compile(pred)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	t.Logf("expression: %s", cp.Expression)

	// Unsafe: 30 days < 2190 threshold
	props := map[string]any{
		"storage": map[string]any{
			"lifecycle": map[string]any{
				"min_expiration_days": 30,
			},
		},
	}
	params := map[string]any{
		"min_retention_days": 2190,
	}

	result, err := evaluateWithParams(cp, props, params, nil)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if !result {
		t.Fatal("expected unsafe (true) for 30 days < 2190 threshold")
	}

	// Safe: 2555 days >= 2190 threshold
	props["storage"].(map[string]any)["lifecycle"].(map[string]any)["min_expiration_days"] = 2555

	result, err = evaluateWithParams(cp, props, params, nil)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if result {
		t.Fatal("expected safe (false) for 2555 days >= 2190 threshold")
	}
}

func TestCompile_AnyMatchTypedPredicate(t *testing.T) {
	t.Parallel()
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}

	// Build an any_match predicate with a typed UnsafePredicate value
	// (instead of map[string]any from YAML).
	nestedPred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("type"), Op: predicate.OpEq, Value: policy.Str("app_signer")},
			{Field: predicate.NewFieldPath("id"), Op: predicate.OpContains, Value: policy.Str("appsigner:s3:")},
		},
	}

	pred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.storage.kind"), Op: predicate.OpEq, Value: policy.Str("bucket")},
			{
				Field: predicate.NewFieldPath("identities"),
				Op:    predicate.OpAnyMatch,
				Value: policy.NewOperand(nestedPred),
			},
		},
	}

	cp, err := compiler.Compile(pred)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	t.Logf("expression: %s", cp.Expression)

	props := map[string]any{
		"storage": map[string]any{"kind": "bucket"},
	}
	identities := []any{
		map[string]any{
			"id":   "appsigner:s3:uploads",
			"type": "app_signer",
		},
	}

	result, err := evaluateWithParams(cp, props, nil, identities)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if !result {
		t.Fatal("expected unsafe (true) for typed predicate any_match path")
	}
}

func TestCompile_OpPresent_StringTrue(t *testing.T) {
	t.Parallel()
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}
	pred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.storage.kind"), Op: predicate.OpPresent, Value: policy.Str("true")},
		},
	}
	cp, err := compiler.Compile(pred)
	if err != nil {
		t.Fatalf("compile string \"true\" should succeed: %v", err)
	}
	props := map[string]any{"storage": map[string]any{"kind": "bucket"}}
	got, err := evaluateWithParams(cp, props, nil, nil)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if !got {
		t.Error("OpPresent with string \"true\" should match a present field")
	}
}

func TestCompile_OpMissing_StringFalse(t *testing.T) {
	t.Parallel()
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}
	// op: missing, value: "false" — author wants the field to be PRESENT.
	pred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.storage.kind"), Op: predicate.OpMissing, Value: policy.Str("false")},
		},
	}
	cp, err := compiler.Compile(pred)
	if err != nil {
		t.Fatalf("compile string \"false\" should succeed: %v", err)
	}
	// Field is present → predicate (asserting "must NOT be missing") should be true.
	props := map[string]any{"storage": map[string]any{"kind": "bucket"}}
	got, err := evaluateWithParams(cp, props, nil, nil)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if !got {
		t.Error("OpMissing with string \"false\" should evaluate equivalently to bool false " +
			"(author wants the field to be present)")
	}
}

func TestCompile_OpPresent_NonBoolValue_Errors(t *testing.T) {
	t.Parallel()
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}
	pred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.storage.kind"), Op: predicate.OpPresent, Value: policy.NewOperand(42)},
		},
	}
	if _, err := compiler.Compile(pred); err == nil {
		t.Error("OpPresent with non-bool, non-string-bool value should fail compilation")
	}
}

func TestCompile_AsymmetricNullSemantics(t *testing.T) {
	t.Parallel()
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}

	// The core invariant: neither OpEq nor OpNe passes silently on an
	// absent field. Both fire when the asset has the field's domain
	// object, and the engine classifies the finding INDETERMINATE
	// (FieldAbsent evidence). OpEq is gated on the domain object so
	// unrelated asset types stay false.

	eqPred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.storage.encryption.at_rest_enabled"), Op: predicate.OpEq, Value: policy.Bool(true)},
		},
	}
	nePred := policy.UnsafePredicate{
		All: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.storage.encryption.at_rest_enabled"), Op: predicate.OpNe, Value: policy.Bool(true)},
		},
	}

	eqCP, err := compiler.Compile(eqPred)
	if err != nil {
		t.Fatalf("compile eq: %v", err)
	}
	neCP, err := compiler.Compile(nePred)
	if err != nil {
		t.Fatalf("compile ne: %v", err)
	}

	// Case: field absent (extractor drift / new property not yet populated)
	absent := map[string]any{
		"storage": map[string]any{"kind": "bucket"},
	}

	eqResult, err := evaluateWithParams(eqCP, absent, nil, nil)
	if err != nil {
		t.Fatalf("eval eq/absent: %v", err)
	}
	if !eqResult {
		t.Error("OpEq on an absent field must be unknown (true → INDETERMINATE), not a silent pass")
	}

	neResult, err := evaluateWithParams(neCP, absent, nil, nil)
	if err != nil {
		t.Fatalf("eval ne/absent: %v", err)
	}
	if !neResult {
		t.Error("OpNe must be fail-CLOSED: absent field → true (missing safety property = violation)")
	}

	// Case: field present and matching
	present := map[string]any{
		"storage": map[string]any{
			"kind":       "bucket",
			"encryption": map[string]any{"at_rest_enabled": true},
		},
	}

	eqResult, err = evaluateWithParams(eqCP, present, nil, nil)
	if err != nil {
		t.Fatalf("eval eq/present: %v", err)
	}
	if !eqResult {
		t.Error("OpEq with present matching field should return true")
	}

	neResult, err = evaluateWithParams(neCP, present, nil, nil)
	if err != nil {
		t.Fatalf("eval ne/present: %v", err)
	}
	if neResult {
		t.Error("OpNe with present matching field should return false")
	}
}
