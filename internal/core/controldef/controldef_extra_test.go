package controldef

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"
)

// ---------------------------------------------------------------------------
// Prepare edge cases
// ---------------------------------------------------------------------------

func TestControlDefinitionPrepareNoDuration(t *testing.T) {
	t.Parallel()
	ctl := ControlDefinition{
		Params: NewParams(map[string]any{"some_key": "val"}),
	}
	if err := ctl.Prepare(); err != nil {
		t.Fatalf("Prepare() err = %v", err)
	}
	if !ctl.prepared.Ready {
		t.Fatal("should be ready")
	}
	if ctl.prepared.HasMaxUnsafeDuration {
		t.Fatal("HasMaxUnsafeDuration should be false when param not set")
	}
	if ctl.prepared.MaxUnsafeDuration != 0 {
		t.Fatalf("MaxUnsafeDuration should be 0, got %v", ctl.prepared.MaxUnsafeDuration)
	}
}

func TestControlDefinitionPrepareWithRecurrence(t *testing.T) {
	t.Parallel()
	ctl := ControlDefinition{
		Params: NewParams(map[string]any{
			"recurrence_threshold": 5,
			"window_days":          14,
		}),
	}
	if err := ctl.Prepare(); err != nil {
		t.Fatalf("Prepare() err = %v", err)
	}
	rp := ctl.RecurrencePolicy()
	if rp.Threshold != 5 || rp.WindowDays != 14 {
		t.Fatalf("recurrence policy: %+v", rp)
	}
}

func TestControlDefinitionPrepareWithPrefixExposure(t *testing.T) {
	t.Parallel()
	ctl := ControlDefinition{
		Params: NewParams(map[string]any{
			"allowed_public_prefixes": []string{"public/", "static/"},
			"protected_prefixes":      []string{"private/"},
		}),
	}
	if err := ctl.Prepare(); err != nil {
		t.Fatalf("Prepare() err = %v", err)
	}
	pe := ctl.ExposurePrefixes()
	if pe.AllowedPublicPrefixes.Empty() {
		t.Fatal("AllowedPublicPrefixes should not be empty")
	}
	if pe.ProtectedPrefixes.Empty() {
		t.Fatal("ProtectedPrefixes should not be empty")
	}
}

func TestControlDefinitionMaxUnsafeDuration(t *testing.T) {
	t.Parallel()
	ctl := ControlDefinition{}
	got := ctl.MaxUnsafeDuration()
	if got != 0 {
		t.Fatalf("expected 0, got %v", got)
	}
}

func TestControlDefinitionEnsurePreparedLazy(t *testing.T) {
	t.Parallel()
	ctl := ControlDefinition{
		Params: NewParams(map[string]any{"max_unsafe_duration": "48h"}),
	}
	// Access accessor without calling Prepare()
	d := ctl.MaxUnsafeDuration()
	if d != 48*time.Hour {
		t.Fatalf("expected 48h, got %v", d)
	}
	if !ctl.prepared.Ready {
		t.Fatal("ensurePrepared should have called Prepare()")
	}
}

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

func TestCatalogPackHashNil(t *testing.T) {
	t.Parallel()
	var cat *Catalog
	if cat.PackHash(nil) != "" {
		t.Fatal("nil catalog PackHash should return empty digest")
	}
}

func TestCatalogPackHashEmpty(t *testing.T) {
	t.Parallel()
	cat := NewCatalog(nil)
	if cat.PackHash(nil) != "" {
		t.Fatal("empty catalog PackHash should return empty digest")
	}
}

// ---------------------------------------------------------------------------
// Validator
// ---------------------------------------------------------------------------

func TestValidateControlDefinitionNil(t *testing.T) {
	t.Parallel()
	issues := (*ControlDefinition)(nil).Validate()
	if len(issues) != 0 {
		t.Fatalf("nil control should produce no issues, got %d", len(issues))
	}
}

func TestValidateControlDefinitionMissingMetadata(t *testing.T) {
	t.Parallel()
	ctl := &ControlDefinition{}
	issues := ctl.Validate()
	// Should have issues for missing ID, name, description, and empty predicate
	if len(issues) < 3 {
		t.Fatalf("expected at least 3 issues for empty control, got %d", len(issues))
	}
}

func TestValidateControlDefinitionBadIDFormat(t *testing.T) {
	t.Parallel()
	ctl := &ControlDefinition{
		ID:          kernel.ControlID("BADFORMAT"),
		Name:        "test",
		Description: "test desc",
		UnsafePredicate: UnsafePredicate{
			Any: []PredicateRule{{Field: predicate.NewFieldPath("f"), Op: predicate.OpEq, Value: Bool(true)}},
		},
	}
	issues := ctl.Validate()
	hasBadID := false
	for _, issue := range issues {
		if issue.RuleID == "CONTROL_BAD_ID_FORMAT" {
			hasBadID = true
		}
	}
	if !hasBadID {
		t.Fatal("expected CONTROL_BAD_ID_FORMAT issue")
	}
}

func TestValidateControlDefinitionBadSeverity(t *testing.T) {
	t.Parallel()
	ctl := &ControlDefinition{
		ID:          kernel.ControlID("CTL.TEST.SEV.001"),
		Name:        "test",
		Description: "test desc",
		Severity:    Severity(99),
		UnsafePredicate: UnsafePredicate{
			Any: []PredicateRule{{Field: predicate.NewFieldPath("f"), Op: predicate.OpEq, Value: Bool(true)}},
		},
	}
	issues := ctl.Validate()
	hasBadSev := false
	for _, issue := range issues {
		if issue.RuleID == "CONTROL_BAD_SEVERITY" {
			hasBadSev = true
		}
	}
	if !hasBadSev {
		t.Fatal("expected CONTROL_BAD_SEVERITY issue")
	}
}

func TestValidateControlDefinitionBadType(t *testing.T) {
	t.Parallel()
	ctl := &ControlDefinition{
		ID:          kernel.ControlID("CTL.TEST.TYPE.001"),
		Name:        "test",
		Description: "test desc",
		Type:        ControlType(99),
		UnsafePredicate: UnsafePredicate{
			Any: []PredicateRule{{Field: predicate.NewFieldPath("f"), Op: predicate.OpEq, Value: Bool(true)}},
		},
	}
	issues := ctl.Validate()
	hasBadType := false
	for _, issue := range issues {
		if issue.RuleID == "CONTROL_BAD_TYPE" {
			hasBadType = true
		}
	}
	if !hasBadType {
		t.Fatal("expected CONTROL_BAD_TYPE issue")
	}
}

func TestValidateControlDefinitionEmptyPredicate(t *testing.T) {
	t.Parallel()
	ctl := &ControlDefinition{
		ID:          kernel.ControlID("CTL.TEST.EMPTY.001"),
		Name:        "test",
		Description: "test desc",
	}
	issues := ctl.Validate()
	hasEmptyPred := false
	for _, issue := range issues {
		if issue.RuleID == "CONTROL_EMPTY_PREDICATE" {
			hasEmptyPred = true
		}
	}
	if !hasEmptyPred {
		t.Fatal("expected CONTROL_EMPTY_PREDICATE issue")
	}
}

func TestPredicateRule_IsEmpty(t *testing.T) {
	t.Parallel()

	// Zero-value rule is an empty leaf.
	emptyRule := PredicateRule{}
	if !emptyRule.IsEmpty() {
		t.Error("zero-value rule should be empty")
	}

	// Rule with field is not empty.
	withField := PredicateRule{Field: predicate.NewFieldPath("foo")}
	if withField.IsEmpty() {
		t.Error("rule with field should not be empty")
	}

	// Rule with operator is not empty.
	withOp := PredicateRule{Op: predicate.OpEq}
	if withOp.IsEmpty() {
		t.Error("rule with operator should not be empty")
	}

	// Rule with nested Any is not a leaf, so not empty.
	withAny := PredicateRule{Any: []PredicateRule{{Field: predicate.NewFieldPath("foo"), Op: predicate.OpEq}}}
	if withAny.IsEmpty() {
		t.Error("rule with nested Any rules should not be empty")
	}

	// Rule with nested All is not a leaf, so not empty.
	withAll := PredicateRule{All: []PredicateRule{{Field: predicate.NewFieldPath("foo"), Op: predicate.OpEq}}}
	if withAll.IsEmpty() {
		t.Error("rule with nested All rules should not be empty")
	}
}

func TestValidateControlDefinitionEmptyPredicateRule(t *testing.T) {
	t.Parallel()
	ctl := &ControlDefinition{
		ID:          kernel.ControlID("CTL.TEST.EMPTYRULE.001"),
		Name:        "test",
		Description: "test desc",
		UnsafePredicate: UnsafePredicate{
			Any: []PredicateRule{
				{}, // empty leaf rule
			},
		},
	}
	issues := ctl.Validate()
	hasEmptyPred := false
	for _, issue := range issues {
		if issue.RuleID == "CONTROL_EMPTY_PREDICATE" {
			hasEmptyPred = true
		}
	}
	if !hasEmptyPred {
		t.Fatal("expected CONTROL_EMPTY_PREDICATE issue for empty leaf rule")
	}
}

func TestValidateControlDefinitionUnsupportedOperator(t *testing.T) {
	t.Parallel()
	ctl := &ControlDefinition{
		ID:          kernel.ControlID("CTL.TEST.OP.001"),
		Name:        "test",
		Description: "test desc",
		UnsafePredicate: UnsafePredicate{
			Any: []PredicateRule{
				{Field: predicate.NewFieldPath("f"), Op: predicate.Operator("bogus_op"), Value: Bool(true)},
			},
		},
	}
	issues := ctl.Validate()
	hasUnsupportedOp := false
	for _, issue := range issues {
		if issue.RuleID == "CONTROL_UNSUPPORTED_OPERATOR" {
			hasUnsupportedOp = true
		}
	}
	if !hasUnsupportedOp {
		t.Fatal("expected CONTROL_UNSUPPORTED_OPERATOR issue")
	}
}

func TestValidateControlDefinitionUndefinedParam(t *testing.T) {
	t.Parallel()
	ctl := &ControlDefinition{
		ID:          kernel.ControlID("CTL.TEST.PARAM.001"),
		Name:        "test",
		Description: "test desc",
		UnsafePredicate: UnsafePredicate{
			Any: []PredicateRule{
				{Field: predicate.NewFieldPath("f"), Op: predicate.OpEq, ValueFromParam: predicate.ParamRef("missing_key")},
			},
		},
	}
	issues := ctl.Validate()
	hasUndefined := false
	for _, issue := range issues {
		if issue.RuleID == "CONTROL_UNDEFINED_PARAM" {
			hasUndefined = true
		}
	}
	if !hasUndefined {
		t.Fatal("expected CONTROL_UNDEFINED_PARAM issue")
	}
}

func TestValidateControlDefinitionBadDurationParam(t *testing.T) {
	t.Parallel()
	ctl := &ControlDefinition{
		ID:          kernel.ControlID("CTL.TEST.DUR.001"),
		Name:        "test",
		Description: "test desc",
		Params:      NewParams(map[string]any{"max_unsafe_duration": "invalid-dur"}),
		UnsafePredicate: UnsafePredicate{
			Any: []PredicateRule{{Field: predicate.NewFieldPath("f"), Op: predicate.OpEq, Value: Bool(true)}},
		},
	}
	issues := ctl.Validate()
	hasBadDur := false
	for _, issue := range issues {
		if issue.RuleID == "CONTROL_BAD_DURATION_PARAM" {
			hasBadDur = true
		}
	}
	if !hasBadDur {
		t.Fatal("expected CONTROL_BAD_DURATION_PARAM issue")
	}
}

func TestValidateControlDefinitionEmptyDurationParam(t *testing.T) {
	t.Parallel()
	ctl := &ControlDefinition{
		ID:          kernel.ControlID("CTL.TEST.DUR.002"),
		Name:        "test",
		Description: "test desc",
		Params:      NewParams(map[string]any{"max_unsafe_duration": 123}), // not a string
		UnsafePredicate: UnsafePredicate{
			Any: []PredicateRule{{Field: predicate.NewFieldPath("f"), Op: predicate.OpEq, Value: Bool(true)}},
		},
	}
	issues := ctl.Validate()
	hasBadDur := false
	for _, issue := range issues {
		if issue.RuleID == "CONTROL_BAD_DURATION_PARAM" {
			hasBadDur = true
		}
	}
	if !hasBadDur {
		t.Fatal("expected CONTROL_BAD_DURATION_PARAM for non-string duration")
	}
}

func TestValidateControlDefinitionValidDuration(t *testing.T) {
	t.Parallel()
	ctl := &ControlDefinition{
		ID:          kernel.ControlID("CTL.TEST.DUR.003"),
		Name:        "test",
		Description: "test desc",
		Params:      NewParams(map[string]any{"max_unsafe_duration": "7d"}),
		UnsafePredicate: UnsafePredicate{
			Any: []PredicateRule{{Field: predicate.NewFieldPath("f"), Op: predicate.OpEq, Value: Bool(true)}},
		},
	}
	issues := ctl.Validate()
	for _, issue := range issues {
		if issue.RuleID == "CONTROL_BAD_DURATION_PARAM" {
			t.Fatal("should not have CONTROL_BAD_DURATION_PARAM for valid duration")
		}
	}
}

func TestValidateControlDefinitionSeverityNoneAccepted(t *testing.T) {
	t.Parallel()
	ctl := &ControlDefinition{
		ID:          kernel.ControlID("CTL.TEST.SEVNONE.001"),
		Name:        "test",
		Description: "test desc",
		Severity:    SeverityNone,
		UnsafePredicate: UnsafePredicate{
			Any: []PredicateRule{{Field: predicate.NewFieldPath("f"), Op: predicate.OpEq, Value: Bool(true)}},
		},
	}
	issues := ctl.Validate()
	for _, issue := range issues {
		if issue.RuleID == "CONTROL_BAD_SEVERITY" {
			t.Fatal("SeverityNone should be accepted")
		}
	}
}

func TestValidateControlDefinitionTypeUnknownAccepted(t *testing.T) {
	t.Parallel()
	ctl := &ControlDefinition{
		ID:          kernel.ControlID("CTL.TEST.TYPEUNK.001"),
		Name:        "test",
		Description: "test desc",
		Type:        TypeUnknown,
		UnsafePredicate: UnsafePredicate{
			Any: []PredicateRule{{Field: predicate.NewFieldPath("f"), Op: predicate.OpEq, Value: Bool(true)}},
		},
	}
	issues := ctl.Validate()
	for _, issue := range issues {
		if issue.RuleID == "CONTROL_BAD_TYPE" {
			t.Fatal("TypeUnknown should be accepted")
		}
	}
}

// ---------------------------------------------------------------------------
// CheckEffectiveness
// ---------------------------------------------------------------------------

func TestCheckEffectivenessNilEval(t *testing.T) {
	t.Parallel()
	issues := CheckEffectiveness(nil, nil, nil)
	if len(issues) != 0 {
		t.Fatal("nil eval should return no issues")
	}
}

func TestCheckEffectivenessNeverTriggered(t *testing.T) {
	t.Parallel()
	controls := []ControlDefinition{
		{ID: kernel.ControlID("CTL.TEST.001"), Name: "test"},
	}
	snapshots := []asset.Snapshot{}
	eval := func(_ *ControlDefinition, _ asset.Asset, _ []asset.CloudIdentity) (bool, error) {
		return false, nil
	}
	issues := CheckEffectiveness(controls, snapshots, eval)
	if len(issues) != 1 {
		t.Fatalf("expected 1 issue, got %d", len(issues))
	}
}

func TestCheckEffectivenessTriggered(t *testing.T) {
	t.Parallel()
	controls := []ControlDefinition{
		{ID: kernel.ControlID("CTL.TEST.001"), Name: "test"},
	}
	snapshots := []asset.Snapshot{
		{Assets: []asset.Asset{{ID: "a1"}}},
	}
	eval := func(_ *ControlDefinition, _ asset.Asset, _ []asset.CloudIdentity) (bool, error) {
		return true, nil
	}
	issues := CheckEffectiveness(controls, snapshots, eval)
	if len(issues) != 0 {
		t.Fatalf("expected 0 issues for triggered control, got %d", len(issues))
	}
}

func TestCheckEffectivenessRespectsAppliesToAssetType(t *testing.T) {
	t.Parallel()
	controls := []ControlDefinition{
		{
			ID:                   kernel.ControlID("CTL.TEST.001"),
			Name:                 "test s3 control",
			ApplicableAssetTypes: []kernel.AssetType{"aws_s3_bucket"},
		},
	}
	// The snapshot contains only an IAM role asset (not S3 bucket)
	snapshots := []asset.Snapshot{
		{
			Assets: []asset.Asset{
				{
					ID:   "arn:aws:iam::123456789012:role/my-role",
					Type: kernel.AssetType("aws_iam_role"),
				},
			},
		},
	}
	// The evaluator says any asset is unsafe
	eval := func(_ *ControlDefinition, _ asset.Asset, _ []asset.CloudIdentity) (bool, error) {
		return true, nil
	}
	issues := CheckEffectiveness(controls, snapshots, eval)
	// Under buggy code, it evaluates the rule on aws_iam_role, gets true, and thinks the control triggered (0 issues).
	// Under correct code, since aws_iam_role is not applicable, the control is never evaluated/triggered on it (1 issue).
	if len(issues) != 1 {
		t.Fatalf("expected 1 issue (control never matched applicable asset type), got %d", len(issues))
	}
}

// ---------------------------------------------------------------------------
// ExtractMisconfigurations
// ---------------------------------------------------------------------------

func TestExtractMisconfigurationsNil(t *testing.T) {
	t.Parallel()
	result := ExtractMisconfigurations(nil, nil)
	if result != nil {
		t.Fatal("nil predicate should return nil")
	}
}

// An object compared with "" only asks whether it was collected: it isn't
// evidence, and "change tags to empty" isn't a fix. Not collected stays, so
// that the result is undecided.
func TestExtractMisconfigurationsCollectedGuard(t *testing.T) {
	t.Parallel()
	pred := &UnsafePredicate{All: []PredicateRule{
		{Field: predicate.NewFieldPath("properties.storage.tags"), Op: predicate.OpNe, Value: Str("")},
	}}
	for name, tc := range map[string]struct {
		storage map[string]any
		want    int
	}{
		"collected":     {map[string]any{"tags": map[string]any{"a": "b"}}, 0},
		"empty":         {map[string]any{"tags": map[string]any{}}, 0},
		"not collected": {map[string]any{}, 1},
		"a text":        {map[string]any{"tags": "x"}, 1},
	} {
		ctx := &EvalContext{properties: map[string]any{"storage": tc.storage}}
		if got := ExtractMisconfigurations(pred, ctx); len(got) != tc.want {
			t.Errorf("%s: %v, want %d", name, got, tc.want)
		}
	}
}

func TestExtractMisconfigurationsEmpty(t *testing.T) {
	t.Parallel()
	pred := &UnsafePredicate{}
	ctx := &EvalContext{properties: map[string]any{}}
	result := ExtractMisconfigurations(pred, ctx)
	if result != nil {
		t.Fatal("empty predicate should return nil")
	}
}

func TestExtractMisconfigurationsSorted(t *testing.T) {
	t.Parallel()
	pred := &UnsafePredicate{
		Any: []PredicateRule{
			{Field: predicate.NewFieldPath("properties.z_field"), Op: predicate.OpEq, Value: Bool(true)},
			{Field: predicate.NewFieldPath("properties.a_field"), Op: predicate.OpEq, Value: Bool(false)},
		},
	}
	ctx := &EvalContext{
		properties: map[string]any{
			"z_field": true,
			"a_field": false,
		},
	}
	results := ExtractMisconfigurations(pred, ctx)
	if len(results) != 2 {
		t.Fatalf("expected 2 misconfigurations, got %d", len(results))
	}
	// Should be sorted by Property
	if results[0].Property.String() != "a_field" {
		t.Fatalf("expected a_field first, got %s", results[0].Property)
	}
}

func TestExtractMisconfigurationsDedup(t *testing.T) {
	t.Parallel()
	pred := &UnsafePredicate{
		Any: []PredicateRule{
			{Field: predicate.NewFieldPath("properties.x"), Op: predicate.OpEq, Value: Bool(true)},
		},
		All: []PredicateRule{
			{Field: predicate.NewFieldPath("properties.x"), Op: predicate.OpEq, Value: Bool(true)},
		},
	}
	ctx := &EvalContext{
		properties: map[string]any{"x": true},
	}
	results := ExtractMisconfigurations(pred, ctx)
	if len(results) != 1 {
		t.Fatalf("expected 1 after dedup, got %d", len(results))
	}
}

// ---------------------------------------------------------------------------
// ExpiryDate UnmarshalText
// ---------------------------------------------------------------------------

func TestExpiryDateUnmarshalText(t *testing.T) {
	t.Parallel()
	var d ExpiryDate
	if err := d.UnmarshalText([]byte("2026-03-15")); err != nil {
		t.Fatal(err)
	}
	if d.String() != "2026-03-15" {
		t.Fatalf("got %q", d.String())
	}

	// null
	var d2 ExpiryDate
	if err := d2.UnmarshalText([]byte("null")); err != nil {
		t.Fatal(err)
	}
	if !d2.IsZero() {
		t.Fatal("null should result in zero")
	}

	// empty
	var d3 ExpiryDate
	if err := d3.UnmarshalText([]byte("")); err != nil {
		t.Fatal(err)
	}
	if !d3.IsZero() {
		t.Fatal("empty should result in zero")
	}

	// bad
	var d4 ExpiryDate
	if err := d4.UnmarshalText([]byte("bad-date")); err == nil {
		t.Fatal("expected error")
	}
}

// ---------------------------------------------------------------------------
// ExceptionConfig with expired rule
// ---------------------------------------------------------------------------

func TestExceptionConfigExpiredRule(t *testing.T) {
	t.Parallel()
	expires, _ := ParseExpiryDate("2026-01-01")
	rules := []ExceptionRule{
		{ControlID: "CTL.TEST.001", AssetID: "bucket-a", Reason: "expired", Expires: expires},
	}
	cfg := NewExceptionConfig(rules)
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC) // past expiry

	r := cfg.ShouldExcept("CTL.TEST.001", "bucket-a", now)
	if r != nil {
		t.Fatal("expired rule should not match")
	}
}

// ---------------------------------------------------------------------------
// Severity YAML marshal/unmarshal
// ---------------------------------------------------------------------------

func TestSeverityMarshalYAML(t *testing.T) {
	t.Parallel()
	v, err := SeverityHigh.MarshalYAML()
	if err != nil {
		t.Fatal(err)
	}
	if v != "high" {
		t.Fatalf("MarshalYAML = %v, want 'high'", v)
	}
}

func TestSeverityUnmarshalYAML(t *testing.T) {
	t.Parallel()
	var s Severity
	err := s.UnmarshalYAML(func(v any) error {
		p, _ := v.(*string)
		*p = "medium"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if s != SeverityMedium {
		t.Fatalf("got %v, want SeverityMedium", s)
	}
}

// ---------------------------------------------------------------------------
// ControlType YAML marshal/unmarshal
// ---------------------------------------------------------------------------

func TestControlTypeMarshalText(t *testing.T) {
	t.Parallel()
	b, err := TypeUnsafeDuration.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "unsafe_duration" {
		t.Fatalf("got %q", string(b))
	}
}

func TestControlTypeUnmarshalText(t *testing.T) {
	t.Parallel()
	var ct ControlType
	if err := ct.UnmarshalText([]byte("prefix_exposure")); err != nil {
		t.Fatal(err)
	}
	if ct != TypePrefixExposure {
		t.Fatalf("got %v, want TypePrefixExposure", ct)
	}
}

func TestControlTypeMarshalYAML(t *testing.T) {
	t.Parallel()
	v, err := TypeUnsafeState.MarshalYAML()
	if err != nil {
		t.Fatal(err)
	}
	if v != "unsafe_state" {
		t.Fatalf("MarshalYAML = %v", v)
	}
}

func TestControlTypeUnmarshalYAML(t *testing.T) {
	t.Parallel()
	var ct ControlType
	err := ct.UnmarshalYAML(func(v any) error {
		*(v.(*string)) = "unsafe_recurrence"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if ct != TypeUnsafeRecurrence {
		t.Fatalf("got %v, want TypeUnsafeRecurrence", ct)
	}
}

// ---------------------------------------------------------------------------
// Misconfiguration String fallback
// ---------------------------------------------------------------------------

func TestMisconfigurationStringDefaultOperator(t *testing.T) {
	t.Parallel()
	m := Misconfiguration{
		Property:    predicate.NewFieldPath("properties.x"),
		Operator:    predicate.Operator("custom_op"),
		ActualValue: "val",
	}
	got := m.String()
	if got == "" {
		t.Fatal("expected non-empty string")
	}
}

// ---------------------------------------------------------------------------
// ControlParams JSON round-trip with values
// ---------------------------------------------------------------------------

func TestControlParamsJSONRoundTrip(t *testing.T) {
	t.Parallel()
	p := NewParams(map[string]any{"key": "value", "num": float64(42)})
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var p2 ControlParams
	if err := json.Unmarshal(data, &p2); err != nil {
		t.Fatal(err)
	}
	if p2.Len() != 2 {
		t.Fatalf("expected 2 params, got %d", p2.Len())
	}
}

// ---------------------------------------------------------------------------
// PrefixSet overlap reversed containment
// ---------------------------------------------------------------------------

func TestPrefixSetOverlapReversedContainment(t *testing.T) {
	t.Parallel()
	allowed := NewPrefixSet("public/images/secret")
	protected := NewPrefixSet("public/images")

	conflict := allowed.Overlap(protected)
	if conflict == nil {
		t.Fatal("expected overlap")
	}
}

func TestPrefixSetOverlapNoOverlap(t *testing.T) {
	t.Parallel()
	a := NewPrefixSet("alpha")
	b := NewPrefixSet("beta")
	if a.Overlap(b) != nil {
		t.Fatal("no overlap expected")
	}
}

// ---------------------------------------------------------------------------
// StableRemediationPlanID
// ---------------------------------------------------------------------------

type mockIDGen struct{}

func (mockIDGen) GenerateID(prefix string, components ...string) string {
	var result strings.Builder
	result.WriteString(prefix)
	for _, p := range components {
		result.WriteString("-" + p)
	}
	return result.String()
}

func TestStableRemediationPlanID(t *testing.T) {
	t.Parallel()
	gen := mockIDGen{}
	id := StableRemediationPlanID(gen, kernel.ControlID("CTL.TEST.001"), asset.ID("bucket-a"))
	if id == "" {
		t.Fatal("expected non-empty ID")
	}
}

func TestStableRemediationGroupID(t *testing.T) {
	t.Parallel()
	gen := mockIDGen{}
	id := StableRemediationGroupID(gen, asset.ID("bucket-a"), "hash123")
	if id == "" {
		t.Fatal("expected non-empty ID")
	}
}
