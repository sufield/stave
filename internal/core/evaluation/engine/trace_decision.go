package engine

import (
	"cmp"
	"slices"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/ports"
	"github.com/sufield/stave/internal/core/predicate"
	"github.com/sufield/stave/internal/core/trace"
)

// recordDecision writes the final verdict to the trace. It must run after the
// check for missing data: the strategies count a missing field as unsafe or as
// safe, and only the finding says that the check is undecided. The report
// decides by the same finding. unsafe is what foundUnsafe says.
func recordDecision(span ports.AssessmentSpan, ctl *policy.ControlDefinition, check evaluation.ResourceCheck, findings []*evaluation.Finding, unsafe bool, conditions []trace.Condition) {
	verdict, confidence, reason := trace.Verdict(check.Verdict), check.Confidence, check.Reason
	result := map[string]any{}
	switch {
	case len(findings) > 0 && findings[0].IsIndeterminate():
		verdict, confidence = trace.VerdictInconclusive, evaluation.ConfidenceInconclusive
		reason = cmp.Or(findings[0].InconclusiveReason, "data is missing, so the check can't decide")
		if missing := findings[0].MissingFields(); len(missing) > 0 {
			result["missing_fields"] = missing
		}
	case check.IsViolation() && ctl.IsMarker():
		verdict, reason = trace.VerdictMarker, "the marker found its fact; a marker is no violation"
	case check.IsPass() && unsafe:
		verdict, reason = trace.VerdictWithinLimit, "the asset is unsafe now, but still inside the time limit of the control"
	case check.IsViolation():
		reason = cmp.Or(reason, "the unsafe condition holds")
	}
	result["verdict"] = verdict
	result["reason"] = reason
	if len(conditions) > 0 {
		span.RecordStep("verdict_decision", conditions, result)
	} else {
		span.RecordStep("verdict_decision", nil, result)
	}
	span.SetVerdict(string(verdict), string(confidence))
	if len(findings) > 0 {
		span.SetFindingID(findings[0].SpanKey())
	}
	span.End()
}

// readConditions lists the comparisons of the control with the values that the
// asset had when it was last observed.
func readConditions(ctl *policy.ControlDefinition, t *asset.ExposureLifecycle, ids []asset.CloudIdentity) []trace.Condition {
	props := t.Asset().Map()
	if ctl.Type == policy.TypePrefixExposure { // reads fixed fields, and has no predicate
		c := trace.Condition{Field: exposurePath, Operator: "protects", ExpectedValue: ctl.ExposurePrefixes().ProtectedPrefixes.Prefixes()}
		c.ObservedValue, c.Missing = readField(exposurePath, props)
		return []trace.Condition{c}
	}
	var out []trace.Condition
	ctl.UnsafePredicate.Walk(func(r policy.PredicateRule) {
		if r.Op == "" {
			return // only groups other rules
		}
		c := trace.Condition{Field: r.Field.TrimPrefix("properties."), Operator: string(r.Op), ExpectedValue: r.Value.Raw()}
		if r.ValueFromParam != "" {
			c.ExpectedValue, _ = ctl.Params.Get(string(r.ValueFromParam))
		} else if other, ok := c.ExpectedValue.(string); ok && comparesFields(r.Op) {
			c.ExpectedField = other
			c.ExpectedValue, _ = readField(other, props)
		}
		if r.Op == predicate.OpAnyIdentityMatch || c.Field == "identities" {
			c.Field, c.ObservedValue = "identities", append([]asset.CloudIdentity{}, ids...)
		} else {
			c.ObservedValue, c.Missing = readField(r.Field.String(), props)
		}
		out = append(out, c)
	})
	return out
}

const exposurePath = "storage.prefix_exposure"

// readField returns the value of the field, and whether it is missing. Null
// counts as missing, as in the check for missing data.
func readField(field string, props map[string]any) (value any, missing bool) {
	value, _, isConfig := policy.PredicateRule{Field: predicate.NewFieldPath(field)}.FieldValue(props)
	if !isConfig {
		value = props[field] // id, type and vendor
	}
	return value, value == nil
}

func comparesFields(op predicate.Operator) bool {
	return slices.Contains([]predicate.Operator{
		predicate.OpNeqField, predicate.OpNotInField, predicate.OpNotSubsetOfField, predicate.OpAnyInField,
	}, op)
}
