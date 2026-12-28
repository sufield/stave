package validatecmd

import (
	"strings"
	"testing"

	"github.com/sufield/stave/internal/core/controlcheck"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"
)

// An any block over all branches is confirmed only by a branch whose every
// leaf holds on present data, never by one leaf such as the shared kind.
func TestAnyOverAllBranches_SNS(t *testing.T) {
	ctl := builtinByIDOrFatal(t, "CTL.SNS.POLICY.CLOUDWATCH.NOSOURCE.001")
	verdict := verdictFunc(t)
	topic := func(sns map[string]any) policy.ControlTest {
		return policy.ControlTest{Asset: policy.TestAsset{
			AssetID: "arn:aws:sns:us-east-1:111122223333:t", AssetType: "aws_sns_topic", Vendor: "aws",
			Properties: map[string]any{"messaging": map[string]any{"kind": "topic", "sns": sns}},
		}}
	}
	for _, tc := range []struct {
		name string
		sns  map[string]any
		want string
	}{
		{"cloudwatch safe, eventbridge absent", map[string]any{"policy_allows_cloudwatch": true, "policy_cloudwatch_has_source": true}, controlcheck.Inconclusive},
		{"only kind known", map[string]any{}, controlcheck.Inconclusive},
		{"cloudwatch safe, events false", map[string]any{"policy_allows_cloudwatch": true, "policy_cloudwatch_has_source": true, "policy_allows_events": false}, controlcheck.Pass},
		{"eventbridge unsafe", map[string]any{"policy_allows_events": true, "policy_events_has_source": false}, controlcheck.Violation},
	} {
		got, err := verdict(ctl, topic(tc.sns))
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}

// Every built-in control shaped any: [all: [kind, ...], all: [kind, ...]]
// must not report a confirmed violation on an asset that supplies only kind.
func TestAnyOverAllBranches_KindOnly(t *testing.T) {
	ctls, err := builtinCatalog()
	if err != nil {
		t.Fatal(err)
	}
	verdict := verdictFunc(t)
	shaped := 0
	for i := range ctls {
		ctl := &ctls[i]
		kind, ok := kindOnlyBranches(ctl.UnsafePredicate.Any)
		if !ok || !ctl.HasApplicableAssetTypes() {
			continue
		}
		shaped++
		props := map[string]any{}
		parts := strings.Split(strings.TrimPrefix(kind.Field.String(), "properties."), ".")
		cur := props
		for _, p := range parts[:len(parts)-1] {
			next := map[string]any{}
			cur[p] = next
			cur = next
		}
		cur[parts[len(parts)-1]] = kind.Value.Raw()
		got, err := verdict(ctl, policy.ControlTest{Asset: policy.TestAsset{
			AssetID: "kind-only", AssetType: string(ctl.ApplicableAssetTypes[0]), Vendor: "aws", Properties: props,
		}})
		if err != nil {
			t.Fatalf("%s: %v", ctl.ID, err)
		}
		if got == controlcheck.Violation {
			t.Errorf("%s: only %s known, got a confirmed violation", ctl.ID, kind.Field)
		}
	}
	if shaped < 10 {
		t.Fatalf("found %d controls shaped any over all with a kind leaf, want at least 10", shaped)
	}
}

// kindOnlyBranches reports whether every branch of an any block is an all
// group whose first leaf is the same "properties.<x>.kind eq" rule.
func kindOnlyBranches(branches []policy.PredicateRule) (policy.PredicateRule, bool) {
	if len(branches) < 2 {
		return policy.PredicateRule{}, false
	}
	var kind policy.PredicateRule
	for i, b := range branches {
		if len(b.All) == 0 || !strings.HasSuffix(b.All[0].Field.String(), ".kind") || b.All[0].Op != predicate.OpEq {
			return policy.PredicateRule{}, false
		}
		if i == 0 {
			kind = b.All[0]
		} else if b.All[0].Field.String() != kind.Field.String() {
			return policy.PredicateRule{}, false
		}
	}
	return kind, true
}

func builtinByIDOrFatal(t *testing.T, id string) *policy.ControlDefinition {
	t.Helper()
	ctl, err := builtinStore().ByID(kernel.ControlID(id))
	if err != nil || ctl == nil {
		t.Fatalf("built-in control %s: %v, %v", id, ctl, err)
	}
	return ctl
}

func verdictFunc(t *testing.T) func(*policy.ControlDefinition, policy.ControlTest) (string, error) {
	t.Helper()
	lk, err := checkLookups()
	if err != nil {
		t.Fatal(err)
	}
	return lk.Verdict
}
