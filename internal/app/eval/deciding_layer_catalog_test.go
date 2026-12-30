package eval

import (
	"cmp"
	"path"
	"slices"
	"testing"

	"github.com/sufield/stave/internal/adapters/controls/builtin"
	"github.com/sufield/stave/internal/adapters/predicate"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
)

// The layer is where the fix is made, also if the control's name mentions another one.
func TestDecidingLayerOfCatalogControls(t *testing.T) {
	want := map[string]evaluation.DecidingLayer{
		"CTL.IAM.SCP.CREATEACCOUNT.001":                evaluation.LayerSCPCeiling,
		"CTL.IAM.SCP.DANGEROUS.ALLOWS.001":             evaluation.LayerSCPCeiling,
		"CTL.IAM.SCP.OU.COVERAGE.001":                  evaluation.LayerSCPCeiling,
		"CTL.IAM.SCP.TRAIL.PROTECT.001":                evaluation.LayerSCPCeiling,
		"CTL.IAM.SCP.TAGAUTH.*":                        evaluation.LayerSCPCeiling,
		"CTL.IAM.RCP.TAGAUTH.SESSION.001":              evaluation.LayerResourcePolicy,
		"CTL.IAM.AGENT.LONGLIVEDKEYS.001":              evaluation.LayerCredentialManagement,
		"CTL.IAM.CREDENTIAL.CICD.*":                    evaluation.LayerCredentialManagement,
		"CTL.IAM.CERT.EXPIRED.001":                     evaluation.LayerCredentialManagement,
		"CTL.IAM.CREDENTIAL.CFN.001":                   "",
		"CTL.IAM.CREDENTIAL.USERDATA.001":              "",
		"CTL.IAM.FEDERATION.001":                       evaluation.LayerFederation,
		"CTL.IAM.USER.NEWSERVICE.001":                  evaluation.LayerFederation,
		"CTL.IAM.ROLE.LAMBDA.SCOPING.001":              evaluation.LayerTrustPolicy,
		"CTL.IAM.CROSS.ENV.PATH.001":                   evaluation.LayerTrustPolicy,
		"CTL.IAM.ROLECHAIN.DEPTH.001":                  evaluation.LayerTrustPolicy,
		"CTL.IAM.FEDERATION.ROLEMAPPING.001":           evaluation.LayerTrustPolicy,
		"CTL.IAM.FEDERATION.SAML.AUDIENCE.001":         evaluation.LayerTrustPolicy,
		"CTL.IAM.FEDERATION.SESSIONTAG.001":            evaluation.LayerTrustPolicy,
		"CTL.IAM.OIDC.*.SUBJECT.001":                   evaluation.LayerTrustPolicy,
		"CTL.IAM.BOUNDARY.ESCAPE.001":                  evaluation.LayerIdentityPolicy,
		"CTL.IAM.ESCALATE.DELETEBOUNDARY.001":          evaluation.LayerIdentityPolicy,
		"CTL.IAM.AGENT.CHAIN.SENSITIVE.001":            evaluation.LayerIdentityPolicy,
		"CTL.IAM.CROSS.ENV.001":                        evaluation.LayerIdentityPolicy,
		"CTL.IAM.TRUST.OIDC.001":                       evaluation.LayerTrustPolicy,
		"CTL.IAM.TRUST.OIDC.002":                       evaluation.LayerTrustPolicy,
		"CTL.IAM.TRUST.OIDC.[A-Z]*":                    evaluation.LayerTrustPolicy,
		"CTL.IAM.TRUST.OIDC.003":                       evaluation.LayerIdentityPolicy,
		"CTL.IAM.CICD.SCOPE.001":                       evaluation.LayerIdentityPolicy,
		"CTL.IAM.POLICY.THIRDPARTY.DATAACCESS.001":     evaluation.LayerIdentityPolicy,
		"CTL.IAM.ROLE.CROSSACCOUNT.READONLYACCESS.001": evaluation.LayerIdentityPolicy,
		"CTL.IAM.ROLE.THIRDPARTY.DATAACCESS.001":       evaluation.LayerIdentityPolicy,
		"CTL.IAM.VENDOR.OVERPRIVILEGED.001":            evaluation.LayerIdentityPolicy,
		"CTL.IAM.ROLESANYWHERE.PROFILE.SCOPE.001":      evaluation.LayerIdentityPolicy,
		"CTL.IAM.BOUNDARY.MISSING.001":                 evaluation.LayerIdentityPolicy,
		"CTL.IAM.LIST.RESTRICT.001":                    evaluation.LayerIdentityPolicy,
		"CTL.IAM.OAUTH.NOINTROSPECTION.001":            evaluation.LayerIdentityPolicy,
		"CTL.IAM.OAUTH.NOREVOCATION.001":               evaluation.LayerIdentityPolicy,
		"CTL.IAM.ESCALATE.EC2CREATETAGS.001":           evaluation.LayerSCPCeiling,
		"CTL.IAM.POLICY.QUARANTINE.001":                evaluation.LayerCredentialManagement,
		"CTL.IAM.IDENTITY.USERS.EXCESSIVE.001":         evaluation.LayerFederation,
		"CTL.IAM.SESSION.DURATION.001":                 "",
		"CTL.IAM.AGENT.SESSION.DURATION.001":           "",
		"CTL.IAM.FEDERATION.SESSION.DURATION.001":      "",
		"CTL.IAM.ANALYZER.*.001":                       "",
		"CTL.IAM.POLICY.CONDITION.ORGID.001":           "",
		"CTL.IAM.RESOURCE.POLICY.CROSS.ENV.001":        "",
		"CTL.IAM.ROLE.UNUSED.001":                      "",
		"CTL.IAM.IDENTITY.RATIO.001":                   "",
		"CTL.IAM.IDENTITY.ROOTACCOUNT.001":             "",
		"CTL.IAM.ORG.MGMT.PRINCIPALS.001":              "",
		"CTL.IAM.ROLE.INTENTTAG.001":                   "",
		"CTL.IAM.MARKER.PRODUCTION.001":                "",
		"CTL.IAM.INCOMPLETE.001":                       "",
		"CTL.IAM.ROLE.ENTROPY.INCOMPLETE.001":          "",
		"CTL.IAM.SAML.ENTITYID.001":                    "",
		"CTL.IAM.VENDOR.DORMANT.001":                   evaluation.LayerTrustPolicy,
		"CTL.IAM.TRUST.DUAL.001":                       evaluation.LayerTrustPolicy,
		"CTL.IAM.ROOT.MFA.001":                         evaluation.LayerCredentialManagement,
		"CTL.IAM.ROOT.HWMFA.001":                       evaluation.LayerCredentialManagement,
		"CTL.IAM.ROLE.INTENTMISMATCH.001":              evaluation.LayerIdentityPolicy,
		"CTL.IAM.ROLE.PERMISSIONDRIFT.001":             evaluation.LayerIdentityPolicy,
		"CTL.IAM.USER.PERMISSIONDRIFT.001":             evaluation.LayerIdentityPolicy,
		"CTL.IAM.SCP.ASSUMEROOT.001":                   evaluation.LayerSCPCeiling,
		"CTL.IAM.TRUST.WILDCARD.001":                   evaluation.LayerTrustPolicy,
		"CTL.IAM.SSO.PERMSET.ADMIN.001":                evaluation.LayerFederation,
		"CTL.IAM.ESCALATE.ATTACHUSERPOLICY.001":        evaluation.LayerIdentityPolicy,
	}
	controls, err := builtin.NewControlStore(builtin.EmbeddedFS(), "embedded",
		builtin.WithAliasResolver(predicate.ResolverFunc())).All()
	if err != nil {
		t.Fatal(err)
	}
	for pattern, layer := range want {
		matched := false
		for i := range controls {
			id := controls[i].ID.String()
			if ok, _ := path.Match(pattern, id); !ok {
				continue
			}
			matched = true
			trace := fieldTrace(controls[i].UnsafePredicate.Any)
			trace = append(trace, fieldTrace(controls[i].UnsafePredicate.All)...)
			slices.SortFunc(trace, func(a, b evaluation.MatchedClause) int { // as in a finding
				return cmp.Compare(a.ObservationKey, b.ObservationKey)
			})
			if got := inferDecidingLayer(trace); got != layer {
				t.Errorf("%s: got %q, want %q", id, got, layer)
			}
		}
		if !matched {
			t.Errorf("no control matches %s", pattern)
		}
	}
}

func fieldTrace(rules []policy.PredicateRule) []evaluation.MatchedClause {
	var trace []evaluation.MatchedClause
	for i := range rules {
		if f := rules[i].Field.String(); f != "" {
			trace = append(trace, evaluation.MatchedClause{
				ObservationKey: kernel.FromFieldPath(f), Operator: rules[i].Op, ObservedValue: "unsafe"})
		}
		trace = append(trace, fieldTrace(rules[i].Any)...)
		trace = append(trace, fieldTrace(rules[i].All)...)
	}
	return trace
}
