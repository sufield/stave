package architecture_test

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
)

// A claim is something that the name or the text of a chain can say, with the
// words that say it and the fields that show it.
type claim struct {
	name   string
	words  *regexp.Regexp
	fields []string
}

var claims = []claim{
	{"public", regexp.MustCompile(`\b(public|publicly|internet|anyone|anonymous|unauthenticated)\b`), []string{
		"api.network.is_public", "apiserver.anonymous_auth_enabled", "archive.glacier.policy_public",
		"backup.vault_policy.policy_public",
		"cache.auth_token_enabled", "compute.concurrency.public_unlimited",
		"compute.function.api_gateway.has_unauthenticated_route",
		"compute.is_public", "compute.lambda.layer_public", "compute.network.direct_internet_access",
		"compute.network.has_public_ip", "compute.policy.public_invoke_has_source_condition",
		"compute.serverlessrepo.application_policy_public", "container.network.in_public_subnet",
		"container_registry.access.public", "database.access.publicly_accessible",
		"database.dynamodb.resource_policy_public", "database.snapshot.is_public", "endpoint.public_access",
		"governance.access.is_public", "governance.events.bus_policy_public",
		"governance.policy.has_public_access", "kubelet.anonymous_auth_enabled",
		"m365.collaboration.teams.anon_join_enabled", "media.mediastore.container_policy_public",
		"messaging.policy.has_public_access", "messaging.ses.authorization_policy_public",
		"monitoring.cloudwatch.resource_policy_public", "network.subnet.map_public_ip",
		"reachability.anonymous_path.reachable", "reachability.exfiltration.path_to_internet_exists",
		"search_service.access.publicly_accessible", "secret.policy.has_public_access",
		"storage.access.effective_network_scope", "storage.access.public_list", "storage.access.public_read",
		"storage.logging_destination.public_access_blocked", "storage.replication.destination_public",
		"waf.origin_lockdown.allows_direct_ingress",
	}},
	{"sensitive data", regexp.MustCompile(`\b(phi|pii|sensitive|confidential)\b`), []string{
		"ai.guardrail.sensitive_info_filter_enabled", "compute.bedrock.role_reaches_phi_bucket",
		"identity.agent_reaches_sensitive", "identity.group.has_sensitive_service_access",
		"identity.role.sensitive_resource_count", "identity.vendor_trust.reachable_sensitive_count",
		"reachability.anonymous_path.target_data_classification",
		"reachability.exfiltration.sensitive_data_readable", "storage.tags.data-classification",
	}},
	{"cross-account", regexp.MustCompile(`\b(cross[ -]?account|(another|other|external) accounts?)\b`), []string{
		"backup.vault_policy.cross_account", "compute.ebs.has_kms_sharing_mismatch", "compute.ebs.snapshot_shared",
		"compute.ebs.snapshot_shared_excessive", "compute.iam.crossaccount_action_wildcard",
		"compute.iam.crossaccount_no_source_account", "compute.iam.has_crossaccount_principal",
		"cryptography.cross_account.excessive", "cryptography.cross_account.has_decommissioned_account",
		"cryptography.policy.has_broad_cross_account", "governance.events.bus_cross_account_unrestricted",
		"identity.role.cross_account_trust_without_external_id", "identity.trust_policy.has_cross_account_trust",
		"messaging.sqs.dlq_cross_account", "monitoring.cloudwatch.destination_policy_public",
		"monitoring.cloudwatch.resource_policy_cross_account",
		"search_service.access.policy_crossaccount_action_wildcard",
		"search_service.access.policy_crossaccount_principal", "secret.policy.policy_cross_account",
		"storage.access.has_external_access", "storage.replication.destination_in_org",
	}},
	{"production", regexp.MustCompile(`\b(prod|production)\b`), []string{
		"container.exec.enabled_in_production", "cryptography.lifecycle.cross_env",
		"database.snapshot.contains_prod_data", "identity.resource_policy.has_cross_env_grant",
		"identity.role.cross_env.reachable_from_lower_env", "identity.role.cross_env_prod_access",
		"identity.tags.environment", "k8s.workload.is_production", "network.vpc.has_mixed_environments",
		"scp.production_ou_missing_restrictive_scp",
	}},
	{"admin", regexp.MustCompile(`\b(admin|administrators?)\b`), []string{
		"identity.cicd.role_has_admin",
		"identity.escalation.org_createaccount.present", "identity.group.has_admin_policy",
		"identity.policies.has_admin_access", "k8s.argocd_cluster_secret.spoke_credentials_cluster_admin",
		"m365.identity.admin_cloud_only", "m365.identity.admin_mfa_enabled",
		"m365.identity.admin_phishing_resistant_mfa",
	}},
}

// claimExceptions are chains that name a claim that not every set of failing
// controls shows. Remove an entry when it is no longer needed.
var claimExceptions = map[string]string{
	// The text names it after "at least one of", as one of the choices.
	"abandoned_instance_pivot_path: sensitive data": "a choice: a role that reaches many sensitive resources",
	"agentic_soc_exposed_pivot: sensitive data":     "a choice: sensitive actions on every resource",
	"cross_account_destination_risk: public":        "a choice: a public destination",
	"eol_database_unencrypted_or_public: public":    "a choice, also in the ID: unencrypted or public",
	"eventbridge_injection_surface: admin":          "a choice: people who aren't administrators choose targets",
	"eventbridge_injection_surface: cross-account":  "a choice: other accounts get in without restriction",
	"s3vectors_rag_poisoning_path: public":          "a choice: a bucket that allows public access",
	"ebs_data_exposure_chain: public":               "a choice: nothing stops or reports a public snapshot; the text doesn't say that this one is public",

	// The word says something else.
	"ad_golden_ticket_persistence: public":        "\"anyone who once got its hash\" is about a stolen hash, not about public access",
	"cf_content_unprotected: public":              "\"if the content is meant to be public\" is a condition",
	"cloudtrail_cross_account_gap: cross-account": "the gap is that no copy of the logs is in another account",
	"ecr_pullthrough_poisoned_image: public":      "it is the registry that the cache copies from, not the resource",

	"bedrock_ai_data_exposure: severity": "it was graded critical by hand when its text was reworded",
	"iam_sso_governance_gap: severity":   "it was graded critical by hand when its text was reworded",

	"iam_adduser_sensitive_group: same account": "it has scope global, so the text says only that such a group exists",
}

const sameAccount = "same account"

// A function URL with AuthType NONE is open only if the function's own policy
// lets everyone in too.
const (
	urlWithoutLogin = "CTL.LAMBDA.URL.AUTH.001"
	publicPolicy    = "CTL.LAMBDA.POLICY.PUBLIC.001"
	apiWithoutLogin = "CTL.LAMBDA.TRIGGER.APIGATEWAY.NOAUTH.001"
)

var callsFunction = regexp.MustCompile(`anyone (on the internet )?(can )?(call|invoke)s? (a|the) (lambda )?function|publicly invocable lambda|unauthenticated lambda`)

// A chain whose ID, or whose text for the reworded chains, names a claim fires
// only with a control that shows it. A reworded chain that joins resources only
// by account says so.
func TestChainClaimsAreShown(t *testing.T) {
	var reworded map[string]any // the chains whose text was checked by hand
	data, err := os.ReadFile("../pkg/stave/testdata/chain_claims.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &reworded); err != nil {
		t.Fatal(err)
	}

	controls, chains := loadCatalog(t)
	reads := map[string][]string{}
	severity := map[kernel.ControlID]policy.Severity{}
	for i := range controls {
		severity[controls[i].ID] = controls[i].Severity
		controls[i].UnsafePredicate.Walk(func(r policy.PredicateRule) {
			id := string(controls[i].ID)
			reads[id] = append(reads[id], strings.TrimPrefix(r.Field.String(), "properties."))
		})
	}

	used := map[string]bool{}
	report := func(chain policy.ChainDefinition, what, problem string) {
		key := string(chain.ID) + ": " + what
		used[key] = true
		if claimExceptions[key] == "" {
			t.Errorf("%s: %s. Fix the chain, or add %q to claimExceptions with a reason", chain.ID, problem, key)
		}
	}
	for _, chain := range chains {
		text := ""
		if _, ok := reworded[string(chain.ID)]; ok {
			text = chain.Description
			joinedByAccount := (chain.Scope.IsAccount() || chain.Scope.IsGlobal()) && chain.ScopeField == ""
			if joinedByAccount && !strings.Contains(oneLine(text), sameAccount) {
				report(chain, sameAccount, "it joins resources only by account, and the text doesn't say so")
			}
			worst := policy.SeverityNone
			for _, id := range chain.ControlIDs {
				worst = max(worst, severity[id])
			}
			if joinedByAccount && chain.CompoundSeverity > worst {
				report(chain, "severity", "it joins resources only by account, so its severity can't be higher than that of its worst control, "+worst.String())
			}
		}
		for _, c := range unshownClaims(chain, text, reads) {
			report(chain, c, "it can fire without a control that shows the claim \""+c+"\"")
		}
	}
	for _, chain := range chains {
		if says := oneLine(chain.Description); !callsFunction.MatchString(says) && !slices.Contains(chain.ControlIDs, urlWithoutLogin) {
			continue
		}
		if !(chain.Requires(urlWithoutLogin) && chain.Requires(publicPolicy)) && !chain.Requires(apiWithoutLogin) {
			report(chain, "open function", "it says that anyone can call a function, but requires neither "+urlWithoutLogin+" with "+publicPolicy+" nor "+apiWithoutLogin)
		}
	}
	for key := range claimExceptions {
		if !used[key] {
			t.Errorf("the exception %q is no longer needed. Remove it", key)
		}
	}
}

// unshownClaims returns the claims of the ID and text of chain that some set
// of controls that fires it doesn't show.
func unshownClaims(chain policy.ChainDefinition, text string, reads map[string][]string) []string {
	says := strings.ReplaceAll(string(chain.ID), "_", " ") + " " + strings.ReplaceAll(oneLine(text), "non-production", "")
	var out []string
	for _, c := range claims {
		if !c.words.MatchString(says) {
			continue
		}
		shown, silent := false, 0
		for _, id := range chain.ControlIDs {
			shows := slices.ContainsFunc(reads[string(id)], func(field string) bool { return slices.Contains(c.fields, field) })
			shown = shown || shows && chain.Requires(id)
			if !shows {
				silent++
			}
		}
		if !shown && silent >= chain.EscalationThreshold {
			out = append(out, c.name)
		}
	}
	return out
}

func oneLine(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), " ")) }

func TestUnshownClaims(t *testing.T) {
	reads := map[string][]string{"PUBLIC": {"storage.access.public_read"}, "PHI": {"storage.tags.data-classification"}, "LOG": {"storage.logging.enabled"}, "KEY": {"storage.encryption.at_rest_enabled"}}
	for _, tc := range []struct {
		name, id, text     string
		controls, required []kernel.ControlID
		threshold          int
		want               []string
	}{
		{"any two fire it", "public_phi", "", []kernel.ControlID{"PUBLIC", "PHI", "LOG", "KEY"}, nil, 2, []string{"public", "sensitive data"}},
		{"one is required", "public_phi", "", []kernel.ControlID{"PUBLIC", "PHI", "LOG", "KEY"}, []kernel.ControlID{"PUBLIC"}, 2, []string{"sensitive data"}},
		{"it can't fire without them", "public_phi", "", []kernel.ControlID{"PUBLIC", "PHI", "LOG"}, nil, 3, nil},
		{"only the text says it", "bucket", "A bucket is\npublic.", []kernel.ControlID{"LOG", "KEY"}, nil, 2, []string{"public"}},
		{"non-production isn't production", "bucket", "A non-production bucket.", []kernel.ControlID{"LOG", "KEY"}, nil, 2, nil},
	} {
		chain := policy.ChainDefinition{ID: kernel.ChainID(tc.id), ControlIDs: tc.controls, RequiredControls: tc.required, EscalationThreshold: tc.threshold}
		if got := unshownClaims(chain, tc.text, reads); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// identity.role.cross_env_prod_access belongs on the identity outside production
// and identity.role.cross_env.reachable_from_lower_env on the production role.
// So they are never on one role, and a chain that joins by asset can't need both.
func TestNoChainNeedsBothSidesOfAnEnvironmentOnOneRole(t *testing.T) {
	const outside, inside = "identity.role.cross_env_prod_access", "identity.role.cross_env.reachable_from_lower_env"
	controls, chains := loadCatalog(t)
	side := map[kernel.ControlID]string{}
	for i := range controls {
		controls[i].UnsafePredicate.Walk(func(r policy.PredicateRule) {
			if f := strings.TrimPrefix(r.Field.String(), "properties."); f == outside || f == inside {
				side[controls[i].ID] = f
			}
		})
	}
	if len(side) < 3 {
		t.Fatalf("%d controls read the two fields, want at least 3", len(side))
	}
	for _, chain := range chains {
		if chain.IsScopeGrouped() {
			continue
		}
		seen := map[string]bool{}
		for _, id := range chain.ControlIDs {
			seen[side[id]] = true
		}
		if seen[outside] && seen[inside] {
			t.Errorf("%s joins %s and %s by asset, but no role has both", chain.ID, outside, inside)
		}
	}
}
