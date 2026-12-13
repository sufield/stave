package stave

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/sufield/stave/internal/core/contracts"
	awsiam "github.com/sufield/stave/internal/platform/providers/aws/iam"
)

// The rules below derive the identity fields a policy document (and a
// role's trust policy) determine on their own. They mirror iam-lean's
// extractors so a draft policy and a captured one produce the same fields:
// escalation vectors and action matching from Stave/Extract/Escalation.lean,
// admin access from IAM.lean isAdminPolicy, trust fields from IAM.lean
// transformIAMRoles and OIDC fields from SupplyChain.lean.

// escalationVector is a privilege-escalation technique: holding every
// required action is enough to escalate.
type escalationVector struct {
	key      string
	requires []string
}

// escalationVectors is iam-lean's knownVectors, in the same order.
var escalationVectors = []escalationVector{
	{"create_policy_version", []string{"iam:CreatePolicyVersion"}},
	{"create_policy_version", []string{"iam:SetDefaultPolicyVersion"}},
	{"attach_role_policy", []string{"iam:AttachRolePolicy"}},
	{"create_access_key", []string{"iam:CreateAccessKey"}},
	{"update_login_profile", []string{"iam:UpdateLoginProfile"}},
	{"create_login_profile", []string{"iam:CreateLoginProfile"}},
	{"attach_user_policy_self", []string{"iam:AttachUserPolicy"}},
	{"attach_group_policy", []string{"iam:AttachGroupPolicy"}},
	{"put_user_policy_self", []string{"iam:PutUserPolicy"}},
	{"put_group_policy", []string{"iam:PutGroupPolicy"}},
	{"put_role_policy", []string{"iam:PutRolePolicy"}},
	{"add_user_to_group", []string{"iam:AddUserToGroup"}},
	{"update_trust_policy", []string{"iam:UpdateAssumeRolePolicy"}},
	{"editlambda", []string{"lambda:UpdateFunctionCode"}},
	{"updatedevendpoint", []string{"glue:UpdateDevEndpoint"}},
	{"passrole_createfunction", []string{"lambda:CreateFunction", "iam:PassRole"}},
	{"passrole_runinstances", []string{"ec2:RunInstances", "iam:PassRole"}},
	{"passrole_createdevendpoint", []string{"glue:CreateDevEndpoint", "iam:PassRole"}},
	{"passrole_createjob", []string{"glue:CreateJob", "iam:PassRole"}},
	{"passrole_createnotebook", []string{"sagemaker:CreateNotebookInstance", "iam:PassRole"}},
	{"passrole_createstack", []string{"cloudformation:CreateStack", "iam:PassRole"}},
	{"passrole_createpipeline", []string{"datapipeline:CreatePipeline", "iam:PassRole"}},
	{"passrole_createprocessingjob", []string{"sagemaker:CreateProcessingJob", "iam:PassRole"}},
	{"passrole_createtrainingjob", []string{"sagemaker:CreateTrainingJob", "iam:PassRole"}},
	{"passrole_sendcommand", []string{"ssm:SendCommand"}},
	{"ssm_startsession", []string{"ssm:StartSession"}},
	{"confused_cfn_update", []string{"cloudformation:UpdateStack"}},
	{"startbuild_source_write", []string{"codebuild:StartBuild", "iam:PassRole"}},
	{"send_ssh_public_key", []string{"ec2-instance-connect:SendSSHPublicKey"}},
	{"sagemaker_presigned_url", []string{"sagemaker:CreatePresignedNotebookInstanceUrl"}},
	{"assume_role", []string{"sts:AssumeRole"}},
}

// grantsAction reports whether one of the granted actions covers required:
// "*", the exact action, or "<service>:*" (case-insensitive), as iam-lean's
// actionsMatch does.
func grantsAction(granted []string, required string) bool {
	req := strings.ToLower(required)
	svc, _, _ := strings.Cut(req, ":")
	for _, g := range granted {
		g = strings.ToLower(g)
		if g == "*" || g == req || g == svc+":*" {
			return true
		}
	}
	return false
}

// statementGrants reports whether an Allow statement grants required: it
// lists it under Action, or it has a NotAction that does not exclude it
// (NotAction allows every action except those listed).
func statementGrants(st *awsiam.Statement, required string) bool {
	if string(st.Effect) != string(awsiam.EffectAllow) {
		return false
	}
	if len(st.NotAction) > 0 {
		return !grantsAction(st.NotAction, required)
	}
	return grantsAction(st.Action, required)
}

// statementIsAdmin reports an Allow on every resource of every action
// ("*"), or of every action but a NotAction list, which still covers IAM
// and so lets the holder grant itself the rest.
func statementIsAdmin(st *awsiam.Statement) bool {
	return string(st.Effect) == string(awsiam.EffectAllow) &&
		slices.Equal(st.Resource, []string{"*"}) &&
		(slices.Contains(st.Action, "*") || (len(st.NotAction) > 0 && statementGrants(st, "iam:AttachUserPolicy")))
}

// statementLabel names a statement in output: its Sid, or its position.
func statementLabel(prefix string, i int, st *awsiam.Statement) string {
	if st.Sid != "" {
		return prefix + st.Sid
	}
	return fmt.Sprintf("%sStatement[%d]", prefix, i)
}

// policyProjection is the identity fields of one principal, plus which
// statements set each field to its risky value.
type policyProjection struct {
	identity map[string]any
	sources  map[string][]string // property path -> statement labels
}

func (p *policyProjection) note(path, label string) {
	if !slices.Contains(p.sources[path], label) {
		p.sources[path] = append(p.sources[path], label)
	}
}

// projectPolicy derives the identity fields for a principal of kind
// ("role" or "user") that holds the given permission policy, and, for a
// role, the trust policy. accountID enables the cross-account trust
// fields; without it they are not produced, so their controls stay
// undecided instead of guessing.
func projectPolicy(kind string, perms awsiam.PolicyDocument, trust *awsiam.PolicyDocument, accountID string) policyProjection {
	p := policyProjection{identity: map[string]any{"kind": kind}, sources: map[string][]string{}}

	isAdmin := false
	for i := range perms.Statement {
		st := &perms.Statement[i]
		if statementIsAdmin(st) {
			isAdmin = true
			p.note("identity.policies.has_admin_access", statementLabel("", i, st))
		}
	}
	p.identity["policies"] = map[string]any{"has_admin_access": isAdmin}
	p.identity["is_admin_equivalent"] = isAdmin

	escalation := map[string]any{}
	for _, v := range escalationVectors {
		hit := true
		for _, req := range v.requires {
			if !slices.ContainsFunc(perms.Statement, func(st awsiam.Statement) bool { return statementGrants(&st, req) }) {
				hit = false
				break
			}
		}
		if prev, ok := escalation[v.key].(map[string]any); ok && prev["present"] == true {
			continue // a second vector with the same key already matched
		}
		escalation[v.key] = map[string]any{"present": hit}
		if hit {
			path := "identity.escalation." + v.key + ".present"
			for i := range perms.Statement {
				st := &perms.Statement[i]
				for _, req := range v.requires {
					if statementGrants(st, req) {
						p.note(path, statementLabel("", i, st))
					}
				}
			}
		}
	}
	p.identity["escalation"] = escalation

	if trust != nil {
		projectTrust(&p, *trust, accountID, isAdmin)
	}
	return p
}

// principalValues returns Principal.<key> as a list ("*" for a bare "*" principal).
func principalValues(principal any, key string) []string {
	switch v := principal.(type) {
	case string:
		if v == "*" && key == "AWS" {
			return []string{"*"}
		}
	case map[string]any:
		switch x := v[key].(type) {
		case string:
			return []string{x}
		case []any:
			var out []string
			for _, e := range x {
				if s, ok := e.(string); ok {
					out = append(out, s)
				}
			}
			return out
		}
	}
	return nil
}

// principalAccount returns the account an AWS principal names
// (arn:aws:iam::ACCT:… or a bare 12-digit ID).
func principalAccount(p string) (string, bool) {
	isAcct := func(s string) bool {
		if len(s) != 12 {
			return false
		}
		for _, c := range s {
			if c < '0' || c > '9' {
				return false
			}
		}
		return true
	}
	if isAcct(p) {
		return p, true
	}
	parts := strings.Split(p, ":")
	if len(parts) >= 5 && parts[0] == "arn" && parts[2] == "iam" && isAcct(parts[4]) {
		return parts[4], true
	}
	return "", false
}

// conditionValue returns the first string value of key under any of ops.
func conditionValue(cond any, ops, keys []string) string {
	m, ok := cond.(map[string]any)
	if !ok {
		return ""
	}
	for _, op := range ops {
		block, ok := m[op].(map[string]any)
		if !ok {
			continue
		}
		for _, k := range keys {
			switch v := block[k].(type) {
			case string:
				return v
			case []any:
				if len(v) > 0 {
					if s, ok := v[0].(string); ok {
						return s
					}
				}
			}
		}
	}
	return ""
}

func requiresExternalID(cond any) bool {
	m, ok := cond.(map[string]any)
	if !ok {
		return false
	}
	for _, block := range m {
		if keys, ok := block.(map[string]any); ok {
			for k := range keys {
				if strings.EqualFold(k, "sts:ExternalId") {
					return true
				}
			}
		}
	}
	return false
}

// isOIDCFederated mirrors SupplyChain.lean's test for an OIDC federated principal.
func isOIDCFederated(fed string) bool {
	for _, s := range []string{"oidc", "token.actions", "gitlab", "bitbucket"} {
		if strings.Contains(fed, s) {
			return true
		}
	}
	return false
}

func identifyOIDCProvider(url string) string {
	switch {
	case strings.Contains(url, "token.actions.githubusercontent.com"):
		return "github"
	case strings.Contains(url, "gitlab.com"):
		return "gitlab"
	case strings.Contains(url, "bitbucket.org"):
		return "bitbucket"
	case strings.Contains(url, "accounts.google.com"):
		return "google"
	}
	return "unknown"
}

func projectTrust(p *policyProjection, trust awsiam.PolicyDocument, accountID string, isAdmin bool) {
	var services []string
	wildcard, cross, root, noExtID := false, false, false, false
	oidc := map[string]any{"has_oidc_trust": false}
	foundOIDC := false
	for i := range trust.Statement {
		st := &trust.Statement[i]
		label := statementLabel("trust ", i, st)
		for _, s := range principalValues(st.Principal, "Service") {
			if !slices.Contains(services, s) {
				services = append(services, s)
			}
		}
		awsPrincipals := principalValues(st.Principal, "AWS")
		if slices.Contains(awsPrincipals, "*") {
			wildcard = true
			p.note("identity.trust_policy.has_wildcard_principal", label)
		}
		if string(st.Effect) != string(awsiam.EffectAllow) {
			continue
		}
		if accountID != "" {
			for _, pr := range awsPrincipals {
				acct, ok := principalAccount(pr)
				if !ok || acct == accountID {
					continue
				}
				cross = true
				p.note("identity.trust_policy.has_cross_account_trust", label)
				if strings.HasSuffix(pr, ":root") || pr == acct {
					root = true
					p.note("identity.trust_policy.principal_is_account_root", label)
				}
				if !requiresExternalID(st.Condition) {
					noExtID = true
					p.note("identity.role.cross_account_trust_without_external_id", label)
				}
			}
		}
		if foundOIDC {
			continue
		}
		for _, fed := range principalValues(st.Principal, "Federated") {
			if !isOIDCFederated(fed) {
				continue
			}
			foundOIDC = true
			sub := conditionValue(st.Condition, []string{"StringEquals", "StringLike"}, []string{
				"token.actions.githubusercontent.com:sub", "accounts.google.com:sub",
				"gitlab.com:sub", "bitbucket.org:sub",
			})
			wild := sub != "" && (sub == "*" || strings.HasPrefix(sub, "*:"))
			oidc = map[string]any{
				"has_oidc_trust":        true,
				"provider":              identifyOIDCProvider(fed),
				"sub_claim_scoped":      sub != "" && !wild,
				"sub_claim_value":       sub,
				"has_wildcard_sub":      wild,
				"has_admin_permissions": isAdmin,
			}
			for _, k := range []string{"has_oidc_trust", "sub_claim_scoped", "has_wildcard_sub"} {
				p.note("identity.trust.oidc."+k, label)
			}
			break
		}
	}
	trustPolicy := map[string]any{"has_wildcard_principal": wildcard}
	role := map[string]any{}
	if accountID != "" {
		trustPolicy["has_cross_account_trust"] = cross
		trustPolicy["principal_is_account_root"] = root
		role["cross_account_trust_without_external_id"] = cross && noExtID
		role["principal_is_account_root"] = root
	}
	if services == nil {
		services = []string{}
	}
	p.identity["trusted_services"] = services
	p.identity["trust_policy"] = trustPolicy
	p.identity["role"] = role
	p.identity["trust"] = map[string]any{"oidc": oidc}
}

// parsePolicyInput reads a policy in any of the shapes people write: a full
// document, a bare Statement array, or a single Statement object.
func parsePolicyInput(data []byte, what, path string) (awsiam.PolicyDocument, error) {
	fix := func(cause error, fix string) error {
		return contracts.NewFixableError(fmt.Errorf("%s %s: %w", what, path, cause), fix,
			"preflight reads the statements to work out what the policy grants; without valid statements there is nothing to check.")
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return awsiam.PolicyDocument{}, fix(errors.New("file is empty"),
			`Put a policy document in the file, e.g. {"Version":"2012-10-17","Statement":[...]}.`)
	}
	var doc awsiam.PolicyDocument
	var err error
	switch trimmed[0] {
	case '[':
		err = json.Unmarshal([]byte(trimmed), &doc.Statement)
	case '{':
		var probe map[string]json.RawMessage
		if err = json.Unmarshal([]byte(trimmed), &probe); err == nil {
			if _, ok := probe["Statement"]; ok {
				doc, err = awsiam.ParsePolicyDocument(trimmed)
			} else if _, ok := probe["Effect"]; ok {
				var st awsiam.Statement
				err = json.Unmarshal([]byte(trimmed), &st)
				doc.Statement = []awsiam.Statement{st}
			} else {
				return doc, fix(errors.New("no Statement found"),
					`Add a "Statement" list to the document (or pass a single statement with "Effect", "Action" and "Resource").`)
			}
		}
	default:
		err = errors.New("not a JSON object or array")
	}
	if err != nil {
		return doc, fix(err, "Fix the JSON syntax at the position the error names (a policy is a JSON object with a \"Statement\" list), then rerun.")
	}
	if len(doc.Statement) == 0 {
		return doc, fix(errors.New("the Statement list is empty"), "Add at least one statement to the policy.")
	}
	return doc, nil
}
