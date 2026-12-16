// Command smtprove writes five SMT-LIB queries against a Cognito
// configuration where four stages — self-register, attribute
// self-promotion, identity-pool credential issue, and IAM
// resource access — combine into a chain from zero
// credentials to full S3 access. Pipe the output into a solver:
//
//	go run ./examples/cognito-self-register-to-aws-creds/smtprove | z3 -in
//
// The fixture's facts become Bool constants; the stages and the
// chain are define-funs over them, so the solver decides every
// finding, including which single fix breaks the chain.
//
// # Five queries
//
// Finding 1 — Self-registration possible. The user pool's
// AdminCreateUserConfig allows non-admin signup.
//
// Finding 2 — Sensitive attribute self-modification. The
// app client's write_attributes admits a privilege-bearing
// attribute (custom:role, email_verified, etc.) and no
// pre-token-generation Lambda validates the change.
//
// Finding 3 — Identity-pool credentials issuable to either
// (a) unauthenticated callers (allow_unauthenticated_identities)
// or (b) self-registered authenticated callers, AND the role
// the pool assigns has sensitive resource access.
//
// Finding 4 — Compound chain: F1 ∧ F2 ∧ F3.
//
// Finding 5 — Choke-point analysis. Toggle each candidate
// fix on the writeup config and re-check the chain. A
// candidate that makes the chain unsat is a single-change
// fix. Several may exist; one query per candidate lists them.
//
// # The teaching beat
//
// The compound chain is what shows the architecture. The
// choke-point analysis is what tells the operator *the
// minimum work to ship a fix*. Most security advice reads
// like "do all of these things"; this iteration's
// remediation analysis says "any one of these is enough."
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/sufield/stave/examples/lib/smtemit"
)

// Sensitive Cognito user attributes whose writability
// implies privilege escalation or account takeover.
var sensitiveAttributes = map[string]string{
	"custom:role":           "privilege_escalation",
	"custom:admin":          "privilege_escalation",
	"custom:is_admin":       "privilege_escalation",
	"custom:is_premium":     "privilege_escalation",
	"custom:debug_mode":     "privilege_escalation",
	"custom:permissions":    "privilege_escalation",
	"custom:access_level":   "privilege_escalation",
	"email":                 "account_takeover",
	"email_verified":        "verification_bypass",
	"phone_number":          "mfa_bypass",
	"phone_number_verified": "mfa_bypass",
}

type statement struct {
	Effect    string         `json:"Effect"`
	Action    any            `json:"Action"`
	Resource  any            `json:"Resource"`
	Condition map[string]any `json:"Condition,omitempty"`
}

type fixture struct {
	userPool        userPoolFacts
	appClient       appClientFacts
	identityPool    identityPoolFacts
	unauthRoleStmts []statement
	authRoleStmts   []statement
}

type userPoolFacts struct {
	selfRegRestricted    bool
	mfaEnforced          bool
	advancedSecurity     bool
	preSignupTriggerARN  string
	preTokenTriggerARN   string
	autoVerifyAttributes []string
}

type appClientFacts struct {
	clientID        string
	hasSecret       bool
	writeAttributes []string
	implicitFlow    bool
}

type identityPoolFacts struct {
	allowUnauthenticated  bool
	unauthRoleARN         string
	authRoleARN           string
	roleMappingConfigured bool
}

func main() {
	root, err := exampleRoot()
	if err != nil {
		log.Fatalf("locate example root: %v", err)
	}

	configs := []struct {
		key   string
		label string
		dir   string
	}{
		{"writeup", "writeup-config (vulnerable on all four stages)",
			filepath.Join(root, "fixtures/writeup-config/observations")},
		{"remediated", "remediated-config (least-privilege)",
			filepath.Join(root, "fixtures/remediated-config/observations")},
	}

	d := smtemit.New(os.Stdout)
	for i, c := range configs {
		if i > 0 {
			d.Echo("")
		}
		d.Echo("====================================================================")
		d.Echo("== %s", c.label)
		d.Echo("====================================================================")

		f, err := loadFixture(c.dir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[%s] load: %v\n", c.key, err)
			os.Exit(1)
		}
		facts := factsOf(f)

		finding1SelfRegistration(d, f, facts)
		d.Echo("")
		finding2SensitiveAttrs(d, f, facts)
		d.Echo("")
		finding3CredentialPaths(d, f, facts)
		d.Echo("")
		finding4CompoundChain(d, facts)
		d.Echo("")
		finding5ChokePoint(d, c.key, facts)
	}

	if d.Err() != nil {
		os.Exit(1)
	}
}

// The chain's Bool facts, one per fixture property the stages
// read. chainDecls declares them and defines the stages over
// them; the solver evaluates the stages.
const (
	factSelfRegRestricted = "self_reg_restricted"
	factHasSecret         = "app_client_has_secret"
	factPreSignup         = "pre_signup_lambda_present"
	factSensitiveWritable = "sensitive_attr_writable"
	factPreToken          = "pre_token_lambda_validates"
	factAllowUnauth       = "allow_unauthenticated"
	factUnauthSensitive   = "unauth_role_sensitive"
	factAuthSensitive     = "auth_role_sensitive"
)

var chainDecls = []string{
	smtemit.BoolDecl(factSelfRegRestricted),
	smtemit.BoolDecl(factHasSecret),
	smtemit.BoolDecl(factPreSignup),
	smtemit.BoolDecl(factSensitiveWritable),
	smtemit.BoolDecl(factPreToken),
	smtemit.BoolDecl(factAllowUnauth),
	smtemit.BoolDecl(factUnauthSensitive),
	smtemit.BoolDecl(factAuthSensitive),
	// Stage 1: anyone with the public client_id can sign up and
	// no Lambda validates the request.
	"(define-fun stage1 () Bool (and (not self_reg_restricted) (not app_client_has_secret) (not pre_signup_lambda_present)))",
	// Stage 2: a sensitive attribute is writable and no Lambda
	// validates the change.
	"(define-fun stage2 () Bool (and sensitive_attr_writable (not pre_token_lambda_validates)))",
	// Stage 3: path A (unauthenticated) or path B (self-registered
	// and authenticated) reaches sensitive resources.
	"(define-fun path_a () Bool (and allow_unauthenticated unauth_role_sensitive))",
	"(define-fun stage3 () Bool (or path_a auth_role_sensitive))",
	"(define-fun chain () Bool (and stage1 stage2 stage3))",
}

// factsOf reads the chain's facts from the fixture.
func factsOf(f fixture) map[string]bool {
	writable := false
	for _, attr := range f.appClient.writeAttributes {
		if _, ok := sensitiveAttributes[attr]; ok {
			writable = true
			break
		}
	}
	return map[string]bool{
		factSelfRegRestricted: f.userPool.selfRegRestricted,
		factHasSecret:         f.appClient.hasSecret,
		factPreSignup:         f.userPool.preSignupTriggerARN != "",
		factSensitiveWritable: writable,
		factPreToken:          f.userPool.preTokenTriggerARN != "",
		factAllowUnauth:       f.identityPool.allowUnauthenticated,
		factUnauthSensitive:   roleHasSensitiveAccess(f.unauthRoleStmts),
		factAuthSensitive:     roleHasSensitiveAccess(f.authRoleStmts),
	}
}

// factAsserts pins every fact to its value.
func factAsserts(facts map[string]bool) []string {
	names := make([]string, 0, len(facts))
	for n := range facts {
		names = append(names, n)
	}
	slices.Sort(names)
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, smtemit.Eq(n, smtemit.Bool(facts[n])))
	}
	return out
}

func checkChain(d *smtemit.Doc, facts map[string]bool, term, sat, unsat string) {
	d.Check("  verdict", sat, unsat, chainDecls, append(factAsserts(facts), term)...)
}

// finding1SelfRegistration: stage 1 of the chain.
func finding1SelfRegistration(d *smtemit.Doc, f fixture, facts map[string]bool) {
	d.Echo("--- Finding 1: self-registration possible ---")
	d.Echo("  self_reg_restricted:        %v", f.userPool.selfRegRestricted)
	d.Echo("  app_client_has_secret:      %v   (public client: %v)",
		f.appClient.hasSecret, !f.appClient.hasSecret)
	d.Echo("  pre_signup_lambda_present:  %v", facts[factPreSignup])
	checkChain(d, facts, "stage1",
		"anyone with the public client_id can call cognito-idp:SignUp; no Lambda validates the request before account creation",
		"self-registration closed (admin-only or validated)")
}

// finding2SensitiveAttrs: stage 2 of the chain.
func finding2SensitiveAttrs(d *smtemit.Doc, f fixture, facts map[string]bool) {
	d.Echo("--- Finding 2: sensitive attribute self-modification ---")
	d.Echo("  writable attributes:         %v", f.appClient.writeAttributes)
	n := 0
	for _, attr := range f.appClient.writeAttributes {
		if risk, ok := sensitiveAttributes[attr]; ok {
			d.Echo("    %-22s → %s", attr, risk)
			n++
		}
	}
	d.Echo("  sensitive (writable):        %d", n)
	d.Echo("  pre_token_lambda_validates:  %v", facts[factPreToken])
	checkChain(d, facts, "stage2",
		"at least one sensitive attribute is writable AND no Lambda validates the change",
		"no sensitive writable attribute, or trigger validates")
}

// finding3CredentialPaths: stage 3 of the chain.
func finding3CredentialPaths(d *smtemit.Doc, f fixture, facts map[string]bool) {
	d.Echo("--- Finding 3: identity-pool credentials reach sensitive resources ---")
	d.Echo("  Path A — unauthenticated:")
	d.Echo("    allow_unauthenticated:    %v", f.identityPool.allowUnauthenticated)
	if f.identityPool.unauthRoleARN != "" {
		d.Echo("    unauth role:              %s", f.identityPool.unauthRoleARN)
		d.Echo("    has sensitive access:     %v", facts[factUnauthSensitive])
	}
	d.Echo("  Path B — self-registered + authenticated:")
	d.Echo("    auth role:                %s", f.identityPool.authRoleARN)
	d.Echo("    has sensitive access:     %v", facts[factAuthSensitive])
	checkChain(d, facts, "stage3",
		"at least one credential path reaches sensitive AWS",
		"neither path reaches sensitive resources")
}

// finding4CompoundChain: F1 ∧ F2 ∧ F3.
func finding4CompoundChain(d *smtemit.Doc, facts map[string]bool) {
	d.Echo("--- Finding 4: complete compound chain ---")
	checkChain(d, facts, "chain",
		"4 CLI commands from anonymous to AWS: cognito-idp:SignUp → cognito-idp:UpdateUserAttributes → cognito-identity:GetCredentialsForIdentity → (use auth role's permissions on AWS resources)",
		"chain broken")
}

// finding5ChokePoint enumerates candidate single-change fixes:
// take the writeup state, change one fact at a time, and ask
// whether the chain still holds. A candidate whose query is
// unsat is a single-change fix.
func finding5ChokePoint(d *smtemit.Doc, key string, facts map[string]bool) {
	d.Echo("--- Finding 5: choke-point analysis ---")
	if key == "remediated" {
		d.Echo("  no chain to analyse on remediated config")
		return
	}

	type candidate struct {
		name        string
		description string
		fact        string
		value       bool
	}
	candidates := []candidate{
		{"set allow_admin_create_user_only=true", "stage 1 closed — no self-registration", factSelfRegRestricted, true},
		{"remove sensitive attrs from app client write_attributes", "stage 2 closed — no self-promotion", factSensitiveWritable, false},
		{"configure pre-token-generation Lambda validator", "stage 2 closed — attribute changes validated", factPreToken, true},
		{"set allow_unauthenticated_identities=false", "path A of stage 3 closed (path B remains)", factAllowUnauth, false},
		{"scope authenticated role to non-sensitive resources", "path B of stage 3 closed", factAuthSensitive, false},
	}

	d.Echo("  question: which single configuration change makes the chain unsat?")
	d.Echo("  testing %d candidate fixes...", len(candidates))
	for _, c := range candidates {
		g := make(map[string]bool, len(facts))
		for k, v := range facts {
			g[k] = v
		}
		g[c.fact] = c.value
		d.Echo("")
		d.Echo("  candidate: %s", c.name)
		d.Echo("           %s", c.description)
		d.Check("  chain after the fix", "still open", "closed: this single change is a fix",
			chainDecls, append(factAsserts(g), "chain")...)
	}
}

// roleHasSensitiveAccess returns true if any of the role's
// statements grants a sensitive AWS action — s3:* / s3:Put*,
// dynamodb:* / dynamodb:Put*, lambda:Invoke*, secretsmanager:*.
func roleHasSensitiveAccess(stmts []statement) bool {
	sensitive := []string{"s3:", "dynamodb:", "lambda:", "secretsmanager:"}
	for _, st := range stmts {
		if !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		for _, a := range stringList(st.Action) {
			for _, prefix := range sensitive {
				if strings.HasPrefix(a, prefix) {
					return true
				}
			}
		}
	}
	return false
}

func stringList(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// loadFixture reads the snapshot dir and extracts user pool,
// app client, identity pool, and the two Cognito IAM roles'
// statement lists.
func loadFixture(snapshotsDir string) (fixture, error) {
	var f fixture
	entries, err := os.ReadDir(snapshotsDir)
	if err != nil {
		return f, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		names = append(names, e.Name())
	}
	slices.Sort(names)

	seen := map[string]struct{}{}
	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(snapshotsDir, name))
		if err != nil {
			return f, err
		}
		var snap struct {
			Assets []struct {
				ID         string `json:"id"`
				Type       string `json:"type"`
				Properties struct {
					Identity struct {
						Auth struct {
							MfaEnforced bool `json:"mfa_enforced"`
						} `json:"auth"`
						AdvancedSecurity struct {
							Enabled bool `json:"enabled"`
						} `json:"advanced_security"`
						Governance struct {
							SelfRegistrationRestricted bool `json:"self_registration_restricted"`
						} `json:"governance"`
						LambdaConfig struct {
							PreSignUp          string `json:"pre_sign_up"`
							PreTokenGeneration string `json:"pre_token_generation"`
						} `json:"lambda_config"`
						AutoVerifyAttributes []string `json:"auto_verified_attributes"`
						AppClient            struct {
							ClientID          string   `json:"client_id"`
							HasSecret         bool     `json:"has_secret"`
							WriteAttributes   []string `json:"write_attributes"`
							AllowedOAuthFlows []string `json:"allowed_oauth_flows"`
						} `json:"app_client"`
						IdentityPool struct {
							AllowUnauthenticatedIdentities bool   `json:"allow_unauthenticated_identities"`
							UnauthenticatedRoleARN         string `json:"unauthenticated_role_arn"`
							AuthenticatedRoleARN           string `json:"authenticated_role_arn"`
							RoleMappingConfigured          bool   `json:"role_mapping_configured"`
						} `json:"identity_pool"`
						Policies struct {
							AttachedPolicies []struct {
								Name       string      `json:"name"`
								Statements []statement `json:"statements"`
							} `json:"attached_policies"`
						} `json:"policies"`
					} `json:"identity"`
				} `json:"properties"`
			} `json:"assets"`
		}
		if err := json.Unmarshal(raw, &snap); err != nil {
			return f, err
		}
		for _, a := range snap.Assets {
			if _, ok := seen[a.ID]; ok {
				continue
			}
			seen[a.ID] = struct{}{}
			id := a.Properties.Identity
			switch a.Type {
			case "aws_cognito_user_pool":
				f.userPool.selfRegRestricted = id.Governance.SelfRegistrationRestricted
				f.userPool.mfaEnforced = id.Auth.MfaEnforced
				f.userPool.advancedSecurity = id.AdvancedSecurity.Enabled
				f.userPool.preSignupTriggerARN = id.LambdaConfig.PreSignUp
				f.userPool.preTokenTriggerARN = id.LambdaConfig.PreTokenGeneration
				f.userPool.autoVerifyAttributes = id.AutoVerifyAttributes
			case "aws_cognito_app_client":
				f.appClient.clientID = id.AppClient.ClientID
				f.appClient.hasSecret = id.AppClient.HasSecret
				f.appClient.writeAttributes = id.AppClient.WriteAttributes
				for _, fl := range id.AppClient.AllowedOAuthFlows {
					if fl == "implicit" {
						f.appClient.implicitFlow = true
					}
				}
			case "aws_cognito_identity_pool":
				f.identityPool.allowUnauthenticated = id.IdentityPool.AllowUnauthenticatedIdentities
				f.identityPool.unauthRoleARN = id.IdentityPool.UnauthenticatedRoleARN
				f.identityPool.authRoleARN = id.IdentityPool.AuthenticatedRoleARN
				f.identityPool.roleMappingConfigured = id.IdentityPool.RoleMappingConfigured
			case "aws_iam_role":
				var stmts []statement
				for _, p := range id.Policies.AttachedPolicies {
					stmts = append(stmts, p.Statements...)
				}
				if a.ID == f.identityPool.unauthRoleARN ||
					strings.Contains(a.ID, "Unauth") {
					f.unauthRoleStmts = append(f.unauthRoleStmts, stmts...)
				}
				if a.ID == f.identityPool.authRoleARN ||
					strings.Contains(a.ID, "Auth") && !strings.Contains(a.ID, "Unauth") {
					f.authRoleStmts = append(f.authRoleStmts, stmts...)
				}
			}
		}
	}
	return f, nil
}

func exampleRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("runtime.Caller(0) unavailable")
	}
	return filepath.Dir(filepath.Dir(file)), nil
}
