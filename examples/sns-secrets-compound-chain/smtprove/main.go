// Command smtprove writes four SMT-LIB queries against the
// CloudGoat sns_secrets configuration (writeup-config) and
// a remediated version. The iteration's distinguishing
// feature is the four-service compound chain — IAM → SNS →
// API Gateway → Secrets Manager — where the principal has
// zero direct permissions on the target. The first three
// queries prove the per-step preconditions; the fourth
// conjuncts them into the complete chain.
//
// # Four queries
//
// Finding 1 — *SNS topic subscribable.* The IAM user's
// identity policy admits sns:Subscribe on Resource:*. The
// SNS topic in the fixture has no topic policy. In AWS,
// when a topic has no resource policy, the only access
// gate is the IAM identity policy on the caller — so any
// IAM user with sns:Subscribe in the same account can
// subscribe. The solver finds a witness: the cg-sns-user can
// subscribe to public-topic-cgidxi93qpes3g.
//
// Finding 2 — *apigateway:GET deny coverage gap.* The
// IAM policy grants apigateway:GET on Resource:* with a
// Deny on 7 specific path patterns. The query walks 24
// API-Gateway management paths and asks: how many of them
// are NOT covered by the Deny? The deny-coverage table is
// the article's visual proof.
//
// Finding 3 — *Data-flow chain.* The SNS topic publishes a
// credential (api_key) targeting an API Gateway. The API
// Gateway uses key-only authentication and integrates with
// a Lambda. The Lambda has access to Secrets Manager. The solver
// conjuncts five hops — each is a boolean read from the
// fixture observations — and asks whether the entire chain
// is satisfiable.
//
// Finding 4 — *Compound path.* The conjunction of Findings
// 1, 2, and 3. SAT means a low-privileged user can reach
// the secret in a finite number of API calls without any
// direct permission on Secrets Manager.
//
// # The teaching beat
//
// Pattern-matching tools check each policy independently.
// Every policy in the writeup is "fine" by checklist
// criteria. The risk lives in the *data flow* — the API
// key value that travels from SNS to the principal to the
// API Gateway. No policy connects SNS to Secrets Manager;
// the credential value does.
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

const (
	userARN  = "arn:aws:iam::676206926638:user/cg-sns-user-cgidxi93qpes3g"
	topicARN = "arn:aws:sns:us-east-1:676206926638:public-topic-cgidxi93qpes3g"
)

type statement struct {
	Effect    string         `json:"Effect"`
	Action    any            `json:"Action"`
	Resource  any            `json:"Resource"`
	Condition map[string]any `json:"Condition,omitempty"`
}

type fixture struct {
	allow []statement
	deny  []statement

	topic snsTopic
	api   apiGateway
}

type snsTopic struct {
	arn                       string
	hasTopicPolicy            bool
	publishesCredentialType   string
	publishesCredentialTarget string
}

type apiGateway struct {
	arn                         string
	authType                    string
	iamAuthRequired             bool
	functionReadsSecretsManager bool
	functionARN                 string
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
		{"writeup", "writeup-config (cg-sns-user policy + bare topic + key-only API)",
			filepath.Join(root, "fixtures/writeup-config/observations")},
		{"remediated", "remediated-config (sns:Subscribe scoped + topic policy + IAM auth)",
			filepath.Join(root, "fixtures/remediated-config/observations")},
	}

	d := smtemit.New(os.Stdout)
	for i, c := range configs {
		if i > 0 {
			d.Echo("")
		}
		d.Echo("========== %s ==========", c.label)
		f, err := loadFixture(c.dir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[%s] load: %v\n", c.key, err)
			os.Exit(1)
		}
		finding1Subscription(d, f)
		d.Echo("")
		finding2APIGwDenyGap(d, f)
		d.Echo("")
		finding3DataFlowChain(d, f)
		d.Echo("")
		finding4CompoundPath(d, f)
		d.Echo("")
		printAPIGwDenyCoverage(d, f)
	}

	if d.Err() != nil {
		os.Exit(1)
	}
}

// finding1Subscription: can the user subscribe to a topic
// that publishes credentials?
func finding1Subscription(d *smtemit.Doc, f fixture) {
	type witness struct {
		topicARN string
		intended bool
	}

	witnesses := []witness{
		{topicARN: f.topic.arn},
	}

	var subscribable []int
	for i, w := range witnesses {
		// User has sns:Subscribe on this topic ARN?
		if !iamAdmitsAction(f.allow, f.deny, "sns:Subscribe", w.topicARN) {
			continue
		}
		// Topic does not block the user (no topic policy → defer to IAM).
		if f.topic.hasTopicPolicy && f.topic.arn == w.topicARN {
			// In the remediated fixture we model the topic policy as a
			// hard "no broad subscribe" — the IAM grant is also scoped,
			// so this branch never reaches a SAT here. The model
			// intentionally treats hasTopicPolicy=true as "topic-side
			// gate denies the witness" since the demo's remediated
			// topic policy is configured that way.
			continue
		}
		// Topic publishes sensitive content?
		if f.topic.publishesCredentialType == "" {
			continue
		}
		subscribable = append(subscribable, i)
	}

	const req = "topic_idx"
	decls := []string{smtemit.IntDecl(req)}
	subZ := smtemit.OneOf(req, subscribable)

	d.Echo("--- Finding 1: SNS topic subscribable, publishes credential ---")
	d.Echo("  query:    can the user subscribe to a topic that publishes")
	d.Echo("            sensitive content?")
	d.Echo("  subscribable + sensitive topics: %d / %d", len(subscribable), len(witnesses))
	d.Echo("  topic: %s (publishes %q targeting %q)",
		f.topic.arn, f.topic.publishesCredentialType, f.topic.publishesCredentialTarget)
	d.Check("  verdict", "the user can subscribe to a credential-publishing topic",
		"no subscribable credential-publishing topic", decls, subZ)
}

// finding2APIGwDenyGap: how many API Gateway management
// paths does the principal's apigateway:GET reach that the
// Deny does not block?
func finding2APIGwDenyGap(d *smtemit.Doc, f fixture) {
	var open []int
	for i, p := range apigwManagementPaths {
		// User has apigateway:GET on the path?
		fullARN := "arn:aws:apigateway:us-east-1::" + p
		// "*" in the Allow Resource matches anything including this.
		if !iamAdmitsAction(f.allow, f.deny, "apigateway:GET", fullARN) {
			continue
		}
		open = append(open, i)
	}

	const req = "path_idx"
	decls := []string{smtemit.IntDecl(req)}
	openZ := smtemit.OneOf(req, open)

	d.Echo("--- Finding 2: apigateway:GET Deny coverage gap ---")
	d.Echo("  query:    among %d known API Gateway management paths, is", len(apigwManagementPaths))
	d.Echo("            any path effectively reachable (Allow ∧ ¬Deny)?")
	d.Echo("  reachable paths: %d / %d", len(open), len(apigwManagementPaths))
	d.Check("  verdict", "a path is reachable: Allow on Resource:* admits it and the Deny does not cover it, so the principal can enumerate API structure",
		"every path is denied or apigateway:GET is gone", decls, openZ)
	d.Witnesses(req, decls, openZ, apigwManagementPaths, "reachable", "denied")
}

// The chain's Bool facts. hops pins each to its value from the
// fixture; the define-funs let the solver evaluate the chain.
var hopDecls = []string{
	smtemit.BoolDecl("hop1"), smtemit.BoolDecl("hop2"), smtemit.BoolDecl("hop3"),
	smtemit.BoolDecl("hop4"), smtemit.BoolDecl("hop5"), smtemit.BoolDecl("apigw_enumerable"),
	"(define-fun credential_flow () Bool (and hop1 hop2 hop3 hop4 hop5))",
	"(define-fun subscribe_sensitive () Bool (and hop1 hop2))",
	"(define-fun compound () Bool (and subscribe_sensitive apigw_enumerable hop3 hop4 hop5))",
}

type hopFacts struct {
	hop1, hop2, hop3, hop4, hop5, enumerable bool
}

func hopsOf(f fixture) hopFacts {
	h := hopFacts{
		hop1: iamAdmitsAction(f.allow, f.deny, "sns:Subscribe", f.topic.arn) && !f.topic.hasTopicPolicy,
		hop2: f.topic.publishesCredentialType != "",
		hop3: !f.api.iamAuthRequired && f.api.authType == "API_KEY_ONLY",
		hop4: f.api.functionARN != "",
		hop5: f.api.functionReadsSecretsManager,
	}
	for _, p := range apigwManagementPaths {
		if iamAdmitsAction(f.allow, f.deny, "apigateway:GET", "arn:aws:apigateway:us-east-1::"+p) {
			h.enumerable = true
			break
		}
	}
	return h
}

func (h hopFacts) asserts() []string {
	return []string{
		smtemit.Eq("hop1", smtemit.Bool(h.hop1)),
		smtemit.Eq("hop2", smtemit.Bool(h.hop2)),
		smtemit.Eq("hop3", smtemit.Bool(h.hop3)),
		smtemit.Eq("hop4", smtemit.Bool(h.hop4)),
		smtemit.Eq("hop5", smtemit.Bool(h.hop5)),
		smtemit.Eq("apigw_enumerable", smtemit.Bool(h.enumerable)),
	}
}

// finding3DataFlowChain: is the five-hop credential-flow
// chain satisfiable?
//
//	hop1: principal can subscribe to the topic (Finding 1)
//	hop2: topic delivers credentials to subscribers
//	hop3: API Gateway accepts the credential (key-only auth, no IAM gate)
//	hop4: API Gateway integrates with a function that reads Secrets Manager
//	hop5: function actually accesses Secrets Manager
//
// All five hops are booleans on the fixture observation; the
// solver checks their conjunction.
func finding3DataFlowChain(d *smtemit.Doc, f fixture) {
	h := hopsOf(f)
	d.Echo("--- Finding 3: data-flow credential chain (5 hops) ---")
	d.Echo("  hop 1 (principal can subscribe to topic):                 %v", h.hop1)
	d.Echo("  hop 2 (topic publishes credential):                       %v", h.hop2)
	d.Echo("  hop 3 (API Gateway accepts credential, no IAM auth):      %v", h.hop3)
	d.Echo("  hop 4 (API Gateway integrates with downstream function):  %v", h.hop4)
	d.Echo("  hop 5 (function reads Secrets Manager):                   %v", h.hop5)
	d.Check("  verdict", "full credential-flow chain is reachable (zero direct Secrets Manager permissions; access via credential value flowing through SNS → API GW → Lambda)",
		"chain broken at a hop that is false above", hopDecls, append(h.asserts(), "credential_flow")...)
}

// finding4CompoundPath: F1 ∧ F2 ∧ F3.
func finding4CompoundPath(d *smtemit.Doc, f fixture) {
	h := hopsOf(f)
	d.Echo("--- Finding 4: full compound escalation path ---")
	d.Echo("  F1 (subscribe + sensitive topic):  %v", h.hop1 && h.hop2)
	d.Echo("  F2 (apigw enumeration reachable):  %v", h.enumerable)
	d.Echo("  F3 (credential-flow chain):        %v", h.hop3 && h.hop4 && h.hop5)
	d.Check("  verdict", "7-call compound path: sns:ListTopics → sns:Subscribe → receive API key → apigateway:GET /restapis* (enumerate) → curl with key → API GW invokes Lambda → Lambda reads Secrets Manager",
		"at least one precondition fails; chain is closed", hopDecls, append(h.asserts(), "compound")...)
}

// printAPIGwDenyCoverage prints the per-path verdict matrix
// so the article can quote it directly.
func printAPIGwDenyCoverage(d *smtemit.Doc, f fixture) {
	d.Echo("--- API Gateway Deny coverage analysis ---")
	for _, p := range apigwManagementPaths {
		full := "arn:aws:apigateway:us-east-1::" + p
		denied := isDeniedByAny(f.deny, "apigateway:GET", full)
		status := "OPEN     "
		if denied {
			status = "BLOCKED "
		}
		d.Echo("  %s : %s", status, p)
	}
}

// --- Shared matcher helpers ---

// iamAdmitsAction returns true when the action is in some
// Allow statement matching the resource AND not in any
// Deny statement matching the resource.
func iamAdmitsAction(allow, deny []statement, action, resource string) bool {
	allowed := false
	for _, st := range allow {
		if !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		if !actionMatches(stringList(st.Action), action) {
			continue
		}
		if resourceMatches(stringList(st.Resource), resource) {
			allowed = true
			break
		}
	}
	if !allowed {
		return false
	}
	return !isDeniedByAny(deny, action, resource)
}

// isDeniedByAny returns true when at least one Deny
// statement matches the (action, resource) pair.
func isDeniedByAny(deny []statement, action, resource string) bool {
	for _, st := range deny {
		if !strings.EqualFold(st.Effect, "Deny") {
			continue
		}
		if !actionMatches(stringList(st.Action), action) {
			continue
		}
		if resourceMatches(stringList(st.Resource), resource) {
			return true
		}
	}
	return false
}

func actionMatches(stmtActions []string, witness string) bool {
	for _, a := range stmtActions {
		if a == "*" || a == witness {
			return true
		}
		if strings.HasSuffix(a, ":*") {
			service := strings.TrimSuffix(a, ":*")
			if strings.HasPrefix(witness, service+":") {
				return true
			}
		}
		if star := strings.Index(a, "*"); star > 0 {
			prefix := a[:star]
			if strings.HasPrefix(witness, prefix) {
				return true
			}
		}
	}
	return false
}

// resourceMatches handles `*`, exact match, and patterns
// with embedded `*` (the API-Gateway management ARNs use
// patterns like `arn:aws:apigateway:us-east-1::/restapis/*/integration`).
func resourceMatches(stmtResources []string, witness string) bool {
	for _, r := range stmtResources {
		if r == "*" || r == witness {
			return true
		}
		if strings.HasSuffix(r, "/*") {
			prefix := strings.TrimSuffix(r, "/*")
			if strings.HasPrefix(witness, prefix+"/") {
				return true
			}
		}
		// Pattern with embedded * (e.g. .../restapis/*/integration).
		// Split on `*` and check each fragment is in the witness in
		// order. Cheap-and-cheerful glob matcher.
		if strings.Count(r, "*") > 0 {
			parts := strings.Split(r, "*")
			pos := 0
			ok := true
			for i, part := range parts {
				if part == "" {
					continue
				}
				idx := strings.Index(witness[pos:], part)
				if idx < 0 {
					ok = false
					break
				}
				if i == 0 && idx != 0 {
					ok = false
					break
				}
				pos += idx + len(part)
			}
			// Trailing `*` — pattern-end is `*`, anything left over is fine.
			// No trailing `*` — must consume the witness fully.
			if ok && (strings.HasSuffix(r, "*") || pos == len(witness)) {
				return true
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

// loadFixture reads the snapshot dir and extracts the IAM
// user's policy statements (split by Allow/Deny), the SNS
// topic asset, and the API Gateway asset.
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
						Policies struct {
							AttachedPolicies []struct {
								Name       string      `json:"name"`
								Statements []statement `json:"statements"`
							} `json:"attached_policies"`
						} `json:"policies"`
					} `json:"identity"`
					Messaging struct {
						SNS struct {
							HasTopicPolicy            bool   `json:"has_topic_policy"`
							PublishesCredentialType   string `json:"publishes_credential_type"`
							PublishesCredentialTarget string `json:"publishes_credential_target_arn"`
						} `json:"sns"`
					} `json:"messaging"`
					API struct {
						Auth struct {
							AuthType        string `json:"auth_type"`
							IAMAuthRequired bool   `json:"iam_auth_required"`
						} `json:"auth"`
						Integration struct {
							FunctionARN                 string `json:"function_arn"`
							FunctionReadsSecretsManager bool   `json:"function_reads_secrets_manager"`
						} `json:"integration"`
					} `json:"api"`
				} `json:"properties"`
			} `json:"assets"`
		}
		if err := json.Unmarshal(raw, &snap); err != nil {
			return f, err
		}
		for _, a := range snap.Assets {
			switch a.Type {
			case "aws_iam_user":
				if a.ID != userARN {
					continue
				}
				for _, p := range a.Properties.Identity.Policies.AttachedPolicies {
					for _, st := range p.Statements {
						switch strings.ToUpper(st.Effect) {
						case "ALLOW":
							f.allow = append(f.allow, st)
						case "DENY":
							f.deny = append(f.deny, st)
						}
					}
				}
			case "aws_sns_topic":
				f.topic.arn = a.ID
				f.topic.hasTopicPolicy = a.Properties.Messaging.SNS.HasTopicPolicy
				f.topic.publishesCredentialType = a.Properties.Messaging.SNS.PublishesCredentialType
				f.topic.publishesCredentialTarget = a.Properties.Messaging.SNS.PublishesCredentialTarget
			case "aws_apigateway_rest_api":
				f.api.arn = a.ID
				f.api.authType = a.Properties.API.Auth.AuthType
				f.api.iamAuthRequired = a.Properties.API.Auth.IAMAuthRequired
				f.api.functionARN = a.Properties.API.Integration.FunctionARN
				f.api.functionReadsSecretsManager = a.Properties.API.Integration.FunctionReadsSecretsManager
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
