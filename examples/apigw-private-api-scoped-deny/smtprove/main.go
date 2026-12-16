// Command smtprove writes four SMT-LIB queries against the private
// API Gateway configuration from a published tutorial
// (writeup-config) plus a "broadened-allow" variant that
// demonstrates how a single common developer change turns
// the writeup's safe-but-fragile design into an unsafe one. Pipe
// the output into a solver:
//
//	go run ./examples/apigw-private-api-scoped-deny/smtprove | z3 -in
//
// # Four queries
//
// Finding 1a — *Resource pattern alignment* on the writeup
// config. The Allow and Deny statements both use
// `execute-api:/prod/GET/*`. The query asks: is there a
// (stage, method) pair that the Allow covers but the Deny
// does not? Expected: UNSAT (patterns are aligned).
//
// Finding 1b — *Resource pattern alignment* on the
// broadened-allow variant. A developer adds a new stage and
// widens the Allow to `execute-api:/*` but leaves the Deny
// at `execute-api:/prod/GET/*`. The solver finds a witness:
// `execute-api:/dev/POST/...` is allowed without any VPC
// restriction. Expected: SAT.
//
// Finding 2 — *VPC-wide vs endpoint-specific*. The Deny
// condition uses `aws:sourceVpc` instead of
// `aws:sourceVpce`. The query asks: is there a VPC endpoint in the
// same VPC that is NOT the intended endpoint, but reaches
// the API anyway? Expected: SAT — any other endpoint in the
// VPC satisfies `aws:sourceVpc`, so the Deny does not apply
// and the Allow does.
//
// Finding 3 — *No authorization + VPC-wide*. The API method
// uses `--authorization-type NONE`. Combined with Finding 2,
// this means any workload in the VPC reaches the API
// without any auth check. Expected: SAT, witness identical
// to Finding 2 plus auth=NONE.
//
// All four queries return UNSAT on the remediated config:
// patterns aligned, sourceVpce instead of sourceVpc, and
// AWS_IAM authorization.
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
	intendedVpc         = "vpc-0b52ca08e7db8531f"
	intendedVpcEndpoint = "vpce-0abc123def456789"
)

type statement struct {
	Effect    string         `json:"Effect"`
	Sid       string         `json:"Sid,omitempty"`
	Principal any            `json:"Principal"`
	Action    any            `json:"Action"`
	Resource  any            `json:"Resource"`
	Condition map[string]any `json:"Condition,omitempty"`
}

type policyDoc struct {
	Statement []statement `json:"Statement"`
}

func main() {
	root, err := exampleRoot()
	if err != nil {
		log.Fatalf("locate example root: %v", err)
	}

	d := smtemit.New(os.Stdout)

	configs := []struct {
		key   string
		label string
		dir   string
	}{
		{"writeup", "writeup-config (sourceVpc + identical Resource patterns)",
			filepath.Join(root, "fixtures/writeup-config/observations")},
		{"broadened", "broadened-allow (developer widens Allow)",
			filepath.Join(root, "fixtures/broadened-allow/observations")},
		{"remediated", "remediated-config (sourceVpce + aligned + IAM auth)",
			filepath.Join(root, "fixtures/remediated-config/observations")},
	}

	for i, c := range configs {
		if i > 0 {
			d.Echo("")
		}
		d.Echo("========== %s ==========", c.label)
		state, err := loadAPIConfig(c.dir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[%s] load: %v\n", c.key, err)
			os.Exit(1)
		}

		finding1ResourcePatternMismatch(d, c.key, state)
		d.Echo("")
		finding2VpcWideAccess(d, c.key, state)
		d.Echo("")
		finding3NoAuthCompound(d, c.key, state)
	}

	if d.Err() != nil {
		os.Exit(1)
	}
}

type apiState struct {
	statements        []statement
	authorizationType string
}

// finding1ResourcePatternMismatch asks: "is there a (stage,
// method, path) tuple that the Allow statement covers but
// the Deny statement does not?"
//
// Witness set: enumerated (stage, method) tuples spanning
// the common shapes a developer might add (prod GET,
// dev POST, prod POST, etc.). Each witness's resource is
// constructed as `execute-api:/STAGE/METHOD/...`.
func finding1ResourcePatternMismatch(d *smtemit.Doc, key string, state apiState) {
	type witness struct {
		stage    string
		method   string
		resource string
	}
	witnesses := []witness{
		{"prod", "GET", "execute-api:/prod/GET/time"},
		{"prod", "POST", "execute-api:/prod/POST/users"},
		{"dev", "GET", "execute-api:/dev/GET/health"},
		{"dev", "POST", "execute-api:/dev/POST/users/create"},
		{"staging", "PUT", "execute-api:/staging/PUT/config"},
	}

	// Find the Allow and Deny statements. We treat the first
	// matching statement of each effect; the writeup's policy
	// is small enough that this is exact.
	var allowResources, denyResources []string
	for _, st := range state.statements {
		switch strings.ToUpper(st.Effect) {
		case "ALLOW":
			if allowResources == nil {
				allowResources = stringList(st.Resource)
			}
		case "DENY":
			if denyResources == nil {
				denyResources = stringList(st.Resource)
			}
		}
	}

	var allowedIdx []int
	var deniedIdx []int
	labels := make([]string, len(witnesses))
	for i, w := range witnesses {
		labels[i] = fmt.Sprintf("stage=%s method=%s resource=%s", w.stage, w.method, w.resource)
		if resourceMatches(allowResources, w.resource) {
			allowedIdx = append(allowedIdx, i)
		}
		if resourceMatches(denyResources, w.resource) {
			deniedIdx = append(deniedIdx, i)
		}
	}

	const req = "witness_idx"
	decls := []string{smtemit.IntDecl(req)}
	unsafe := smtemit.And(smtemit.OneOf(req, allowedIdx), smtemit.Not(smtemit.OneOf(req, deniedIdx)))

	label := "1a"
	if key == "broadened" {
		label = "1b"
	}
	d.Echo("--- Finding %s: Allow/Deny resource pattern alignment ---", label)
	d.Echo("  query:    is there a witness the Allow admits but the Deny does not?")
	d.Echo("  Allow Resource: %v", allowResources)
	d.Echo("  Deny  Resource: %v", denyResources)
	d.Echo("  admitted by Allow: %d / %d   blocked by Deny: %d / %d",
		len(allowedIdx), len(witnesses), len(deniedIdx), len(witnesses))
	d.Check("  verdict", "a resource the Allow admits is not blocked by the Deny, so it is reachable without any VPC restriction",
		"every witness the Allow admits is also blocked by the Deny", decls, unsafe)
	d.Witnesses(req, decls, unsafe, labels, "allowed and not denied", "not")
}

// vpcEndpointWitnesses are the endpoints in vpc-0b52ca08e7db8531f
// the Finding 2 and 3 queries range over; the first is intended.
var vpcEndpointWitnesses = []string{
	intendedVpcEndpoint,
	"vpce-0999888777666555",
	"vpce-0abcdefabcdefabcd",
	"vpce-0deadbeef00112233",
}

// notDenied lists the indices of the endpoints the Deny statement
// does not block. If the Deny doesn't apply, the unconditional
// Allow does, and the endpoint reaches the API.
func notDenied(state apiState, endpoints []string) []int {
	var out []int
	for i, vpce := range endpoints {
		denied := false
		for _, st := range state.statements {
			if strings.EqualFold(st.Effect, "Deny") && appliesToWitness(st.Condition, vpce, intendedVpc) {
				denied = true
				break
			}
		}
		if !denied {
			out = append(out, i)
		}
	}
	return out
}

// finding2VpcWideAccess asks: "is there a VPC endpoint in
// the same VPC that is NOT the intended endpoint, but the
// resource policy admits it (because the Deny condition
// uses aws:sourceVpc which any endpoint in the VPC
// satisfies)?"
func finding2VpcWideAccess(d *smtemit.Doc, key string, state apiState) {
	denyByes := notDenied(state, vpcEndpointWitnesses)

	const req = "vpce_idx"
	decls := []string{smtemit.IntDecl(req)}
	// Index 0 is the intended endpoint.
	unsafe := smtemit.And(smtemit.OneOf(req, denyByes), smtemit.Not(smtemit.Eq(req, smtemit.Int(0))))

	d.Echo("--- Finding 2: aws:sourceVpc vs aws:sourceVpce ---")
	d.Echo("  query:    is there a non-intended VPC endpoint in vpc that the")
	d.Echo("            policy still admits (Deny does not apply)?")
	d.Echo("  endpoints not blocked by Deny: %d / %d", len(denyByes), len(vpcEndpointWitnesses))
	d.Check("  verdict", "a non-intended endpoint in "+intendedVpc+" reaches the API (the Deny condition matches every endpoint in the VPC, not just "+intendedVpcEndpoint+")",
		"only the intended endpoint reaches the API", decls, unsafe)
	d.Witnesses(req, decls, unsafe, vpcEndpointWitnesses, "reaches the API and is not intended", "not")
}

// finding3NoAuthCompound asks: "is there a request with no
// authorization (auth_type=NONE) AND a non-intended VPC
// endpoint that reaches the API?" This is the compound of
// Finding 2 with the lack of an authorization layer. With IAM
// auth enforced, requests must be SigV4-signed by an authorized
// principal, so the compound cannot hold.
func finding3NoAuthCompound(d *smtemit.Doc, key string, state apiState) {
	endpoints := vpcEndpointWitnesses[:3]
	denyByes := notDenied(state, endpoints)

	const req, noAuth = "vpce_idx_compound", "auth_none"
	decls := []string{smtemit.IntDecl(req), smtemit.BoolDecl(noAuth)}
	unsafe := smtemit.And(
		smtemit.Eq(noAuth, smtemit.Bool(strings.EqualFold(state.authorizationType, "NONE"))),
		noAuth,
		smtemit.OneOf(req, denyByes),
		smtemit.Not(smtemit.Eq(req, smtemit.Int(0))))

	d.Echo("--- Finding 3: no authorization + VPC-wide access (compound) ---")
	d.Echo("  query:    is there a request that reaches the API with no auth")
	d.Echo("            check AND from a non-intended VPC endpoint?")
	d.Echo("  authorization_type: %s", state.authorizationType)
	d.Check("  verdict", "a non-intended endpoint reaches the API with auth=NONE (no IAM/Lambda authorizer to catch the resource-policy gap)",
		"no compound path open", decls, unsafe)
	d.Witnesses(req, decls, unsafe, endpoints, "reaches the API with no auth", "not")
}

// appliesToWitness returns true if the Deny statement's
// Condition causes the deny to fire for a request from
// `witnessVpce` in `witnessVpc`. The Condition is a
// `StringNotEquals` map keyed by either `aws:sourceVpc`
// (which fails to fire when the request IS from that VPC)
// or `aws:sourceVpce` (which fails to fire only when the
// request IS from that specific endpoint).
//
// Returns true when the Deny applies (request is denied);
// false when the condition doesn't trigger and the Deny is
// inert.
func appliesToWitness(condition map[string]any, witnessVpce, witnessVpc string) bool {
	if condition == nil {
		// Unconditional Deny applies to every request.
		return true
	}
	stringNotEq, _ := condition["StringNotEquals"].(map[string]any)
	if stringNotEq == nil {
		return true
	}
	if v, ok := stringNotEq["aws:sourceVpc"]; ok {
		expected, _ := v.(string)
		// StringNotEquals: deny applies when sourceVpc !=
		// expected. The witness's source vpc is witnessVpc.
		return witnessVpc != expected
	}
	if v, ok := stringNotEq["aws:sourceVpce"]; ok {
		expected, _ := v.(string)
		return witnessVpce != expected
	}
	return true
}

// --- Shared matcher helpers ---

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
		// Glob with embedded star: "execute-api:/prod/GET/*"
		if star := strings.Index(r, "*"); star > 0 {
			prefix := r[:star]
			if strings.HasPrefix(witness, prefix) {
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

// loadAPIConfig reads the snapshot directory, finds the
// aws_apigateway_rest_api asset, parses the resource policy
// and reads the authorization type.
func loadAPIConfig(snapshotsDir string) (apiState, error) {
	var state apiState
	entries, err := os.ReadDir(snapshotsDir)
	if err != nil {
		return state, fmt.Errorf("read dir %s: %w", snapshotsDir, err)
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
			return state, err
		}
		var snap struct {
			Assets []struct {
				Type       string `json:"type"`
				Properties struct {
					API struct {
						Network struct {
							ResourcePolicyJSON       string `json:"resource_policy_json"`
							DefaultAuthorizationType string `json:"default_authorization_type"`
						} `json:"network"`
					} `json:"api"`
				} `json:"properties"`
			} `json:"assets"`
		}
		if err := json.Unmarshal(raw, &snap); err != nil {
			return state, fmt.Errorf("parse %s: %w", name, err)
		}
		for _, a := range snap.Assets {
			if a.Type != "aws_apigateway_rest_api" {
				continue
			}
			n := a.Properties.API.Network
			if n.ResourcePolicyJSON == "" {
				continue
			}
			var pol policyDoc
			if err := json.Unmarshal([]byte(n.ResourcePolicyJSON), &pol); err != nil {
				return state, fmt.Errorf("parse resource_policy_json: %w", err)
			}
			state.statements = pol.Statement
			state.authorizationType = n.DefaultAuthorizationType
			return state, nil
		}
	}
	return state, fmt.Errorf("no aws_apigateway_rest_api with resource_policy_json found")
}

func exampleRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("runtime.Caller(0) unavailable")
	}
	return filepath.Dir(filepath.Dir(file)), nil
}
