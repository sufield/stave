package stave

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/sufield/stave/internal/adapters/smtquery"
	"github.com/sufield/stave/internal/core/contracts"
)

// SMTQueries lists the IAM queries ExportSMT writes. ("universal" is
// written by ExportUniversalSMT.)
// Used by: stave-reason.
var SMTQueries = smtquery.Queries

// ExportSMTConfig configures one IAM query for ExportSMT.
// Used by: stave-reason.
type ExportSMTConfig struct {
	SnapshotsDir string
	ControlsDir  string // empty = built-in catalog
	Query        string // compatibility, reachability, conflict, choke-point, invariant
	Principal    string // compatibility, reachability, choke-point
	Action       string // compatibility
	Resource     string // compatibility, reachability, choke-point
	InvariantID  string // invariant
}

// ExportSMT writes one IAM query as a self-contained SMT-LIB v2 document,
// for piping into any solver:
//
//	stave-reason export smt --query compatibility -o ./obs \
//	  --principal <arn> --action s3:GetObject --resource <arn> | z3 -in
//
// Every (check-sat) is preceded by an (echo) label saying what sat and
// unsat mean. Stave starts no solver. A parameter that is not in the
// snapshot returns a *contracts.FixableError and writes nothing.
// Used by: stave-reason.
func ExportSMT(ctx context.Context, w io.Writer, cfg ExportSMTConfig) error {
	if err := checkSMTConfig(cfg); err != nil {
		return err
	}
	exports, err := loadSMTExports(ctx, cfg)
	if err != nil {
		return err
	}
	model, err := smtquery.Compile(exports)
	if err != nil {
		return &contracts.FixableError{
			Err:    fmt.Errorf("export smt: %w", err),
			Fix:    "Correct the named value in the snapshot: ARNs, action names and asset IDs never contain '|' or '\\'.",
			Reason: "SMT-LIB has no way to write those characters in a symbol, and writing them anyway would let snapshot text change the solver input.",
		}
	}
	err = smtquery.Write(w, model, smtquery.Query{
		Name:        cfg.Query,
		Principal:   cfg.Principal,
		Action:      cfg.Action,
		Resource:    cfg.Resource,
		InvariantID: cfg.InvariantID,
	})
	var unmodeled *smtquery.UnmodeledError
	if errors.As(err, &unmodeled) {
		return &contracts.FixableError{
			Err:    fmt.Errorf("export smt: %w", err),
			Fix:    "Use a principal, action and resource that appear in the snapshot's policies (for --invariant, a control ID from the catalog).",
			Reason: "A value the snapshot never mentions has nothing to reason about, so no SMT-LIB is written for it.",
		}
	}
	if err != nil {
		return fmt.Errorf("export smt: %w", err)
	}
	return nil
}

// checkSMTConfig rejects a missing query parameter before any loading.
func checkSMTConfig(cfg ExportSMTConfig) error {
	need := func(flags ...string) error {
		return &contracts.FixableError{
			Err:    fmt.Errorf("export smt: --query %s needs %s", cfg.Query, strings.Join(flags, ", ")),
			Fix:    "Pass " + strings.Join(flags, " and ") + ".",
			Reason: "The query is about a specific request; without these values there is nothing to ask the solver.",
		}
	}
	switch {
	case cfg.SnapshotsDir == "":
		return &contracts.FixableError{
			Err:    errors.New("export smt: --observations is required"),
			Fix:    "Pass -o <snapshot-dir>.",
			Reason: "The query is built from the policies in those snapshots.",
		}
	case !slices.Contains(smtquery.Queries, cfg.Query):
		return &contracts.FixableError{
			Err:    fmt.Errorf("export smt: unknown --query %q", cfg.Query),
			Fix:    "Use one of: universal, " + strings.Join(smtquery.Queries, ", ") + ".",
			Reason: "Only these queries have an SMT-LIB form.",
		}
	case cfg.Query == "compatibility" && (cfg.Principal == "" || cfg.Action == "" || cfg.Resource == ""):
		return need("--principal", "--action", "--resource")
	case (cfg.Query == "reachability" || cfg.Query == "choke-point") && (cfg.Principal == "" || cfg.Resource == ""):
		return need("--principal", "--resource")
	case cfg.Query == "invariant" && cfg.InvariantID == "":
		return need("--invariant")
	}
	return nil
}

func loadSMTExports(ctx context.Context, cfg ExportSMTConfig) (*smtquery.Exports, error) {
	assessment, err := Apply(ctx, Config{
		SnapshotsDir: cfg.SnapshotsDir,
		ControlsDir:  cfg.ControlsDir,
	})
	if err != nil {
		return nil, fmt.Errorf("export smt: stave.Apply: %w", err)
	}

	policies, err := ExportPolicies(ctx, ExportConfig{
		SnapshotsDir: cfg.SnapshotsDir,
	})
	if err != nil {
		return nil, fmt.Errorf("export smt: stave.ExportPolicies: %w", err)
	}

	graph := ExportGraph(assessment)

	invariants, err := ExportInvariants(ctx, InvariantExportConfig{
		ControlsDir: cfg.ControlsDir,
	})
	if err != nil {
		return nil, fmt.Errorf("export smt: stave.ExportInvariants: %w", err)
	}

	return toSMTExports(policies, graph, invariants), nil
}

func toSMTExports(p *PolicyExport, g *GraphExport, inv *InvariantExport) *smtquery.Exports {
	return &smtquery.Exports{
		Policies:   toSMTPolicies(p),
		Graph:      toSMTGraph(g),
		Invariants: toSMTInvariants(inv),
	}
}

func toSMTPolicies(p *PolicyExport) *smtquery.PolicyExport {
	if p == nil {
		return nil
	}
	return &smtquery.PolicyExport{
		ResourcePolicies:   toSMTDocs(p.ResourcePolicies),
		TrustPolicies:      toSMTTrustDocs(p.TrustPolicies),
		KMSKeyPolicies:     toSMTDocs(p.KMSKeyPolicies),
		IdentityPolicies:   toSMTDocs(p.IdentityPolicies),
		ResourceAccounts:   p.ResourceAccounts,
		AssetRelationships: toSMTEdges(p.AssetRelationships),
	}
}

func toSMTDocs(docs []PolicyDocument) []smtquery.PolicyDocument {
	out := make([]smtquery.PolicyDocument, len(docs))
	for i, d := range docs {
		out[i] = smtquery.PolicyDocument{
			SourceAssetID: d.SourceAssetID,
			PolicyType:    d.PolicyType,
			Statements:    toSMTStmts(d.Statements),
		}
	}
	return out
}

func toSMTTrustDocs(docs []TrustDocument) []smtquery.TrustDocument {
	out := make([]smtquery.TrustDocument, len(docs))
	for i, d := range docs {
		out[i] = smtquery.TrustDocument{
			SourceAssetID: d.SourceAssetID,
			Statements:    toSMTStmts(d.Statements),
		}
	}
	return out
}

func toSMTStmts(stmts []PolicyStatement) []smtquery.PolicyStatement {
	out := make([]smtquery.PolicyStatement, len(stmts))
	for i := range stmts {
		s := &stmts[i]
		out[i] = smtquery.PolicyStatement{
			Sid:           s.Sid,
			Effect:        s.Effect,
			Principals:    s.Principals,
			NotPrincipals: s.NotPrincipals,
			Actions:       s.Actions,
			NotActions:    s.NotActions,
			Resources:     s.Resources,
			NotResources:  s.NotResources,
			Conditions:    toSMTConditions(s.Conditions),
		}
	}
	return out
}

func toSMTConditions(conds []Condition) []smtquery.Condition {
	out := make([]smtquery.Condition, len(conds))
	for i, c := range conds {
		out[i] = smtquery.Condition(c)
	}
	return out
}

func toSMTEdges(edges []AssetEdge) []smtquery.AssetEdge {
	out := make([]smtquery.AssetEdge, len(edges))
	for i, e := range edges {
		out[i] = smtquery.AssetEdge(e)
	}
	return out
}

func toSMTGraph(g *GraphExport) *smtquery.GraphExport {
	if g == nil {
		return nil
	}
	nodes := make([]smtquery.AssetNode, len(g.Assets))
	for i, a := range g.Assets {
		nodes[i] = smtquery.AssetNode{
			ID:   string(a.ID),
			Type: string(a.Type),
		}
	}
	return &smtquery.GraphExport{Assets: nodes}
}

func toSMTInvariants(inv *InvariantExport) *smtquery.InvariantExport {
	if inv == nil {
		return nil
	}
	defs := make([]smtquery.InvariantDefinition, len(inv.Invariants))
	for i := range inv.Invariants {
		d := &inv.Invariants[i]
		defs[i] = smtquery.InvariantDefinition{
			ID:        string(d.ID),
			Severity:  string(d.Severity),
			Predicate: toSMTPredicate(d.Predicate),
		}
	}
	return &smtquery.InvariantExport{Invariants: defs}
}

func toSMTPredicate(p PredicateExport) smtquery.PredicateExport {
	if p.IsLeaf() {
		return smtquery.PredicateExport{
			Property: p.Property,
			Operator: p.Operator,
			Expected: p.Expected,
		}
	}
	children := make([]smtquery.PredicateExport, len(p.Children))
	for i, c := range p.Children {
		children[i] = toSMTPredicate(c)
	}
	return smtquery.PredicateExport{
		Combine:  p.Combine,
		Children: children,
	}
}
