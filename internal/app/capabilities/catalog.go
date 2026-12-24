package capabilities

import (
	"strings"
)

// Capability is a single user-facing record describing one thing
// Stave can check. The catalog aggregates the ~3,957 controls and
// ~585 chains into roughly 100-200 capability groups so users can
// browse and search by intent rather than by control ID.
//
// Three sources flow into the catalog:
//   - Control groups   (service + category buckets across controls)
//   - Compound chains  (chains/*.yaml)
//   - Operational      (hard-coded list of CLI features: readiness,
//     gaps, drift, validate, export sir, etc.)
//
// Keywords represents a domain collection of keyword strings with query methods.
type Keywords []string

// ControlIDs represents a domain collection of control ID strings with query methods.
type ControlIDs []string

type Capability struct {
	ID          string     `json:"id"`
	Kind        string     `json:"kind"` // "control_group" | "chain" | "operational"
	Title       string     `json:"title"`
	Description string     `json:"description,omitempty"`
	UseWhen     string     `json:"use_when,omitempty"`
	Service     string     `json:"service,omitempty"`
	Category    string     `json:"category,omitempty"`
	AssetTypes  []string   `json:"asset_types,omitempty"`
	Severity    string     `json:"severity,omitempty"`
	ControlIDs  ControlIDs `json:"control_ids,omitempty"`
	ChainIDs    []string   `json:"chain_ids,omitempty"`
	Keywords    Keywords   `json:"keywords,omitempty"`
	ExampleCmd  string     `json:"example_command,omitempty"`
}

// operationalCaps is the hand-curated list of CLI features the
// proposal calls out: readiness, gaps, drift, duration, validate,
// proof export. These cross-cut the catalog and don't fit into the
// control-group/chain shape.
func operationalCaps() []Capability {
	return []Capability{
		{
			ID:          "ops.readiness",
			Kind:        "operational",
			Title:       "Check infrastructure readiness",
			Description: "Report what fraction of the catalog can fire against your snapshot's asset surface.",
			UseWhen:     "You want to know if your collector captured enough data for meaningful results.",
			ExampleCmd:  "stave plan --observations ./snapshots/",
			Keywords:    []string{"readiness", "coverage", "missing", "completeness", "input", "what-can-fire"},
		},
		{
			ID:          "ops.gaps",
			Kind:        "operational",
			Title:       "Find missing observation properties",
			Description: "Field-level gap report: one missing_fields row per control, observed asset type and field no snapshot carries, plus whether each control and chain can fire.",
			UseWhen:     "You want to know what to add to your observations for stronger detection.",
			ExampleCmd:  "stave plan --observations ./snapshots/ --format json",
			Keywords:    []string{"gaps", "missing", "properties", "tags", "coverage", "unlock", "fields"},
		},
		{
			ID:          "ops.drift",
			Kind:        "operational",
			Title:       "Detect configuration changes between snapshots",
			Description: "Compare two snapshots and flag what changed with before-and-after state.",
			UseWhen:     "You want to know what changed since the last scan.",
			ExampleCmd:  "stave diff --drift ./snapshot-march.json ./snapshot-april.json",
			Keywords:    []string{"drift", "change", "diff", "before", "after", "modification", "what-changed"},
		},
		{
			ID:          "ops.duration",
			Kind:        "operational",
			Title:       "Measure how long misconfigurations have persisted",
			Description: "Track unsafe duration across snapshots — the same finding at 6 hours vs 6 months tells different stories.",
			UseWhen:     "You need SLA urgency data or compliance exposure-duration evidence.",
			ExampleCmd:  "stave apply --observations ./snapshots/ --max-unsafe 168h --eval-time <RFC3339>",
			Keywords:    []string{"duration", "time", "how-long", "sla", "persistence", "age", "exposure-window"},
		},
		{
			ID:          "ops.bisect",
			Kind:        "operational",
			Title:       "Find when a misconfiguration first appeared",
			Description: "Binary search across a snapshot archive to find the exact point a control became unsafe.",
			UseWhen:     "An auditor or incident asks 'how long has this been wrong?'",
			ExampleCmd:  "stave diagnose bisect --observations ./snapshots/ --control-id <control-id>",
			Keywords:    []string{"bisect", "when", "first-violation", "git-bisect", "history", "timeline"},
		},
		{
			ID:          "ops.validate",
			Kind:        "operational",
			Title:       "Validate observation files before evaluation",
			Description: "Schema check that a collector's output conforms to the obs.v0.1 contract before piping it into apply.",
			UseWhen:     "You built a custom collector and want to verify its output.",
			ExampleCmd:  "stave lint --in ./snapshot.json --kind observation --strict",
			Keywords:    []string{"validate", "schema", "contract", "format", "input", "obs.v0.1"},
		},
		{
			ID:          "ops.contract",
			Kind:        "operational",
			Title:       "Inspect the agent-facing contract for one service",
			Description: "One row per control the catalog would evaluate for a service: the asset type it applies to and the observation field it reads. This is what a transform must emit.",
			UseWhen:     "An agent or extractor needs to know how to populate observations for a given service.",
			ExampleCmd:  "stave plan --services s3 --format json",
			Keywords:    []string{"contract", "schema", "agent", "ingest", "extractor", "steampipe", "asset-type"},
		},
		{
			ID:          "ops.proof",
			Kind:        "operational",
			Title:       "Export facts for mathematical safety proofs",
			Description: "Emit the snapshot's evaluation as JSONL triples or SMT-LIB v2 assertions for external reasoning engines (Z3, cvc5, Yices, Soufflé, Clingo, PySAT).",
			UseWhen:     "You want a solver to prove a dangerous state is unreachable, or enumerate every reachable violation atom.",
			ExampleCmd:  "stave-reason export sir --format smt2 --observations ./snapshots/ > facts.smt2",
			Keywords:    []string{"proof", "z3", "cvc5", "yices", "smt", "soufflé", "clingo", "pysat", "formal", "verification", "engine", "export"},
		},
	}
}

// parseControlID returns (service, category) from a CTL.<SVC>.<CAT>.<...> ID.
// Empty service signals "skip this control" (no recognisable prefix).
func parseControlID(id string) (string, string) {
	if !strings.HasPrefix(id, "CTL.") {
		return "", ""
	}
	rest := strings.TrimPrefix(id, "CTL.")
	svc, rest2, ok1 := strings.Cut(rest, ".")
	if !ok1 {
		return "", ""
	}
	cat, _, _ := strings.Cut(rest2, ".")

	needsLowerSvc := false
	for i := 0; i < len(svc); i++ {
		if svc[i] >= 'A' && svc[i] <= 'Z' {
			needsLowerSvc = true
			break
		}
	}
	var resSvc string
	if needsLowerSvc {
		resSvc = strings.ToLower(svc)
	} else {
		resSvc = svc
	}

	needsLowerCat := false
	for i := 0; i < len(cat); i++ {
		if cat[i] >= 'A' && cat[i] <= 'Z' {
			needsLowerCat = true
			break
		}
	}
	var resCat string
	if needsLowerCat {
		resCat = strings.ToLower(cat)
	} else {
		resCat = cat
	}

	return resSvc, resCat
}
