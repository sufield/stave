package stave

import (
	"io"
	"time"

	"github.com/sufield/stave/internal/core/ports"
)

// Tracer is the optional logic-trace recorder. When non-nil, the
// engine records every (control, asset) decision step into the
// tracer for later export. The CLI's --trace flag wires this up;
// library callers leave it nil unless they want trace output.
type Tracer = ports.Tracer

// Config selects the inputs and evaluation parameters for [Apply].
// Zero values carry useful defaults; only SnapshotsDir is required.
//
// The fields correspond to the CLI flags that affect evaluation
// semantics. Flags that shape rendering or reporting (--format,
// --trace-path, SARIF baselines, etc.) are not in Config — the
// library returns typed values and
// leaves those concerns to the caller.
// Callers: outside this repository, in bucket-intent, stave-explorer, stave-hackerone-tests, stave-preflight, semantic-diff.
type Config struct {
	// SnapshotsDir is the directory containing observation
	// snapshots (obs.v0.1 JSON files). Maps to the CLI's
	// --observations flag. Required.
	SnapshotsDir string

	// ControlsDir is the directory containing control definitions
	// (ctrl.v1 YAML files). They replace the built-in catalog; to run
	// them beside it, use ControlSources. Empty uses the built-in
	// catalog, unless ControlSources is set. A folder that is missing or
	// has no controls is an error.
	ControlsDir string

	// ControlSources lists where the controls come from, as the CLI's
	// --controls flag does: each entry is [Builtin] or a folder of
	// ctrl.v1 YAML files, and all of their controls run. For example,
	// {stave.Builtin, "./my-controls"} runs your controls beside the
	// built-in ones. Repeated and blank entries are dropped. A control
	// ID that is in two sources is an error, and so are a folder that is
	// missing or has no controls, and setting ControlsDir too. Empty means ControlsDir decides.
	ControlSources []string

	// MaxUnsafe is the maximum duration an asset may remain in an
	// unsafe state before findings are emitted, for controls without
	// their own max_unsafe_duration. Zero means "not set" and uses the
	// default, 7 days. This differs from the CLI, where --max-unsafe 0
	// allows no unsafe time; use time.Nanosecond for that.
	MaxUnsafe time.Duration

	// EvalTime overrides the evaluator's current time, which is used
	// for duration-based controls and timestamps in the output.
	// Zero uses the real current time. Maps to --eval-time.
	EvalTime time.Time

	// ChainsDir is the directory containing chain definition YAML
	// files. Chains declare compound-risk patterns — sets of
	// co-failing controls that together represent an attack path.
	// When a chain's escalation threshold is met, the engine emits a
	// ChainFinding on the Assessment and annotates each contributing
	// Finding's ChainMembership.
	//
	// These chains replace the built-in ones. A folder that is missing
	// or has no chains is an error.
	//
	// Empty (default) evaluates the embedded chain catalog, as the
	// CLI does. Set SkipChains to evaluate atomic controls only.
	ChainsDir string

	// ChainSources lists where the chains come from, in the form of
	// ControlSources: each entry is [Builtin] or a folder of chain YAML
	// files, and all of their chains run. For example,
	// {stave.Builtin, "./my-chains"} runs your chains beside the built-in
	// ones. A chain ID that is in two sources is an error, and so are a
	// folder that is missing or has no chains, and setting ChainsDir or
	// SkipChains too. Empty means ChainsDir decides.
	ChainSources []string

	// SkipChains evaluates atomic controls only: no chain definitions
	// are loaded and Assessment.ChainFindings stays empty.
	SkipChains bool

	// ControlIDPrefix keeps only the controls whose ID starts with it
	// (for example "CTL.IAM."). Empty keeps every control.
	ControlIDPrefix string

	// Snapshot, when non-nil, supplies one obs.v0.1 snapshot to
	// evaluate instead of reading SnapshotsDir. It is read in memory;
	// nothing is written to disk unless CacheDir is set. Set exactly
	// one of Snapshot and SnapshotsDir.
	Snapshot io.Reader

	// CacheDir is a folder where Apply saves the full report, so that
	// the same inputs with the same EvalTime are not evaluated again.
	// The report contains ARNs; anyone who can read the folder can read
	// them. Nothing is ever deleted from it. Empty (default) means no
	// cache. The CLI uses its own folder in the user's cache folder.
	CacheDir string

	// ExemptionRules carries asset-level exemptions evaluated
	// before the engine fires. Assets matching any rule are
	// excluded from evaluation entirely and surfaced under
	// Assessment.ExemptedAssets (subject to consumer-visible
	// surface; see Assessment). Nil disables exemption matching.
	ExemptionRules *ExemptionConfig

	// AcknowledgmentRules suppresses findings for control/asset
	// pairs explicitly accepted as residual risk. Acknowledged
	// findings remain in the findings array with status SUPPRESSED; see
	// [Finding.IsSuppressed]. [LoadAcceptance] reads them from a file.
	AcknowledgmentRules *AcknowledgmentConfig

	// ExceptionRules suppresses findings for control/asset pairs until
	// each rule's expiry date. Nil disables exception matching.
	ExceptionRules *ExceptionConfig

	// IntegrityManifest is the path to the manifest used to
	// verify observation provenance. When set together with
	// IntegrityPublicKey, the observation loader rejects any
	// snapshot whose checksum doesn't match. Empty disables
	// integrity verification. Maps to --integrity-manifest.
	IntegrityManifest string

	// IntegrityPublicKey is the path to the Ed25519 public key
	// authorizing the manifest. Required when IntegrityManifest
	// is set; ignored when manifest is empty. Maps to
	// --integrity-public-key.
	IntegrityPublicKey string

	// Tracer, when non-nil, receives a (control, asset) decision
	// span for every evaluation. CLI callers wire it from --trace
	// so the exported JSON trace can be inspected. Library callers
	// who don't need traces leave it nil and the engine's
	// no-op tracer takes over.
	Tracer Tracer
}
