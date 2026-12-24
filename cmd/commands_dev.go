package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil/compose"
	"github.com/sufield/stave/internal/app/capabilities"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/controldata"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/util/jsonutil"
	staveversion "github.com/sufield/stave/internal/version"
)

// ---------------------------------------------------------------------------
// VersionRunner — extracted orchestrator for the version command
// ---------------------------------------------------------------------------

// VersionRunner collects version, schema, and project metadata for display.
type VersionRunner struct {
	Stdout io.Writer
}

// Run produces version output in text or JSON format.
func (r *VersionRunner) Run(verbose, verify bool) error {
	out := versionOutput{
		Version:           Version(),
		SchemaControl:     kernel.SchemaControl,
		SchemaObservation: kernel.SchemaObservation,
		SchemaOutput:      kernel.SchemaOutput,
	}

	if verify {
		r.enrichWithIntegrity(&out)
	}

	if !verbose && !verify {
		if staveversion.BuildTime != "" {
			_, err := fmt.Fprintf(r.Stdout, "%s built %s\n", out.Version, staveversion.BuildTime)
			return err
		}
		_, err := fmt.Fprintf(r.Stdout, "%s\n", out.Version)
		return err
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "Version:      %s\n", out.Version)
	if staveversion.BuildTime != "" {
		fmt.Fprintf(&sb, "Built:        %s\n", staveversion.BuildTime)
	}
	fmt.Fprintf(&sb, "Schemas:      control=%s, observation=%s, output=%s\n",
		out.SchemaControl, out.SchemaObservation, out.SchemaOutput)

	if verify {
		writeIntegritySection(&sb, &out)
	}

	_, err := fmt.Fprint(r.Stdout, sb.String())
	return err
}

func writeIntegritySection(sb *strings.Builder, out *versionOutput) {
	fmt.Fprintf(sb, "\nIntegrity:\n")
	fmt.Fprintf(sb, "  Binary hash:  %s\n", compose.EmptyDash(out.BinaryHash))
	fmt.Fprintf(sb, "  Policy hash:  %s\n", compose.EmptyDash(out.PolicyHash))
	if out.IntegrityError != "" {
		fmt.Fprintf(sb, "  WARNING:      %s\n", out.IntegrityError)
	}
	fmt.Fprintf(sb, "  Controls:     %d embedded\n", out.ControlCount)
	if out.GoVersion != "" {
		fmt.Fprintf(sb, "  Go version:   %s\n", out.GoVersion)
	}
	if len(out.Modules) > 0 {
		fmt.Fprintf(sb, "  Modules:      %d dependencies\n", len(out.Modules))
		for _, m := range out.Modules {
			fmt.Fprintf(sb, "    %s\n", m)
		}
	}
}

// enrichWithIntegrity computes binary and policy library hashes for auditors.
func (r *VersionRunner) enrichWithIntegrity(out *versionOutput) {
	// Binary self-hash: sha256 of the running executable.
	if exe, err := os.Executable(); err == nil {
		if data, readErr := os.ReadFile(exe); readErr == nil { //nolint:gosec // reading own binary
			sum := sha256.Sum256(data)
			out.BinaryHash = "sha256:" + hex.EncodeToString(sum[:])
		}
	}

	// Policy library hash over every embedded control YAML.
	hash, count, err := policyLibraryHash(controldata.FS)
	out.ControlCount = count
	switch {
	case err != nil:
		out.IntegrityError = fmt.Sprintf("policy hash incomplete (not attesting a partial set): %v", err)
	case hash == "":
		out.IntegrityError = "policy hash incomplete: no embedded control YAML found"
	default:
		out.PolicyHash = hash
	}

	// Go build info: version and module dependencies.
	if bi, ok := debug.ReadBuildInfo(); ok {
		out.GoVersion = bi.GoVersion
		for _, dep := range bi.Deps {
			out.Modules = append(out.Modules, dep.Path+"@"+dep.Version)
		}
	}
}

// policyLibraryHash computes the attestation hash over every control YAML
// in cfs: the sorted, newline-joined sha256 of each file, re-hashed and
// prefixed "sha256:". It returns the hash, the number of files covered,
// and an error if ANY file cannot be read.
//
// It never returns a partial hash. Skipping an unreadable file would yield
// a value that looks valid while attesting to an incomplete control set —
// a false attestation. Any read or walk error aborts so the caller can
// surface the gap instead of publishing a hash over fewer controls than
// the binary actually ships. An empty FS returns ("", 0, nil) so the
// caller can distinguish "no controls" from "read failed".
func policyLibraryHash(cfs fs.FS) (string, int, error) {
	var controlHashes []string
	count := 0
	err := fs.WalkDir(cfs, ".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		if !strings.HasSuffix(path, ".yaml") {
			return nil
		}
		data, readErr := fs.ReadFile(cfs, path)
		if readErr != nil {
			return fmt.Errorf("read embedded control %q: %w", path, readErr)
		}
		sum := sha256.Sum256(data)
		controlHashes = append(controlHashes, hex.EncodeToString(sum[:]))
		count++
		return nil
	})
	if err != nil {
		return "", count, fmt.Errorf("walk embedded controls: %w", err)
	}
	if len(controlHashes) == 0 {
		return "", 0, nil
	}
	slices.Sort(controlHashes)
	combined := sha256.Sum256([]byte(strings.Join(controlHashes, "\n")))
	return "sha256:" + hex.EncodeToString(combined[:]), count, nil
}

// ---------------------------------------------------------------------------
// Command constructors
// ---------------------------------------------------------------------------

func newVersionCmd() *cobra.Command {
	var verbose, verify, sbom, caps bool
	cmd := &cobra.Command{
		Use:   "version",
		Short: "Print version and environment state",
		Long: `Version prints binary version and, with --details, schema versions.
With --verify, prints integrity hashes for the binary, embedded policy library,
and Go module dependencies. Auditors compare these against known-good values.
With --sbom, outputs a CycloneDX JSON Software Bill of Materials.
With --capabilities, prints the protocol metadata consumers parse as JSON:
observation schemas, control DSL versions, input source types and command
capability metadata.

Exit Codes:
  0   - Success
  4   - Internal error

Examples:
  stave version
  stave version --details
  stave version --verify
  stave version --sbom > stave-sbom.json
  stave version --capabilities | jq '.observation_support.schemas'` + OfflineHelpSuffix,
		Example:       `  stave version --verify`,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			set := 0
			for _, on := range []bool{caps, sbom, verify, verbose} {
				if on {
					set++
				}
			}
			if set > 1 {
				return &ui.UserError{Err: errors.New("use only one of --capabilities, --sbom, --verify and --details")}
			}
			if caps {
				return jsonutil.WriteIndented(cmd.OutOrStdout(), capabilities.Summarize(Version()))
			}
			if sbom {
				return writeSBOM(cmd.OutOrStdout())
			}
			runner := &VersionRunner{
				Stdout: cmd.OutOrStdout(),
			}
			return runner.Run(verbose, verify)
		},
	}
	// `--details` rather than `--verbose`: the root command
	// reserves `--verbose` (CountVar) for log-volume control. A
	// local BoolVar of the same name silently shadowed the global
	// here — passing `-vv` to the version command did nothing.
	cmd.Flags().BoolVar(&verbose, "details", false, "Include schema versions")
	cmd.Flags().BoolVar(&verify, "verify", false, "Print binary and policy library integrity hashes")
	cmd.Flags().BoolVar(&sbom, "sbom", false, "Output CycloneDX JSON Software Bill of Materials")
	cmd.Flags().BoolVar(&caps, "capabilities", false, "Print supported input types and version constraints as JSON")
	return cmd
}

// writeSBOM generates a CycloneDX 1.5 JSON SBOM from Go build info.
func writeSBOM(w io.Writer) error {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return errors.New("build info unavailable (binary built without module support)")
	}

	type sbomComponent struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Purl    string `json:"purl,omitempty"`
	}

	type sbomTool struct {
		Vendor  string `json:"vendor"`
		Name    string `json:"name"`
		Version string `json:"version"`
	}

	type sbomMetadata struct {
		Timestamp string     `json:"timestamp"`
		Tools     []sbomTool `json:"tools"`
		Component struct {
			Type    string `json:"type"`
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"component"`
	}

	type cyclonedx struct {
		BOMFormat   string          `json:"bomFormat"`
		SpecVersion string          `json:"specVersion"`
		Version     int             `json:"version"`
		Metadata    sbomMetadata    `json:"metadata"`
		Components  []sbomComponent `json:"components"`
	}

	components := make([]sbomComponent, 0, len(bi.Deps))
	for _, dep := range bi.Deps {
		components = append(components, sbomComponent{
			Type:    "library",
			Name:    dep.Path,
			Version: dep.Version,
			Purl:    "pkg:golang/" + dep.Path + "@" + dep.Version,
		})
	}

	doc := cyclonedx{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Metadata: sbomMetadata{
			// CycloneDX 1.5 § "metadata/timestamp" requires a
			// formatted timestamp. UTC + RFC 3339 matches the
			// spec's example shape; reproducible-build users
			// can post-process if a fixed value is required.
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: []sbomTool{{
				Vendor:  "sufield",
				Name:    "stave",
				Version: Version(),
			}},
		},
		Components: components,
	}
	doc.Metadata.Component.Type = "application"
	doc.Metadata.Component.Name = "stave"
	doc.Metadata.Component.Version = Version()

	if err := jsonutil.WriteIndented(w, doc); err != nil {
		return fmt.Errorf("write SBOM: %w", err)
	}
	return nil
}

// versionOutput represents the structured metadata for the binary.
type versionOutput struct {
	Version           string        `json:"version"`
	SchemaControl     kernel.Schema `json:"schema_control"`
	SchemaObservation kernel.Schema `json:"schema_observation"`
	SchemaOutput      kernel.Schema `json:"schema_output"`

	// Integrity fields (populated by --verify).
	BinaryHash     string   `json:"binary_hash,omitempty"`
	PolicyHash     string   `json:"policy_hash,omitempty"`
	IntegrityError string   `json:"integrity_error,omitempty"`
	ControlCount   int      `json:"control_count,omitempty"`
	GoVersion      string   `json:"go_version,omitempty"`
	Modules        []string `json:"modules,omitempty"`
}
