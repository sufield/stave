package stave

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/util/jsonutil"
)

// CatalogInspectOptions parameterizes [RenderCatalogInspect].
// Used by: stave-author.
type CatalogInspectOptions struct {
	ControlID   ControlID
	ControlsDir string
	ChainsDir   string
	Format      string // "json" or "text"/""
}

// ControlDetail is the public metadata shape for a single control,
// returned by the inspect subcommand. Exported for JSON serialization.
type ControlDetail struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name"`
	Description          string            `json:"description"`
	Severity             string            `json:"severity"`
	Domain               string            `json:"domain"`
	Scope                string            `json:"scope,omitempty"`
	Type                 string            `json:"type"`
	Classification       string            `json:"classification"`
	CorpusReference      string            `json:"corpus_reference,omitempty"`
	ApplicableAssetTypes []string          `json:"applicable_asset_types,omitempty"`
	Compliance           map[string]string `json:"compliance,omitempty"`
	ObservationFields    []string          `json:"observation_fields,omitempty"`
	Taxonomy             []string          `json:"taxonomy,omitempty"`
	Chains               []string          `json:"chains,omitempty"`
	Remediation          *remediationView  `json:"remediation,omitempty"`
}

type remediationView struct {
	Description string `json:"description"`
	Action      string `json:"action"`
}

// HasApplicableAssetTypes reports whether any asset types apply to this control.
func (d ControlDetail) HasApplicableAssetTypes() bool {
	return len(d.ApplicableAssetTypes) > 0
}

// HasCompliance reports whether any compliance framework citations are present.
func (d ControlDetail) HasCompliance() bool {
	return len(d.Compliance) > 0
}

// HasObservationFields reports whether required observation fields are listed.
func (d ControlDetail) HasObservationFields() bool {
	return len(d.ObservationFields) > 0
}

// HasTaxonomy reports whether taxonomy tags are attached.
func (d ControlDetail) HasTaxonomy() bool {
	return len(d.Taxonomy) > 0
}

// HasChains reports whether the control participates in any attack chains.
func (d ControlDetail) HasChains() bool {
	return len(d.Chains) > 0
}

// HasRemediation reports whether a remediation action is defined.
func (d ControlDetail) HasRemediation() bool {
	return d.Remediation != nil
}

// HasAction reports whether the remediation view defines a concrete action.
func (r *remediationView) HasAction() bool {
	return r != nil && r.Action != ""
}

// RenderCatalogInspect loads the catalog, finds the control matching
// opts.ControlID, and renders its full metadata. Returns
// [ErrInvalidInput] when the ID is not found.
// Used by: stave-author.
func RenderCatalogInspect(ctx context.Context, opts CatalogInspectOptions) ([]byte, error) {
	if opts.ControlID == "" {
		return nil, fmt.Errorf("control ID is required: %w", ErrInvalidInput)
	}

	controls, err := loadControlsFromDir(ctx, opts.ControlsDir)
	if err != nil {
		return nil, err
	}

	var found *policy.ControlDefinition
	for i := range controls {
		if strings.EqualFold(string(controls[i].ID), string(opts.ControlID)) {
			found = &controls[i]
			break
		}
	}
	if found == nil {
		return nil, fmt.Errorf("control %q not found in catalog: %w", opts.ControlID, ErrInvalidInput)
	}

	chains, err := loadChainsOptional(opts.ChainsDir)
	if err != nil {
		return nil, err
	}
	memberChains := chainsReferencing(chains, found.ID)

	detail := controlDetailFrom(found, memberChains)

	var buf bytes.Buffer
	if opts.Format == "json" {
		if err := jsonutil.WriteIndented(&buf, detail); err != nil {
			return nil, fmt.Errorf("render control detail: %w", err)
		}
	} else {
		renderControlDetailText(&buf, detail)
	}
	return buf.Bytes(), nil
}

func controlDetailFrom(c *policy.ControlDefinition, chainIDs []string) ControlDetail {
	assets := make([]string, 0, len(c.ApplicableAssetTypes))
	for _, at := range c.ApplicableAssetTypes {
		assets = append(assets, string(at))
	}

	var compliance map[string]string
	if c.HasComplianceCitations() {
		compliance = make(map[string]string, len(c.Compliance))
		for k, v := range c.Compliance {
			compliance[string(k)] = string(v)
		}
	}

	var rem *remediationView
	if c.Remediation != nil {
		rem = &remediationView{
			Description: strings.TrimSpace(c.Remediation.Description),
			Action:      strings.TrimSpace(c.Remediation.Action),
		}
	}

	return ControlDetail{
		ID:                   string(c.ID),
		Name:                 c.Name,
		Description:          strings.Join(strings.Fields(c.Description), " "),
		Severity:             strings.ToUpper(c.Severity.String()),
		Domain:               string(c.Domain),
		Scope:                c.Scope,
		Type:                 c.Type.String(),
		Classification:       string(c.Classification),
		CorpusReference:      c.CorpusReference,
		ApplicableAssetTypes: assets,
		Compliance:           compliance,
		ObservationFields:    c.ObservationFields,
		Taxonomy:             categoryIDsToStrings(c.Taxonomy),
		Chains:               chainIDs,
		Remediation:          rem,
	}
}

func chainsReferencing(chains []policy.ChainDefinition, id kernel.ControlID) []string {
	var out []string
	for i := range chains {
		if slices.Contains(chains[i].ControlIDs, id) {
			out = append(out, string(chains[i].ID))
		}
	}
	slices.Sort(out)
	return out
}

func renderControlDetailText(buf *bytes.Buffer, d ControlDetail) {
	fmt.Fprintf(buf, "%s\n", d.ID)
	fmt.Fprintf(buf, "%s\n\n", strings.Repeat("=", len(d.ID)))

	fmt.Fprintf(buf, "  Name:            %s\n", d.Name)
	fmt.Fprintf(buf, "  Severity:        %s\n", d.Severity)
	fmt.Fprintf(buf, "  Domain:          %s\n", d.Domain)
	if d.Scope != "" {
		fmt.Fprintf(buf, "  Scope:           %s\n", d.Scope)
	}
	fmt.Fprintf(buf, "  Type:            %s\n", d.Type)
	fmt.Fprintf(buf, "  Classification:  %s\n", d.Classification)
	if d.CorpusReference != "" {
		fmt.Fprintf(buf, "  Corpus:          %s\n", d.CorpusReference)
	}

	writeDetailList(buf, "Applicable Asset Types", d.HasApplicableAssetTypes(), d.ApplicableAssetTypes)
	writeDetailCompliance(buf, d)
	writeDetailList(buf, "Observation Fields", d.HasObservationFields(), d.ObservationFields)
	writeDetailList(buf, "Taxonomy", d.HasTaxonomy(), d.Taxonomy)
	writeDetailList(buf, "Chains", d.HasChains(), d.Chains)
	writeDetailRemediation(buf, d)

	fmt.Fprintf(buf, "\nDescription:\n  %s\n", d.Description)
}

func writeDetailList(buf *bytes.Buffer, heading string, has bool, items []string) {
	if !has {
		return
	}
	fmt.Fprintf(buf, "\n%s:\n", heading)
	for _, item := range items {
		fmt.Fprintf(buf, "  %s\n", item)
	}
}

func writeDetailCompliance(buf *bytes.Buffer, d ControlDetail) {
	if !d.HasCompliance() {
		return
	}
	fmt.Fprintf(buf, "\nCompliance:\n")
	keys := make([]string, 0, len(d.Compliance))
	for k := range d.Compliance {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		fmt.Fprintf(buf, "  %-20s %s\n", k+":", d.Compliance[k])
	}
}

func writeDetailRemediation(buf *bytes.Buffer, d ControlDetail) {
	if !d.HasRemediation() {
		return
	}
	fmt.Fprintf(buf, "\nRemediation:\n")
	fmt.Fprintf(buf, "  %s\n", d.Remediation.Description)
	if d.Remediation.HasAction() {
		fmt.Fprintf(buf, "\n  Action: %s\n", d.Remediation.Action)
	}
}

func categoryIDsToStrings(ids []kernel.CategoryID) []string {
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = string(id)
	}
	return out
}
