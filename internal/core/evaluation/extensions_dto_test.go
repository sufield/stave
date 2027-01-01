package evaluation

import (
	"testing"

	"github.com/sufield/stave/internal/core/kernel"
)

func TestToExtensions_EmptySource(t *testing.T) {
	m := Metadata{}
	if got := m.ToExtensions(); got != nil {
		t.Fatalf("expected nil for empty source, got %+v", got)
	}
}

func TestToExtensions_DirSource(t *testing.T) {
	m := Metadata{
		ControlSource: ControlSourceInfo{
			Source: ControlSourceDir,
		},
		ResolvedPaths: ResolvedPaths{
			Controls:     "/ctl",
			Observations: "/obs",
		},
	}
	ext := m.ToExtensions()
	if ext == nil {
		t.Fatal("expected non-nil extensions")
	}
	if ext.SelectedSource != "dir" {
		t.Fatalf("SelectedSource = %q, want %q", ext.SelectedSource, "dir")
	}
	if ext.ResolvedPaths["controls"] != "/ctl" {
		t.Fatalf("ResolvedPaths[controls] = %q, want %q", ext.ResolvedPaths["controls"], "/ctl")
	}
	if ext.ResolvedPaths["observations"] != "/obs" {
		t.Fatalf("ResolvedPaths[observations] = %q, want %q", ext.ResolvedPaths["observations"], "/obs")
	}
}

func TestToExtensions_PacksSourceRegistryFields(t *testing.T) {
	m := Metadata{
		ControlSource: ControlSourceInfo{
			Source:             ControlSourcePacks,
			ResolvedControlIDs: []kernel.ControlID{"CTL.001", "CTL.002"},
			RegistryVersion:    "v1.0",
			RegistryHash:       "abc123",
		},
		ResolvedPaths: ResolvedPaths{
			Controls:     "/ctl",
			Observations: "/obs",
		},
	}
	ext := m.ToExtensions()
	if ext == nil {
		t.Fatal("expected non-nil extensions")
	}
	if len(ext.ResolvedControlIDs) != 2 {
		t.Fatalf("ResolvedControlIDs = %v, want 2 items", ext.ResolvedControlIDs)
	}
	if ext.PackRegistryVersion != "v1.0" {
		t.Fatalf("PackRegistryVersion = %q, want %q", ext.PackRegistryVersion, "v1.0")
	}
	if ext.PackRegistryHash != "abc123" {
		t.Fatalf("PackRegistryHash = %q, want %q", ext.PackRegistryHash, "abc123")
	}
}
