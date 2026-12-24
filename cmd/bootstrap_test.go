package cmd

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/sufield/stave/cmd/cmdutil"
)

func TestBootstrapPipeline_OrderAndCount(t *testing.T) {
	app := &App{}
	phases := app.bootstrapPipeline()
	if len(phases) != 5 {
		t.Fatalf("expected 5 phases, got %d", len(phases))
	}
	expected := []string{"context", "config", "validate", "logging", "enrich"}
	for i, p := range phases {
		if p.Name != expected[i] {
			t.Errorf("phase %d: got %q, want %q", i, p.Name, expected[i])
		}
	}
}

func TestHasAnnotation_InheritsFromParent(t *testing.T) {
	parent := &cobra.Command{
		Use:         "parent",
		Annotations: map[string]string{cmdutil.AnnotationSanitizeAware: "true"},
	}
	child := &cobra.Command{Use: "child"}
	parent.AddCommand(child)
	if !hasAnnotation(child, cmdutil.AnnotationSanitizeAware) {
		t.Fatal("child should inherit parent annotation")
	}
}

func TestHasAnnotation_NotSet(t *testing.T) {
	cmd := &cobra.Command{Use: "apply"}
	if hasAnnotation(cmd, cmdutil.AnnotationSanitizeAware) {
		t.Fatal("unannotated command should return false")
	}
}
