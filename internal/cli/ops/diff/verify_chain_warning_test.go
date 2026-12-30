package diff

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/adapters/controls/controlset"
	"github.com/sufield/stave/internal/tools/casecontrols"
)

// The built-in chains must not be reported as naming non-existent controls
// when a built-in control was excluded or the built-in catalog was not loaded.
func TestVerifyRemediation_BuiltinControlIsNotOrphaned(t *testing.T) {
	const fixture = "../../../../testdata/e2e/e2e-forge-iam-policy-ghostref-pass"
	for name, spec := range map[string]controlset.Spec{
		"excluded":   controlset.New(nil, []string{"CTL.EC2.IMDSV2.001"}),
		"not loaded": controlset.Dir(casecontrols.Dir(t, "../../../..", "e2e-forge-iam-policy-ghostref-pass")),
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
			defer slog.SetDefault(prev)

			_, _, err := VerifyRemediation(context.Background(), VerifyConfig{
				BeforeDir: fixture + "/observations",
				AfterDir:  fixture + "/observations",
				Controls:  spec,
				MaxUnsafe: "168h",
				EvalTime:  "2026-01-11T00:00:00Z",
			})
			if err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(buf.String(), "will never fire for this ID"); n != 0 {
				t.Errorf("%d warnings, want 0", n)
			}
		})
	}
}
