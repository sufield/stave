package text

import (
	"bytes"
	"testing"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
)

func TestWriteUnevaluated(t *testing.T) {
	w := &FindingWriter{Verbose: true, Controls: []policy.ControlDefinition{
		{ApplicableAssetTypes: []kernel.AssetType{"aws_s3_bucket"}},
	}}
	var buf bytes.Buffer
	w.writeUnevaluated(&drawer{w: &buf}, []evaluation.UnevaluatedAsset{
		{AssetID: "z", AssetType: "aws_s3_bucket"},
		{AssetID: "q", AssetType: "acme_thing"},
		{AssetID: "a", AssetType: "aws_s3_bucket"},
	})
	want := `
Not evaluated: 3 assets — safety not proven
--------------------------------------------------
  acme_thing (1 asset): no control applies to this type
    q
  aws_s3_bucket (2 assets): its controls read none of the fields it has
    a
    z
`
	if buf.String() != want {
		t.Errorf("got:%s\nwant:%s", buf.String(), want)
	}
	buf.Reset()
	if w.writeUnevaluated(&drawer{w: &buf}, nil); buf.Len() != 0 {
		t.Errorf("no unevaluated assets must print nothing, got %q", buf.String())
	}
}
