package derive

import (
	"testing"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/kernel"
)

func TestEnrichServiceLinkedRoles(t *testing.T) {
	const iam = "arn:aws:iam::111122223333:"
	identity := func(extra map[string]any) map[string]any {
		return map[string]any{"identity": map[string]any{"kind": "role", "role": extra}}
	}
	for _, c := range []struct {
		name, id, typ string
		props         map[string]any
		want          any // nil: the field isn't there
	}{
		{"the path of AWS", iam + "role/aws-service-role/support.amazonaws.com/AWSServiceRoleForSupport", "aws_iam_role", identity(nil), true},
		{"in China", "arn:aws-cn:iam::111122223333:role/aws-service-role/x.amazonaws.com/R", "aws_iam_role", identity(nil), true},
		{"without properties", iam + "role/aws-service-role/x.amazonaws.com/R", "aws_iam_role", nil, true},
		{"an own role", iam + "role/deploy", "aws_iam_role", identity(nil), nil},
		{"only the name looks like one", iam + "role/AWSServiceRoleForNothing", "aws_iam_role", identity(nil), nil},
		{"the path is further on", iam + "role/my/aws-service-role/x", "aws_iam_role", identity(nil), nil},
		{"a service role is an own role", iam + "role/service-role/x", "aws_iam_role", identity(nil), nil},
		{"an assumed role", "arn:aws:sts::111122223333:role/aws-service-role/x.amazonaws.com/R", "aws_iam_role", identity(nil), nil},
		{"another type", iam + "role/aws-service-role/x.amazonaws.com/R", "aws_iam_user", identity(nil), nil},
		{"the collector's answer stays", iam + "role/deploy", "aws_iam_role", identity(map[string]any{"is_service_linked": true}), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw := asset.Asset{ID: asset.ID(c.id), Type: kernel.NewAssetType(c.typ), Vendor: "aws", Properties: c.props}
			before := isServiceLinked(raw)
			got := Pipeline([]asset.Snapshot{snapshotOf(raw)})[0].Assets[0]
			if v := isServiceLinked(got); v != c.want {
				t.Errorf("is_service_linked is %v, want %v", v, c.want)
			}
			if isServiceLinked(raw) != before {
				t.Error("the raw snapshot changed")
			}
		})
	}
}

func isServiceLinked(a asset.Asset) any {
	identity, _ := a.Properties["identity"].(map[string]any)
	role, _ := identity["role"].(map[string]any)
	return role["is_service_linked"]
}
