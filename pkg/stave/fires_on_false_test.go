package stave_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

// These controls once fired on false too, because they also tested that the
// field is present.
func TestControlsFireOnlyOnTrue(t *testing.T) {
	const (
		stale     = "lifecycle/staging/CTL.LIFECYCLE.STAGING.STALE.001"
		replica   = "rds/monitoring/CTL.RDS.ALARM.REPLICATION.001"
		analytics = "azure/loganalytics/CTL.AZURE.LOGANALYTICS.ACCESS.001"
	)
	for _, tc := range []struct{ name, control, assetType, properties, value string }{
		{"unused API", stale, "aws_apigateway_rest_api", `{"api":{"tags":{"environment":"staging"},"lifecycle":{%s}}}`, `"appears_unused":%v,"last_deployment_days":1`},
		{"dormant distribution", stale, "aws_cloudfront_distribution", `{"cdn":{"tags":{"environment":"staging"},"cloudfront":{%s}}}`, `"is_dormant":%v,"last_request_days":1`},
		{"unused bucket", stale, "aws_s3_bucket", `{"storage":{"tags":{"environment":"staging"},"lifecycle":{%s}}}`, `"appears_unused":%v,"last_request_days":1`},
		{"dormant function", stale, "aws_lambda_function", `{"compute":{"tags":{"environment":"staging"},"lifecycle":{%s}}}`, `"is_dormant":%v,"last_invocation_days":1`},
		{"read replicas", replica, "aws_rds_instance", `{"database":{"kind":"rds_instance","monitoring":{"alarm_replication_configured":false%s}}}`, `,"has_read_replicas":%[1]v,"is_read_replica":%[1]v`},
		{"internet access", analytics, "azure_resource", `{"azure":{"monitoring":{"kind":"log_analytics","loganalytics":{%s}}}}`, `"internet_ingestion_enabled":%[1]v,"internet_query_enabled":%[1]v`},
	} {
		for _, want := range []struct{ value, result string }{{"true", "finding"}, {"false", "pass"}, {"", "undecided"}} {
			t.Run(tc.name+"/"+want.value, func(t *testing.T) {
				value := ""
				if want.value != "" {
					value = fmt.Sprintf(tc.value, want.value)
				}
				dir := t.TempDir()
				controls, obs := filepath.Join(dir, "controls"), filepath.Join(dir, "obs")
				if err := os.CopyFS(controls, os.DirFS(filepath.Join("../../internal/controls", filepath.Dir(tc.control)))); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(obs, 0o755); err != nil {
					t.Fatal(err)
				}
				text := `{"schema_version":"obs.v0.1","captured_at":"2026-01-01T00:00:00Z","source":"deployed","assets":[{"id":"x","type":"` + tc.assetType + `","vendor":"` + strings.Split(tc.assetType, "_")[0] + `","properties":` + fmt.Sprintf(tc.properties, value) + `}]}`
				if err := os.WriteFile(filepath.Join(obs, "a.json"), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
				a, err := stave.Apply(t.Context(), stave.Config{SnapshotsDir: obs, ControlsDir: controls, SkipChains: true, EvalTime: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)})
				if err != nil {
					t.Fatal(err)
				}
				id, got := stave.ControlID(filepath.Base(tc.control)), "pass"
				for i := range a.Findings {
					if a.Findings[i].ControlID == id {
						got = "finding"
					}
				}
				for i := range a.Indeterminate {
					if a.Indeterminate[i].ControlID == id {
						got = "undecided"
					}
				}
				if got != want.result {
					t.Errorf("%s: %s, want %s", id, got, want.result)
				}
			})
		}
	}
}
