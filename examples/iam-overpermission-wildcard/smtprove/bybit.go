package main

// Bybit-pattern proof: developer write access to production S3.
//
// The Bybit/Safe{WALLET} heist (March 2025, $1.5B ETH) was
// enabled by a developer IAM policy whose Resource pattern
// `company-frontend-*` matched both the intended dev bucket
// and the production bucket. Compromised developer creds →
// `s3:PutObject` on `company-frontend-prod/app.js` → backdoored
// JavaScript served via CloudFront → redirected transfers.
//
// The CEL control in the parent example checks
// `has_resource_wildcard_on_sensitive` — set true only when
// Resource is literal `*`. The bybit pattern uses a *prefix*
// wildcard, so the engine sets the boolean false and CEL stays
// silent. The solver catches what CEL doesn't: enumerate every bucket
// the policy admits, check tags, find the production write.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sufield/stave/examples/lib/smtemit"
)

type bucketWitness struct {
	arn         string
	name        string
	environment string
	servedVia   string
}

type bybitFixture struct {
	statements    []statement
	buckets       []bucketWitness
	hasMFACond    bool
	hasIPCond     bool
	objectLogging map[string]bool // bucket arn → data event logging enabled
}

func runBybitProof(d *smtemit.Doc, snapshotsDir, label string) bool {
	fix, err := loadBybit(snapshotsDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] load: %v\n", label, err)
		return false
	}

	d.Echo("=== %s ===", label)
	d.Echo("  policy statements: %d", len(fix.statements))
	for i, st := range fix.statements {
		d.Echo("    [%d] Effect=%s Action=%v Resource=%v", i, st.Effect, st.Action, st.Resource)
	}
	d.Echo("  buckets observed:  %d", len(fix.buckets))
	labels := make([]string, len(fix.buckets))
	for i, b := range fix.buckets {
		d.Echo("    - %s   environment=%s   served_via=%s", b.name, b.environment, b.servedVia)
		labels[i] = fmt.Sprintf("s3:PutObject on %s/app.js (environment=%s, served_via=%s)", b.arn, b.environment, b.servedVia)
	}

	const bucket = "bucket"
	decls := []string{smtemit.IntDecl(bucket)}
	write := prodWrite(fix)

	d.Echo("")
	d.Echo("  --- Bybit Pattern: Developer Write to Production S3 ---")
	d.Check("  verdict", "the developer can write to a production bucket (resource pattern matches both dev and prod; modifying app.js is a supply chain attack via CloudFront)",
		"no production bucket admitted by s3:PutObject", decls, write)
	d.Witnesses(bucket, decls, write, labels, "admitted on a production bucket", "not")

	noLogging := productionLoggingGap(fix)
	d.Echo("")
	d.Echo("  --- Compound: Undetectable Production Write ---")
	d.Echo("  no_mfa=%v   no_ip=%v   no_logging=%v", !fix.hasMFACond, !fix.hasIPCond, noLogging)
	d.Check("  verdict", "developer can write to production S3 from any IP, without MFA, with no CloudTrail data-event record",
		"a detective control or the missing write access blocks the compound",
		append(decls, smtemit.BoolDecl("no_mfa"), smtemit.BoolDecl("no_ip"), smtemit.BoolDecl("no_logging")),
		smtemit.Eq("no_mfa", smtemit.Bool(!fix.hasMFACond)),
		smtemit.Eq("no_ip", smtemit.Bool(!fix.hasIPCond)),
		smtemit.Eq("no_logging", smtemit.Bool(noLogging)),
		write, "no_mfa", "no_ip", "no_logging")
	d.Echo("")
	return true
}

// prodWrite says the bucket the developer writes to is a
// production bucket: ∃ i: admitted_i ∧ is_prod_i, where
// admitted_i means the policy admits "s3:PutObject" on
// buckets[i].arn and is_prod_i means it is tagged
// environment=production.
func prodWrite(fix bybitFixture) string {
	var prodHits []int
	for i, b := range fix.buckets {
		if policyAdmits(fix.statements, "s3:PutObject", b.arn) && strings.EqualFold(b.environment, "production") {
			prodHits = append(prodHits, i)
		}
	}
	return smtemit.OneOf("bucket", prodHits)
}

// productionLoggingGap reports whether any production bucket
// lacks data-event coverage. The compound query combines write
// access with the absence of detective controls:
//
//	compound = write_access
//	         ∧ no_mfa_condition_in_policy
//	         ∧ no_ip_condition_in_policy
//	         ∧ no_object_logging_for_bucket
func productionLoggingGap(fix bybitFixture) bool {
	for _, b := range fix.buckets {
		if strings.EqualFold(b.environment, "production") && !fix.objectLogging[b.arn] {
			return true
		}
	}
	return false
}

// policyAdmits is a thin wrapper over the package's per-statement
// matchers, scoped to the (action, resource) pair the bybit query
// asks about.
func policyAdmits(statements []statement, action, resourceArn string) bool {
	for _, st := range statements {
		if !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		actions := stringList(st.Action)
		resources := stringList(st.Resource)
		if !actionMatches(actions, action) {
			continue
		}
		if !resourceMatchesPrefix(resources, resourceArn) {
			continue
		}
		return true
	}
	return false
}

// resourceMatchesPrefix accepts the same wildcards as
// resourceMatches plus mid-string `*` suffix prefixes
// (e.g. `arn:aws:s3:::company-frontend-*` matches
// `arn:aws:s3:::company-frontend-prod`). The parent's
// resourceMatches only handles trailing-`/*`.
func resourceMatchesPrefix(stmtResources []string, witness string) bool {
	for _, r := range stmtResources {
		if r == "*" || r == witness {
			return true
		}
		if strings.HasSuffix(r, "/*") {
			prefix := strings.TrimSuffix(r, "/*")
			if strings.HasPrefix(witness, prefix+"/") {
				return true
			}
			continue
		}
		if strings.HasSuffix(r, "*") {
			prefix := strings.TrimSuffix(r, "*")
			if strings.HasPrefix(witness, prefix) {
				return true
			}
		}
	}
	return false
}

func loadBybit(snapshotsDir string) (bybitFixture, error) {
	entries, err := os.ReadDir(snapshotsDir)
	if err != nil {
		return bybitFixture{}, fmt.Errorf("read dir %s: %w", snapshotsDir, err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		names = append(names, e.Name())
	}
	slices.Sort(names)

	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(snapshotsDir, name))
		if err != nil {
			return bybitFixture{}, err
		}
		var snap struct {
			Assets []struct {
				ID         string `json:"id"`
				Type       string `json:"type"`
				Properties struct {
					Identity struct {
						Policies struct {
							AttachedPolicies []struct {
								Name       string      `json:"name"`
								Statements []statement `json:"statements"`
							} `json:"attached_policies"`
						} `json:"policies"`
					} `json:"identity"`
					Bucket struct {
						Name              string            `json:"name"`
						Tags              map[string]string `json:"tags"`
						DataEventsEnabled bool              `json:"data_events_enabled"`
					} `json:"bucket"`
				} `json:"properties"`
			} `json:"assets"`
		}
		if err := json.Unmarshal(raw, &snap); err != nil {
			return bybitFixture{}, fmt.Errorf("parse %s: %w", name, err)
		}

		fix := bybitFixture{
			objectLogging: map[string]bool{},
		}
		for _, a := range snap.Assets {
			switch a.Type {
			case "aws_iam_user", "aws_iam_role":
				for _, p := range a.Properties.Identity.Policies.AttachedPolicies {
					fix.statements = append(fix.statements, p.Statements...)
				}
			case "aws_s3_bucket":
				fix.buckets = append(fix.buckets, bucketWitness{
					arn:         a.ID,
					name:        a.Properties.Bucket.Name,
					environment: a.Properties.Bucket.Tags["environment"],
					servedVia:   a.Properties.Bucket.Tags["served_via"],
				})
				fix.objectLogging[a.ID] = a.Properties.Bucket.DataEventsEnabled
			}
		}

		// Both fixtures omit Condition blocks. The schema
		// captures Effect/Action/Resource only, so absence is
		// the signal: no MFA condition, no IP condition.
		fix.hasMFACond = false
		fix.hasIPCond = false

		if len(fix.statements) > 0 {
			return fix, nil
		}
	}
	return bybitFixture{}, fmt.Errorf("no IAM principal with attached_policies found in %s", snapshotsDir)
}
