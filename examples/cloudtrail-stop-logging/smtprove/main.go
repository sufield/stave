// Command smtprove writes SMT-LIB queries about CloudTrail
// object-event coverage gaps; pipe them into a solver:
//
//	go run ./examples/cloudtrail-stop-logging/smtprove | z3 -in
//
// The CEL example at
// the parent main.go detects only `is_logging=false` or
// `is_multi_region_trail=false` — the headline-grabbing case
// of an attacker stopping the trail. This prover detects the
// quieter, more common failure mode: management events are
// logged, but object-level operations on sensitive buckets
// are not.
//
// MITRE ATT&CK T1562.008 — "Disable or Modify Cloud Logs"
// covers both. Most production environments fail at the data-
// event level, not at the trail level: object writes are
// high-volume, costly to log, and so disabled by default.
//
// # Modelling note
//
// Each query enumerates buckets by integer index and asks the
// solver whether a bucket satisfies the condition.
//
// Two queries:
//
//	queryDataEventGap(fix)
//	  Encodes: ∃ bucket b: is_sensitive(b) ∧ ¬covered(b),
//	  where covered means some trail's data_resources
//	  pattern matches b.arn.
//
//	queryWriteWithoutAudit(fix)
//	  Compounds Extension A's exposure with Extension B's gap.
//	  Encodes: ∃ b: write_admitted(developer, "s3:PutObject", b)
//	              ∧ is_sensitive(b)
//	              ∧ ¬covered(b).
//	  Without an IAM principal in the fixture, the prover
//	  reports "no principal — query NA" rather than guessing.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/sufield/stave/examples/lib/smtemit"
)

type bucketWitness struct {
	arn                string
	name               string
	environment        string
	dataClassification string
}

type trailWitness struct {
	name             string
	isLogging        bool
	dataResourceArns []string // S3 object-event coverage prefixes (ARN values from event_selectors)
}

type fixture struct {
	trails  []trailWitness
	buckets []bucketWitness
}

const (
	classConfidential = "confidential"
	classSensitive    = "sensitive"
	classPII          = "pii"
	classFinancial    = "financial"
)

var sensitiveClasses = map[string]struct{}{
	classConfidential: {},
	classSensitive:    {},
	classPII:          {},
	classFinancial:    {},
}

func isSensitive(b bucketWitness) bool {
	if _, ok := sensitiveClasses[strings.ToLower(b.dataClassification)]; ok {
		return true
	}
	return strings.EqualFold(b.environment, "production")
}

func main() {
	root, err := exampleRoot()
	if err != nil {
		log.Fatalf("locate example root: %v", err)
	}

	phase := "both"
	if len(os.Args) > 1 {
		phase = os.Args[1]
	}

	d := smtemit.New(os.Stdout)
	ok := true
	if phase == "data-events-before" || phase == "both" {
		ok = runProof(d, filepath.Join(root, "fixtures/data-events-before/observations"),
			"data-events-before (mgmt logging on, data events off)") && ok
	}
	if phase == "data-events-after" || phase == "both" {
		ok = runProof(d, filepath.Join(root, "fixtures/data-events-after/observations"),
			"data-events-after  (data events scoped to sensitive buckets)") && ok
	}
	if !ok || d.Err() != nil {
		os.Exit(1)
	}
}

func runProof(d *smtemit.Doc, snapshotsDir, label string) bool {
	fix, err := loadFixture(snapshotsDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] load: %v\n", label, err)
		return false
	}

	d.Echo("=== %s ===", label)
	d.Echo("  trails observed:  %d", len(fix.trails))
	for _, t := range fix.trails {
		d.Echo("    - %s   is_logging=%v   data_resource_patterns=%d",
			t.name, t.isLogging, len(t.dataResourceArns))
		for _, p := range t.dataResourceArns {
			d.Echo("        coverage: %s", p)
		}
	}
	d.Echo("  buckets observed: %d", len(fix.buckets))
	for _, b := range fix.buckets {
		d.Echo("    - %s   environment=%s   data_classification=%s   sensitive=%v",
			b.name, b.environment, b.dataClassification, isSensitive(b))
	}

	const bucket = "bucket"
	decls := []string{smtemit.IntDecl(bucket)}
	gap := smtemit.OneOf(bucket, gapBuckets(fix))

	d.Echo("")
	d.Echo("  --- S3 Data Event Logging Gap ---")
	d.Check("  verdict", "a sensitive bucket falls outside every trail's data_resources",
		"every sensitive bucket is covered by at least one trail's data_resources", decls, gap)
	d.Witnesses(bucket, decls, gap, bucketLabels(fix),
		"sensitive with no data-event coverage", "not")

	// Without an IAM principal in the fixture, the write-access
	// branch is unconstrained: a free Bool. The compound is sat
	// iff the gap is real and some principal admits writes; the
	// iam-overpermission-wildcard bybit-pattern prover discharges
	// the write_admitted side on a real fixture.
	const write = "write_admitted_by_some_principal"
	d.Echo("")
	d.Echo("  --- Compound: Write Access + No Audit Trail ---")
	d.Check("  verdict", "any principal with s3:PutObject on the gap bucket can modify objects without a CloudTrail data-event record",
		"no logging gap, so the compound cannot hold",
		append(decls, smtemit.BoolDecl(write)), gap, write)
	d.Echo("")
	return true
}

// gapBuckets lists the indices of sensitive buckets that no
// trail's data_resources covers.
func gapBuckets(fix fixture) []int {
	var hits []int
	for i, b := range fix.buckets {
		if isSensitive(b) && !bucketCovered(b.arn, fix.trails) {
			hits = append(hits, i)
		}
	}
	return hits
}

// bucketLabels names each bucket by its ARN, in index order.
func bucketLabels(fix fixture) []string {
	out := make([]string, len(fix.buckets))
	for i, b := range fix.buckets {
		out[i] = b.arn
	}
	return out
}

func bucketCovered(bucketArn string, trails []trailWitness) bool {
	for _, t := range trails {
		if !t.isLogging {
			continue
		}
		for _, pattern := range t.dataResourceArns {
			if dataResourceMatches(pattern, bucketArn) {
				return true
			}
		}
	}
	return false
}

// dataResourceMatches replicates AWS CloudTrail's S3 object
// data-resource matching: a pattern ending in `/` matches
// every object in that bucket; an exact ARN matches only
// itself.
func dataResourceMatches(pattern, bucketArn string) bool {
	if strings.HasSuffix(pattern, "/") {
		prefix := strings.TrimSuffix(pattern, "/")
		return prefix == bucketArn || strings.HasPrefix(bucketArn, prefix+"/")
	}
	return pattern == bucketArn
}

func loadFixture(snapshotsDir string) (fixture, error) {
	entries, err := os.ReadDir(snapshotsDir)
	if err != nil {
		return fixture{}, fmt.Errorf("read dir %s: %w", snapshotsDir, err)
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
			return fixture{}, err
		}
		var snap struct {
			Assets []struct {
				ID         string `json:"id"`
				Type       string `json:"type"`
				Properties struct {
					Trail struct {
						Name           string `json:"name"`
						IsLogging      bool   `json:"is_logging"`
						EventSelectors []struct {
							DataResources []struct {
								Type   string   `json:"type"`
								Values []string `json:"values"`
							} `json:"data_resources"`
						} `json:"event_selectors"`
					} `json:"trail"`
					Bucket struct {
						Name string            `json:"name"`
						Tags map[string]string `json:"tags"`
					} `json:"bucket"`
				} `json:"properties"`
			} `json:"assets"`
		}
		if err := json.Unmarshal(raw, &snap); err != nil {
			return fixture{}, fmt.Errorf("parse %s: %w", name, err)
		}

		fix := fixture{}
		for _, a := range snap.Assets {
			switch a.Type {
			case "aws_cloudtrail_trail":
				t := trailWitness{
					name:      a.Properties.Trail.Name,
					isLogging: a.Properties.Trail.IsLogging,
				}
				for _, sel := range a.Properties.Trail.EventSelectors {
					for _, dr := range sel.DataResources {
						if dr.Type != "AWS::S3::Object" {
							continue
						}
						t.dataResourceArns = append(t.dataResourceArns, dr.Values...)
					}
				}
				fix.trails = append(fix.trails, t)
			case "aws_s3_bucket":
				fix.buckets = append(fix.buckets, bucketWitness{
					arn:                a.ID,
					name:               a.Properties.Bucket.Name,
					environment:        a.Properties.Bucket.Tags["environment"],
					dataClassification: a.Properties.Bucket.Tags["data_classification"],
				})
			}
		}
		if len(fix.buckets) > 0 || len(fix.trails) > 0 {
			return fix, nil
		}
	}
	return fixture{}, fmt.Errorf("no trail or bucket assets found in %s", snapshotsDir)
}

func exampleRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("runtime.Caller(0) unavailable")
	}
	return filepath.Dir(filepath.Dir(file)), nil
}
