package observations

import (
	"errors"
	"strings"
	"testing"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
)

// Two different entries for one asset ID must fail the load: evaluation
// would see only one of them, so findings on the other could vanish.
func TestParseBundle_RejectsConflictingDuplicateAssetID(t *testing.T) {
	data := []byte(`{"schema_version":"obs.v0.1","snapshots":[{"captured_at":"2026-01-01T00:00:00Z","assets":[
		{"id":"b1","type":"aws_s3_bucket","vendor":"aws","properties":{"public":false}},
		{"id":"b1","type":"aws_s3_bucket","vendor":"aws","properties":{"public":true}}]}]}`)
	_, err := ParseBundle(data)
	if err == nil {
		t.Fatal("expected an error for a repeated asset ID")
	}
	if !errors.Is(err, appcontracts.ErrInvalidInput) || !strings.Contains(err.Error(), `"b1"`) {
		t.Fatalf("want an invalid-input error naming b1, got %v", err)
	}
}

func TestParseBundle_SameIDInDifferentSnapshotsIsFine(t *testing.T) {
	data := []byte(`{"schema_version":"obs.v0.1","snapshots":[
		{"captured_at":"2026-01-01T00:00:00Z","assets":[{"id":"b1","type":"aws_s3_bucket","vendor":"aws","properties":{}}]},
		{"captured_at":"2026-01-02T00:00:00Z","assets":[{"id":"b1","type":"aws_s3_bucket","vendor":"aws","properties":{}}]}]}`)
	if _, err := ParseBundle(data); err != nil {
		t.Fatalf("same ID across snapshots must load: %v", err)
	}
}

// An exact copy hides nothing, so messy collector output still loads.
func TestParseBundle_AcceptsExactDuplicateAsset(t *testing.T) {
	data := []byte(`{"schema_version":"obs.v0.1","snapshots":[{"captured_at":"2026-01-01T00:00:00Z","assets":[
		{"id":"b1","type":"aws_s3_bucket","vendor":"aws","properties":{"public":true}},
		{"id":"b1","type":"aws_s3_bucket","vendor":"aws","properties":{"public":true}}]}]}`)
	if _, err := ParseBundle(data); err != nil {
		t.Fatalf("an exact duplicate must load: %v", err)
	}
}

// A typo in a bundle entry is a schema error, as it is in a single file,
// not an asset that silently loads with no properties.
func TestParseBundle_SchemaChecksEntries(t *testing.T) {
	data := []byte(`{"schema_version":"obs.v0.1","snapshots":[{"captured_at":"2026-01-01T00:00:00Z","assets":[
		{"id":"b1","type":"aws_s3_bucket","vendor":"aws","propertes":{"public":true}}]}]}`)
	_, err := ParseBundle(data)
	if err == nil || !strings.Contains(err.Error(), "schema validation failed") {
		t.Fatalf("want a schema validation error for the misspelled key, got %v", err)
	}
}
