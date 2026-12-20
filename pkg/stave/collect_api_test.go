package stave_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

// The collector entry points behind stave-collect (contract show/list,
// vet). They are library API now; the stave binary no longer calls them.

const steampipeDir = "../../internal/contracts/steampipe"

func TestContractShowType_RendersS3Contract(t *testing.T) {
	out, err := stave.ContractShowType(context.Background(), "aws_s3_bucket", "", "", steampipeDir, "json")
	if err != nil {
		t.Fatalf("ContractShowType: %v", err)
	}
	if !json.Valid(out) || !strings.Contains(string(out), "aws_s3_bucket") {
		t.Fatalf("unexpected contract output: %.200s", out)
	}
	if _, err := stave.ContractShowType(context.Background(), "no_such_type", "", "", steampipeDir, "json"); !errors.Is(err, stave.ErrInvalidInput) {
		t.Errorf("unknown asset type: err = %v, want ErrInvalidInput", err)
	}
}

func TestContractList_IncludesS3(t *testing.T) {
	out, err := stave.ContractList(context.Background(), "", "", steampipeDir, "text")
	if err != nil {
		t.Fatalf("ContractList: %v", err)
	}
	if !strings.Contains(string(out), "aws_s3_bucket") {
		t.Errorf("list does not include aws_s3_bucket: %.300s", out)
	}
}

func TestVetMapping_ShippedS3MappingIsValid(t *testing.T) {
	file := filepath.Join(steampipeDir, "aws_s3_bucket.yaml")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	out, invalid, err := stave.VetMapping(context.Background(), file, raw, "", "", "json", false)
	if err != nil {
		t.Fatalf("VetMapping: %v", err)
	}
	if invalid {
		t.Errorf("shipped mapping reported INVALID: %.300s", out)
	}
	if _, _, err := stave.VetMapping(context.Background(), "bad.yaml", []byte("key: [unclosed"), "", "", "json", false); !errors.Is(err, stave.ErrInvalidInput) {
		t.Errorf("malformed YAML: err = %v, want ErrInvalidInput", err)
	}
}

func TestSanitizeStats_IsNoOp(t *testing.T) {
	if !(stave.SanitizeStats{}).IsNoOp() {
		t.Error("zero stats must be a no-op")
	}
	if (stave.SanitizeStats{AssetsTouched: 1}).IsNoOp() {
		t.Error("touched assets are not a no-op")
	}
}
