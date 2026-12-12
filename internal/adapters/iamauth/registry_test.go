package iamauth

import (
	"os"
	"slices"
	"testing"
)

func TestMain(m *testing.M) {
	if err := os.Setenv("IAMAUTH_DATA", "testdata"); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

func TestLoad(t *testing.T) {
	ref, err := Load("s3")
	if err != nil {
		t.Fatalf("Load(s3): %v", err)
	}
	if ref == nil {
		t.Fatal("expected s3 to be available")
	}
	if ref.Name != "s3" {
		t.Errorf("Name = %q, want s3", ref.Name)
	}
	if len(ref.Actions) < 50 {
		t.Errorf("expected 50+ S3 actions, got %d", len(ref.Actions))
	}
	if len(ref.ConditionKeys) < 10 {
		t.Errorf("expected 10+ S3 condition keys, got %d", len(ref.ConditionKeys))
	}
	if len(ref.Resources) < 5 {
		t.Errorf("expected 5+ S3 resource types, got %d", len(ref.Resources))
	}
}

func TestLoadUnknown(t *testing.T) {
	ref, err := Load("nonexistent-service-xyz-9999")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ref != nil {
		t.Error("expected nil for unknown service")
	}
}

func TestActionRegistry(t *testing.T) {
	ref, err := Load("s3")
	if err != nil {
		t.Fatalf("Load(s3): %v", err)
	}

	ar := NewActionRegistry(ref)


	all := ar.All()
	if len(all) < 50 {
		t.Errorf("expected 50+ actions in All(), got %d", len(all))
	}
}

func TestConditionKeyRegistry(t *testing.T) {
	ref, err := Load("s3")
	if err != nil {
		t.Fatalf("Load(s3): %v", err)
	}

	ckr := NewConditionKeyRegistry(ref)
	if !slices.Contains(ckr.All(), "s3:prefix") {
		t.Error("expected s3:prefix among condition keys")
	}
}

func TestResourceTypeRegistry(t *testing.T) {
	ref, err := Load("s3")
	if err != nil {
		t.Fatalf("Load(s3): %v", err)
	}

	rtr := NewResourceTypeRegistry(ref)

	arns := rtr.ARNFormats("bucket")
	if len(arns) == 0 {
		t.Error("expected ARN formats for bucket")
	}

	all := rtr.All()
	if len(all) < 5 {
		t.Errorf("expected 5+ resource types, got %d", len(all))
	}
}

func TestAccessLevel(t *testing.T) {
	tests := []struct {
		props ActionProperties
		want  string
	}{
		{ActionProperties{IsPermissionManagement: true}, "Permissions management"},
		{ActionProperties{IsWrite: true}, "Write"},
		{ActionProperties{IsList: true}, "List"},
		{ActionProperties{IsTaggingOnly: true}, "Tagging"},
		{ActionProperties{}, "Read"},
	}

	for _, tt := range tests {
		if got := tt.props.AccessLevel(); got != tt.want {
			t.Errorf("AccessLevel() = %q, want %q", got, tt.want)
		}
	}
}
