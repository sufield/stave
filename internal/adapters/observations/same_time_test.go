package observations

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
)

const (
	t1 = "2026-01-01T00:00:00Z"
	t2 = "2026-01-02T00:00:00Z"
)

// obsFile is a snapshot file with one bucket and one role.
func obsFile(at, bucketProps, roleProps string) string {
	return `{"schema_version":"obs.v0.1","captured_at":"` + at + `","source":"deployed",
		"assets":[{"id":"b1","type":"aws_s3_bucket","vendor":"aws","properties":` + bucketProps + `}],
		"identities":[{"id":"r1","type":"aws_iam_role","vendor":"aws","properties":` + roleProps + `}]}`
}

func loadFiles(t *testing.T, files map[string]string) ([]asset.Snapshot, error) {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := NewObservationLoader().LoadSnapshots(t.Context(), dir)
	return res.Snapshots, err
}

// Two files captured at the same time that disagree about an asset or an
// identity must fail the load: the file name would decide which one counts.
func TestLoadSnapshots_SameTimeConflict(t *testing.T) {
	const role = `{"tags":{"team":"a"}}`
	public := obsFile(t1, `{"storage":{"public":true,"name":"b1"}}`, role)
	private := obsFile(t1, `{"storage":{"public":false,"name":"b1"}}`, role)
	bundle := func(entries ...string) string {
		return `{"schema_version":"obs.v0.1","snapshots":[` + strings.Join(entries, ",") + `]}`
	}
	sameInstant := strings.Replace(private, t1, "2026-01-01T02:00:00+02:00", 1)
	for name, tc := range map[string]struct {
		files map[string]string
		want  []string // parts of the error; none: it loads
	}{
		"asset":               {map[string]string{"team-a.json": public, "team-b.json": private}, []string{"team-a.json", "team-b.json", `asset "b1"`, "storage.public"}},
		"another time zone":   {map[string]string{"team-a.json": public, "team-b.json": sameInstant}, []string{`asset "b1"`}},
		"identity":            {map[string]string{"a.json": public, "b.json": strings.Replace(public, `"team":"a"`, `"team":"b"`, 1)}, []string{"a.json", "b.json", `identity "r1"`, "tags.team"}},
		"inside a bundle":     {map[string]string{"all.json": bundle(public, private)}, []string{"all.json", "snapshots[0]", "snapshots[1]", `asset "b1"`}},
		"bundle against file": {map[string]string{"all.json": bundle(public), "b.json": private}, []string{"all.json", "b.json", `asset "b1"`}},
		"identical copies":    {map[string]string{"a.json": public, "b.json": public}, nil},
		"different times":     {map[string]string{"a.json": public, "b.json": strings.Replace(private, t1, t2, 1)}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadFiles(t, tc.files)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("must load: %v", err)
				}
				return
			}
			if !errors.Is(err, appcontracts.ErrInvalidInput) {
				t.Fatalf("want an invalid-input error, got %v", err)
			}
			for _, part := range tc.want {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("error does not name %s: %v", part, err)
				}
			}
			if strings.Contains(err.Error(), "storage.name") {
				t.Errorf("error names a field that is the same: %v", err)
			}
		})
	}
}

// The order of the snapshots comes from what is in the files, not their names.
func TestLoadSnapshots_FileNamesDoNotMatter(t *testing.T) {
	early := obsFile(t1, `{"n":1}`, `{}`)
	late := obsFile(t2, `{"n":2}`, `{}`)
	alsoLate := strings.NewReplacer("b1", "b2", "r1", "r2").Replace(late)
	var want string
	for _, names := range [][3]string{{"1.json", "2.json", "3.json"}, {"3.json", "1.json", "2.json"}, {"2.json", "3.json", "1.json"}} {
		snaps, err := loadFiles(t, map[string]string{names[0]: early, names[1]: late, names[2]: alsoLate})
		if err != nil {
			t.Fatal(err)
		}
		got, err := json.Marshal(snaps)
		if err != nil {
			t.Fatal(err)
		}
		if want == "" {
			want = string(got)
		}
		if string(got) != want {
			t.Errorf("files named %v load as\n%s\nwant\n%s", names, got, want)
		}
	}
}
