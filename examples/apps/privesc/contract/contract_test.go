package contract

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/mattn/go-sqlite3"

	"github.com/sufield/transform"
	"github.com/sufield/transform/iam"
)

const fixture = "../demo/testdata/labs/privesc4.db"

func violations(t *testing.T, err error) (string, string, []transform.Violation) {
	t.Helper()
	ce, ok := err.(*transform.ContractError)
	if !ok {
		t.Fatalf("want *ContractError, got %T %v", err, err)
	}
	return ce.Side, ce.Contract, ce.Violations
}

func hasPointer(v []transform.Violation, ptr string) bool {
	for _, x := range v {
		if x.Pointer == ptr {
			return true
		}
	}
	return false
}

func TestCaptureConfig(t *testing.T) {
	ok := `{"endpoint":"https://127.0.0.1:9297","credentials_file":"/c","ca_bundle":"/ca.pem","extension":"/x.so"}`
	if err := Check("capture", "input", "CaptureConfig", []byte(ok)); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"real AWS endpoint": `{"endpoint":"https://iam.amazonaws.com","credentials_file":"/c","ca_bundle":"/ca.pem","extension":"/x.so"}`,
		"keys in config":    `{"endpoint":"https://127.0.0.1:9297","credentials_file":"/c","ca_bundle":"/ca.pem","extension":"/x.so","secret_key":"s"}`,
		"no CA bundle":      `{"endpoint":"https://127.0.0.1:9297","credentials_file":"/c","extension":"/x.so"}`,
	} {
		if err := Check("capture", "input", "CaptureConfig", []byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The saved snapshot is valid CapturedIAM, and its transform a valid
// IamSnapshot that passes the checks a schema cannot express.
func TestTransformOnSavedSnapshot(t *testing.T) {
	db, err := sql.Open("sqlite3", "file:"+fixture+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, obs, err := Transform(context.Background(), db, iam.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(obs), `"create_access_key":{"granted_by"`) {
		t.Errorf("unexpected snapshot: %.200s", obs)
	}
}

// A capture that broke CapturedIAM is rejected as transform input, with a
// pointer to the bad value; no snapshot comes back.
func TestTransformRejectsBadInput(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.db")
	b, _ := os.ReadFile(fixture)
	os.WriteFile(p, b, 0o600)
	db, err := sql.Open("sqlite3", p)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE _snapshot_meta SET captured_at = 'yesterday'`); err != nil {
		t.Fatal(err)
	}
	snap, obs, err := Transform(context.Background(), db, iam.Options{})
	if snap != nil || obs != nil {
		t.Error("partial result returned")
	}
	side, name, v := violations(t, err)
	if side != "input" || name != "CapturedIAM" || !hasPointer(v, "/_snapshot_meta/0/captured_at") || transform.ExitCode(err) != 2 {
		t.Errorf("side=%s contract=%s violations=%+v exit=%d", side, name, v, transform.ExitCode(err))
	}
}

// IamSnapshot rejects what Stave would let through: a string for a
// boolean, a null, an unknown path, a missing path, an open field without
// evidence.
func TestIamSnapshotRejects(t *testing.T) {
	db, _ := sql.Open("sqlite3", "file:"+fixture+"?mode=ro")
	defer db.Close()
	_, obs, err := Transform(context.Background(), db, iam.Options{})
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(f func(esc map[string]any)) []byte {
		var doc map[string]any
		json.Unmarshal(obs, &doc)
		a := doc["assets"].([]any)[0].(map[string]any)
		f(a["properties"].(map[string]any)["identity"].(map[string]any)["escalation"].(map[string]any))
		b, _ := json.Marshal(doc)
		return b
	}
	cases := map[string]func(map[string]any){
		"string boolean": func(e map[string]any) { e["create_access_key"] = map[string]any{"present": "true"} },
		"null":           func(e map[string]any) { e["create_access_key"] = nil },
		"unknown path":   func(e map[string]any) { e["create_acces_key"] = map[string]any{"present": false} },
		"missing path":   func(e map[string]any) { delete(e, "create_access_key") },
		"no evidence":    func(e map[string]any) { e["create_access_key"] = map[string]any{"present": true} },
	}
	for name, f := range cases {
		err := Check("transform", "output", "IamSnapshot", mutate(f))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if side, _, v := violations(t, err); side != "output" || !strings.HasPrefix(v[0].Pointer, "/assets/0/properties/identity/escalation") {
			t.Errorf("%s: side=%s violations=%+v", name, side, v)
		}
	}
}

// A ContractError's JSON matches the ContractError contract.
func TestContractErrorJSON(t *testing.T) {
	err := Check("transform", "output", "IamSnapshot", []byte(`{}`))
	b, ok := JSON(err)
	if !ok {
		t.Fatalf("not a ContractError: %v", err)
	}
	if err := Check("transform", "output", "ContractError", b); err != nil {
		t.Errorf("%s: %v", b, err)
	}
}
