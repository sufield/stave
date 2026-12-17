package evidence

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

// tarGz packs the named entries in order; names may repeat.
func tarGz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o600, Size: int64(len(e.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type tarEntry struct {
	name string
	data []byte
}

func TestExtractTarGz_Limits(t *testing.T) {
	many := make([]tarEntry, maxBundleEntries+1)
	for i := range many {
		many[i] = tarEntry{name: "f" + strings.Repeat("x", i), data: []byte("x")}
	}
	half := bytes.Repeat([]byte{0}, int(maxBundleTotalBytes/2+1))

	for name, tc := range map[string]struct {
		entries []tarEntry
		wantErr string
	}{
		"too many entries":      {many, "more than"},
		"duplicate name":        {[]tarEntry{{"a", []byte("1")}, {"a", []byte("2")}}, "twice"},
		"total size over limit": {[]tarEntry{{"a", half}, {"b", half}}, "exceed"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := extractTarGz(tarGz(t, tc.entries))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestVerify_UnlistedFileFails(t *testing.T) {
	bundle := buildTestBundle(t, nil)
	files, err := extractTarGz(bundle)
	if err != nil {
		t.Fatal(err)
	}
	entries := make([]tarEntry, 0, len(files)+1)
	for name, data := range files {
		entries = append(entries, tarEntry{name, data})
	}
	entries = append(entries, tarEntry{"extra.json", []byte("{}")})

	res, err := Verify(tarGz(t, entries), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.ManifestValid || len(res.UnlistedFiles) != 1 || res.UnlistedFiles[0] != "extra.json" {
		t.Fatalf("result = %+v, want invalid with UnlistedFiles [extra.json]", res)
	}
}
