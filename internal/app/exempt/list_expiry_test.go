package exempt

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// An entry past its expiry date is listed only with showExpired, although
// nobody has changed its status in the file. It lasts the whole expiry day.
func TestWriteListFollowsTheExpiryDate(t *testing.T) {
	f := &AcceptanceFile{
		Acknowledgments: []AcknowledgmentEntry{
			{ID: "ack-lapsed", Status: AckStatusActive, ExpiryDate: "2026-01-09"},
			{ID: "ack-today", Status: AckStatusActive, ExpiryDate: "2026-01-10"},
		},
		Exceptions: []ExceptionEntry{
			{AssetID: "exc-lapsed", ExpiryDate: "2026-01-09"},
			{AssetID: "exc-today", ExpiryDate: "2026-01-10"},
			{AssetID: "exc-never"},
		},
	}
	now := time.Date(2026, 1, 10, 18, 0, 0, 0, time.UTC)
	for _, format := range []string{"table", "json"} {
		for _, showExpired := range []bool{false, true} {
			var b bytes.Buffer
			if err := WriteList(&b, f, format, "all", showExpired, now); err != nil {
				t.Fatal(err)
			}
			for name, want := range map[string]bool{"ack-lapsed": showExpired, "ack-today": true, "exc-lapsed": showExpired, "exc-today": true, "exc-never": true} {
				if got := strings.Contains(b.String(), name); got != want {
					t.Errorf("%s, showExpired %v: %s listed = %v, want %v\n%s", format, showExpired, name, got, want, b.String())
				}
			}
			if got := strings.Contains(strings.ToLower(b.String()), `expired`); got != showExpired {
				t.Errorf("%s, showExpired %v: marked as expired = %v\n%s", format, showExpired, got, b.String())
			}
		}
	}
	if f.Acknowledgments[0].Status != AckStatusActive {
		t.Error("the list changed the file's entries")
	}
}
