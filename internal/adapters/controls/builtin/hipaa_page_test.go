package builtin

import (
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The counts and asset types in docs/hipaa.md must match the catalog.
func TestHIPAAPageMatchesTheCatalog(t *testing.T) {
	t.Parallel()
	page, err := os.ReadFile("../../../../docs/hipaa.md")
	if err != nil {
		t.Fatal(err)
	}
	paragraph := regexp.MustCompile(`164\.\d+(\([^)]+\))*`)
	want, total := map[string]int{}, 0
	types := map[string][]string{}
	for id, c := range loadAllControls(t) {
		value := string(c.Compliance.Get("hipaa"))
		if value == "" {
			continue
		}
		total++
		service := strings.Split(string(id), ".")[1]
		want[service]++
		for _, a := range c.ApplicableAssetTypes {
			types[service] = append(types[service], string(a))
		}
		for _, p := range paragraph.FindAllString(value, -1) {
			want["§"+p]++
		}
	}
	rows := regexp.MustCompile("(?m)^\\| (§\\S+|`CTL\\.\\w+`) \\| (.*) \\| (\\d+) \\|$").FindAllStringSubmatch(string(page), -1)
	seen := map[string]bool{}
	for _, r := range rows {
		key := strings.TrimPrefix(strings.Trim(r[1], "`"), "CTL.")
		seen[key] = true
		if got, _ := strconv.Atoi(r[3]); got != want[key] {
			t.Errorf("%s: the page says %d controls, the catalog has %d", key, got, want[key])
		}
		if !strings.HasPrefix(key, "§") {
			for _, a := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(r[2], -1) {
				if !slices.Contains(types[key], a[1]) {
					t.Errorf("%s: no HIPAA control applies to %s", key, a[1])
				}
			}
		}
	}
	for key, n := range want {
		if !seen[key] && (strings.HasPrefix(key, "§") || n >= 10) {
			t.Errorf("%s: %d controls, not on the page", key, n)
		}
	}
	if !strings.Contains(string(page), "**"+strconv.Itoa(total)+" controls**") {
		t.Errorf("the page doesn't say **%d controls**", total)
	}
}
