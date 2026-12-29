package stave_test

import (
	"slices"
	"strings"
	"testing"
)

// An unlocked domain and a dangling record are one problem only when the record
// is in the zone of that domain, not when they merely share an account.
func TestDNSCompromiseChainNeedsOneDomain(t *testing.T) {
	const domain = `{"id":"example.com","type":"aws_route53_domain","vendor":"aws","properties":{"account_id":"111122223333","network":{"kind":"route53_domain","domain":{"domain_name":"example.com","transfer_lock_enabled":false}}}}`
	record := func(id, zone string) string {
		return `,{"id":"` + id + `","type":"RECORD_TYPE","vendor":"aws","properties":{"account_id":"111122223333","network":{"kind":"route53_record","dns":{` + zone + `"has_dangling_ip":true}}}}`
	}
	cases := []struct {
		name, records    string
		fired, unchecked bool
	}{
		{"same domain", record("Z1/api.example.com", `"zone_name":"example.com",`), true, false},
		{"another domain in the account", record("Z2/www.other.org", `"zone_name":"other.org",`), false, false},
		{"zone unknown", record("Z3/www", ""), false, true},
	}
	// Collectors use either type for a record.
	for _, recordType := range []string{"aws_route53_record", "aws_route53_hosted_zone"} {
		for _, tc := range cases {
			t.Run(recordType+"/"+tc.name, func(t *testing.T) {
				r := runChain(t, "route53_dns_compromise", domain+strings.ReplaceAll(tc.records, "RECORD_TYPE", recordType))
				for _, id := range []string{"CTL.ROUTE53.TRANSFER.001", "CTL.ROUTE53.DANGLING.001"} {
					if !slices.Contains(r.findings, id) {
						t.Fatalf("%s must fail in every case, got %v", id, r.findings)
					}
				}
				if r.fired != tc.fired || r.unchecked != tc.unchecked {
					t.Errorf("fired %v, unchecked %v; want %v, %v", r.fired, r.unchecked, tc.fired, tc.unchecked)
				}
				if tc.unchecked && !slices.Contains(r.missing, "network.dns.zone_name") {
					t.Errorf("missing fields %v, want network.dns.zone_name", r.missing)
				}
			})
		}
	}
}
