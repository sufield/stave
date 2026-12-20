package catalogsearch

import "testing"

// stave-author's `controls search` tests read these query methods.
func TestComplianceFrameworksQueries(t *testing.T) {
	cf := ComplianceFrameworks{"cis_aws", "nist_800_53"}
	if cf.Len() != 2 || !cf.Contains("cis_aws") || cf.Contains("pci_dss") {
		t.Errorf("ComplianceFrameworks queries wrong: %v", cf)
	}
}
