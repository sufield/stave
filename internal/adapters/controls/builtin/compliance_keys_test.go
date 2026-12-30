package builtin

import "testing"

// PCI DSS v4.0 has one key. A report reads one key, so a control with another
// spelling would be missing from it.
func TestPCIDSSv4HasOneKey(t *testing.T) {
	t.Parallel()
	for id, ctl := range loadAllControls(t) {
		if _, ok := ctl.Compliance["pci_dss_v4"]; ok {
			t.Errorf("%s: compliance key pci_dss_v4. Use pci_dss_v4.0", id)
		}
	}
}
