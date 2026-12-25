package pack

import (
	"fmt"
	"sync"

	"github.com/sufield/stave/internal/core/contracts"
)

// Library wraps an *Index to satisfy the
// app/contracts.PolicyLibrary interface. Constructed via
// NewLibrary at the cmd composition layer and injected into
// app-layer types (app/capabilities.Manifest,
// app/artifacts.PolicyInspector) so they hold pack metadata
// through the contract instead of the concrete *Index type.
type Library struct{}

// The embedded registry parses every control YAML (~300 MB of
// allocation), so it is built on first use, once per process: most
// commands, apply included, never read packs.
var (
	embeddedOnce sync.Once
	embeddedIdx  *Index
	errEmbedded  error
)

func embeddedIndex() (*Index, error) {
	embeddedOnce.Do(func() { embeddedIdx, errEmbedded = NewEmbeddedRegistry() })
	return embeddedIdx, errEmbedded
}

// idx returns the embedded index. The data is built into the binary and
// checked by tests, so a load failure is a build defect.
func (l *Library) idx() *Index {
	i, err := embeddedIndex()
	if err != nil {
		panic(fmt.Sprintf("pack: embedded registry: %v", err))
	}
	return i
}

// NewLibrary returns a Library over the embedded policy-pack registry,
// which is loaded on first use.
func NewLibrary() (*Library, error) {
	return &Library{}, nil
}

// ListPacks returns every pack in stable order, projected into
// the contract's PolicyPack value type.
func (l *Library) ListPacks() ([]contracts.PolicyPack, error) {
	i, err := embeddedIndex()
	if err != nil {
		return nil, err
	}
	src, err := i.ListPacks()
	if err != nil {
		return nil, err
	}
	out := make([]contracts.PolicyPack, len(src))
	for i, p := range src {
		out[i] = toContractPack(p)
	}
	return out, nil
}

// LookupPack returns the pack with the given name, projected.
func (l *Library) LookupPack(name string) (contracts.PolicyPack, bool) {
	p, ok := l.idx().LookupPack(name)
	if !ok {
		return contracts.PolicyPack{}, false
	}
	return toContractPack(p), true
}

// PackNames returns the sorted list of known pack names.
func (l *Library) PackNames() []string {
	return l.idx().PackNames()
}

func toContractPack(p Pack) contracts.PolicyPack {
	return contracts.PolicyPack{
		Name:        p.Name,
		Description: p.Description,
		Controls:    p.Controls,
	}
}
