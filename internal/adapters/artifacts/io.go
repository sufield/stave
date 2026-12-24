package artifacts

import (
	"context"
	"errors"
	"fmt"

	evaljson "github.com/sufield/stave/internal/adapters/evaluation"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/report"
)

// Loader handles the retrieval and validation of Stave artifacts from the filesystem.
type Loader struct {
	adapter *evaljson.Loader
}

var _ appcontracts.ArtifactLoader = (*Loader)(nil)

// NewLoader initializes a standard artifact loader.
func NewLoader() *Loader {
	return &Loader{adapter: &evaljson.Loader{}}
}

// NewStrictLoader is NewLoader with JSON-schema validation of
// evaluation files. Use it at trust boundaries (CI gating) so a forged
// or truncated `{"kind":"ASSESSMENT","findings":[]}` is rejected
// instead of read as a clean evaluation.
func NewStrictLoader() *Loader {
	return &Loader{adapter: evaljson.NewLoader().WithStrictSchema()}
}

// Evaluation loads and validates a JSON safety envelope containing evaluation results.
func (l *Loader) Evaluation(ctx context.Context, path string) (*report.Assessment, error) {
	if path == "" {
		return nil, errors.New("evaluation path is required")
	}
	a, err := l.adapter.LoadEnvelopeFromFile(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("load evaluation %s: %w", path, err)
	}
	return a, nil
}

// EvaluationBytes validates and parses an evaluation already in memory;
// source names it in errors (e.g. "stdin").
func (l *Loader) EvaluationBytes(ctx context.Context, data []byte, source string) (*report.Assessment, error) {
	a, err := l.adapter.LoadEnvelopeFromBytes(ctx, data, source)
	if err != nil {
		return nil, fmt.Errorf("load evaluation %s: %w", source, err)
	}
	return a, nil
}

// Baseline loads a baseline finding file and ensures findings are sorted deterministically.
func (l *Loader) Baseline(ctx context.Context, path string, expectedKind kernel.OutputKind) (*evaluation.Baseline, error) {
	if path == "" {
		return nil, errors.New("baseline path is required")
	}
	b, err := l.adapter.LoadBaselineFromFile(ctx, path, expectedKind)
	if err != nil {
		return nil, fmt.Errorf("load baseline %s: %w", path, err)
	}
	return b, nil
}
