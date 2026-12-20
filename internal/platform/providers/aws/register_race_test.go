package aws_test

import (
	"sync"
	"testing"

	"github.com/sufield/stave/internal/platform/providers/aws"
)

// Register is documented as concurrent-safe: library callers run
// NetworkEnumerate / NetworkProve / Run in parallel, and each calls it.
// Run with -race.
func TestRegister_ConcurrentCalls(t *testing.T) {
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(aws.Register)
	}
	wg.Wait()
}
