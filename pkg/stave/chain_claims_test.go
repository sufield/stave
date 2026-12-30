package stave_test

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	yamladapter "github.com/sufield/stave/internal/adapters/controls/yaml"
)

var saysChoice = regexp.MustCompile(`and at least one of|[Aa]t least two of`)

var functionPolicy = regexp.MustCompile(`, "policy": \{[^}]*\}`)

// chain_claims.json has, for each of these chains, a snapshot on which it used
// to fire without showing its claim, and one snapshot for each smallest set of
// controls that does show it.
func TestChainsShowTheirClaim(t *testing.T) {
	data, err := os.ReadFile("testdata/chain_claims.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases map[string]struct {
		FalseSet []json.RawMessage `json:"false_set"`
		Claims   []struct {
			Controls []string          `json:"controls"`
			Assets   []json.RawMessage `json:"assets"`
		} `json:"claims"`
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) != 93 {
		t.Fatalf("%d chains, want 93", len(cases))
	}
	chains, err := yamladapter.LoadChains("../../internal/chains", nil)
	if err != nil {
		t.Fatal(err)
	}
	join := func(assets []json.RawMessage) string {
		var list []string
		for _, a := range assets {
			list = append(list, string(a))
		}
		return strings.Join(list, ",")
	}
	for i := range chains {
		c, ok := cases[string(chains[i].ID)]
		if !ok {
			continue
		}
		delete(cases, string(chains[i].ID))
		t.Run(string(chains[i].ID), func(t *testing.T) {
			// Without a false set, only the ID or the text was wrong.
			if len(c.FalseSet) > 0 && runChain(t, string(chains[i].ID), join(c.FalseSet)).fired {
				t.Error("still fires without its claim")
			}
			for _, claim := range c.Claims {
				if !runChain(t, string(chains[i].ID), join(claim.Assets)).fired {
					t.Errorf("doesn't fire on %v", claim.Controls)
				}
				if slices.Contains(claim.Controls, "CTL.LAMBDA.POLICY.PUBLIC.001") {
					// A snapshot without the function's policy: not fired, and not left out silently.
					r := runChain(t, string(chains[i].ID), functionPolicy.ReplaceAllString(join(claim.Assets), ""))
					if r.fired || !r.unchecked || !slices.Contains(r.missing, "compute.policy.public_invoke") {
						t.Errorf("without a function policy: fired %v, unchecked %v, missing %v", r.fired, r.unchecked, r.missing)
					}
				}
			}
			// With a choice of other controls, the text must not state them all.
			// Snowflake has none: a stale admin always has unused credentials.
			choice := len(c.Claims) > 1 && chains[i].ID != "snowflake_credential_path"
			if says := saysChoice.MatchString(strings.Join(strings.Fields(chains[i].Description), " ")); says != choice {
				t.Errorf("the text says \"and at least one of\" or \"at least two of\": %v, want %v", says, choice)
			}
			for _, claim := range c.Claims {
				for _, id := range chains[i].RequiredControls {
					if !slices.Contains(claim.Controls, string(id)) {
						t.Errorf("%s is required, but a claim without it is listed", id)
					}
				}
			}
		})
	}
	if len(cases) > 0 {
		t.Errorf("no such chains: %v", cases)
	}
}
