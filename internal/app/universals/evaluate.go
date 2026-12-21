package universals

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

var universalNames = map[UniversalID]string{
	"U26": "Service-level logging enabled",
	"U27": "Endpoint authentication required",
	"U28": "Deletion protection enabled",
	"U29": "Backup configured",
	"U30": "No plaintext secrets in config",
	"U31": "Version currency maintained",
	"U32": "IMDSv2 enforced on compute",
	"U33": "Required security services enabled",
}

var idPattern = regexp.MustCompile(`^u(\d+)-`)

// LoadGroundingMap reads and parses the grounding-map.yaml.
func LoadGroundingMap(path string) (*GroundingMap, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path from user flag, validated upstream
	if err != nil {
		return nil, fmt.Errorf("read grounding map: %w", err)
	}
	var gm GroundingMap
	if err := yaml.Unmarshal(data, &gm); err != nil {
		return nil, fmt.Errorf("parse grounding map: %w", err)
	}
	return &gm, nil
}

// LoadAssetsFromDir reads observation JSON files and returns deduplicated assets.
func LoadAssetsFromDir(dir string) ([]asset, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, fmt.Errorf("glob observations: %w", err)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no observation files in %s", dir)
	}

	var all []asset
	seen := map[string]bool{}
	for _, f := range files {
		data, err := os.ReadFile(f) //nolint:gosec // path from user-provided observations dir
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", f, err)
		}
		var snap struct {
			Assets []struct {
				ID         string         `json:"id"`
				Type       string         `json:"type"`
				Properties map[string]any `json:"properties"`
			} `json:"assets"`
		}
		if err := json.Unmarshal(data, &snap); err != nil {
			return nil, fmt.Errorf("parse %s: %w", f, err)
		}
		for _, a := range snap.Assets {
			if !seen[a.ID] {
				all = append(all, asset{ID: a.ID, Type: a.Type, Properties: a.Properties})
				seen[a.ID] = true
			}
		}
	}
	return all, nil
}

// formula is one universal statement read from a .smt2 file.
type formula struct {
	id      UniversalID
	name    string
	content string
}

func loadFormulas(dir string) ([]formula, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read formula dir: %w", err)
	}

	var out []formula
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".smt2") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // formula dir from user flag
		if err != nil {
			return nil, fmt.Errorf("read formula %s: %w", e.Name(), err)
		}
		id := extractID(e.Name())
		name := universalNames[id]
		if name == "" {
			name = e.Name()
		}
		out = append(out, formula{id: id, name: name, content: string(data)})
	}

	slices.SortFunc(out, func(a, b formula) int { return cmp.Compare(a.id, b.id) })
	return out, nil
}

func extractID(filename string) UniversalID {
	m := idPattern.FindStringSubmatch(filename)
	if len(m) < 2 {
		return UniversalID(filename)
	}
	return UniversalID("U" + m[1])
}

func insertGrounding(formulaContent, grounding string) string {
	const marker = "(push 1)"
	idx := strings.Index(formulaContent, marker)
	if idx == -1 {
		return formulaContent
	}
	return formulaContent[:idx] + grounding + "\n" + formulaContent[idx:]
}
