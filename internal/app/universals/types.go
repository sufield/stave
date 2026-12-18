package universals

// UniversalID uniquely identifies a universal compliance formula (e.g., "U26").
type UniversalID string

// GroundingMap is the deserialized grounding-map.yaml.
type GroundingMap struct {
	Universals map[UniversalID]UniversalGrounding `yaml:"universals"`
}

// UniversalGrounding defines how to ground observations for one universal.
type UniversalGrounding struct {
	Sort       string                        `yaml:"sort"`
	Predicates []string                      `yaml:"predicates"`
	Groundings map[string]AssetTypeGrounding `yaml:"groundings"`
}

// AssetTypeGrounding maps one asset type's properties to SMT-LIB predicates.
// Keys are predicate names; values are bool constants, ".path" lookups,
// or "!.path" negated lookups. "when" is an optional precondition path.
type AssetTypeGrounding map[string]any
