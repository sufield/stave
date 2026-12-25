package capabilities

// Hit is one ranked capability plus its score breakdown. The JSON
// tags are the MCP search tool's wire shape — keep them stable.
type Hit struct {
	Capability Capability `json:"capability"`
	Score      float64    `json:"score"`
	MatchedOn  []string   `json:"matched_on,omitempty"`
}
