package eval

// stubSanitizer routes every string through the same prefix transform
// so tests can assert that strings actually flowed through s.Value().
type stubSanitizer struct{}

func (stubSanitizer) ID(id string) string   { return "ID:" + id }
func (stubSanitizer) Path(p string) string  { return "PATH:" + p }
func (stubSanitizer) Value(v string) string { return "VAL:" + v }
func (stubSanitizer) IsName(string) bool    { return false }
