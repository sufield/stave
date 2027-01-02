package cache

import (
	"strconv"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
)

// values lists the fields of the report that hold any type, in a fixed order
// shared by encode and decode.
func values(r *evaluation.ComplianceReport) []*any {
	var out []*any
	misconfigs := func(ms []policy.Misconfiguration) {
		for i := range ms {
			out = append(out, &ms[i].ActualValue, &ms[i].UnsafeValue)
		}
	}
	for _, ms := range misconfigurations(r) {
		misconfigs(ms)
	}
	for _, list := range findingLists(r) {
		for i := range list {
			for j := range list[i].ReasoningTrace {
				c := &list[i].ReasoningTrace[j]
				out = append(out, &c.ExpectedValue, &c.ObservedValue)
			}
		}
	}
	return out
}

// lostTypes returns what JSON forgets about v: an int comes back as a float64,
// and a []string as a []any. Nil means nothing. An int is kept as its text, a
// []string as true.
func lostTypes(v any) any {
	switch v := v.(type) {
	case int:
		return strconv.Itoa(v)
	case []string:
		return true
	case []any:
		out, found := make([]any, len(v)), false
		for i := range v {
			out[i] = lostTypes(v[i])
			found = found || out[i] != nil
		}
		if found {
			return out
		}
	case map[string]any:
		out := map[string]any{}
		for k := range v {
			if t := lostTypes(v[k]); t != nil {
				out[k] = t
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

// restoreTypes undoes what JSON did to v, from the result of lostTypes.
func restoreTypes(v, lost any) any {
	switch lost := lost.(type) {
	case string:
		if n, err := strconv.Atoi(lost); err == nil {
			return n
		}
	case bool:
		if list, ok := v.([]any); ok {
			out := make([]string, len(list))
			for i := range list {
				out[i], _ = list[i].(string)
			}
			return out
		}
	case []any:
		if list, ok := v.([]any); ok && len(list) == len(lost) {
			for i := range list {
				list[i] = restoreTypes(list[i], lost[i])
			}
		}
	case map[string]any:
		if m, ok := v.(map[string]any); ok {
			for k := range lost {
				m[k] = restoreTypes(m[k], lost[k])
			}
		}
	}
	return v
}
