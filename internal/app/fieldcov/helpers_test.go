package fieldcov

func only(rs ControlResults, c Classification) ControlResults {
	var out ControlResults
	for _, r := range rs {
		if r.Classification == c {
			out = append(out, r)
		}
	}
	return out
}

func count(rs ControlResults, c Classification) int { return len(only(rs, c)) }
