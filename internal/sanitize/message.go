package sanitize

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const redactedWord = "<redacted>"

// messagePathRe finds the parts of a message that can hold a path:
//
//  1. a URL
//  2. text in double quotes
//  3. text in single quotes, but not what an apostrophe starts
//  4. the path of an operating system error, "open <path>: <cause>"
//  5. any other word with a slash or a backslash
//
// Only 2 to 4 can tell where a path with spaces ends.
var messagePathRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://[^\s"']+)` +
	`|"((?:[^"\\\n]|\\.)*)"` +
	`|(?:^|[\s(=:,\[])'([^'\n]*)'` +
	`|\b(?:open|openat|stat|lstat|read|readdirent|fdopendir|readlink|write|create|mkdir|mkdirat|remove|unlinkat|rename|chdir|chmod) ([^\s"'][^\n]*?): ` +
	"|([^\\s\"'`]*[/\\\\][^\\s\"'`]*)")

// pathPrefixRe matches what can stand right before a path: "--in=" or "(".
var pathPrefixRe = regexp.MustCompile(`^(?:--?[A-Za-z][A-Za-z-]*=|[(\[{])+`)

// ScrubMessage masks ARNs, account IDs, IP addresses, the words of WithWords
// and the folders of every path in a free-form text such as an error message.
// Only the last part of a path stays, because a folder can hold the name of a
// user, a customer or a project. URLs stay whole. PathFull doesn't change
// this: it is about the paths of the report.
func (s *Sanitizer) ScrubMessage(msg string) string {
	if s == nil || msg == "" {
		return msg
	}
	msg = s.scrubWords(msg)
	msg = scrubIPv4(msg)
	msg = messageARNRe.ReplaceAllString(msg, "[REDACTED]")
	msg = messageAccountIDRe.ReplaceAllString(msg, "[REDACTED]")
	return scrubFolders(msg)
}

func scrubFolders(msg string) string {
	var out strings.Builder
	end := 0
	for _, m := range messagePathRe.FindAllStringSubmatchIndex(msg, -1) {
		for group := 1; group <= 5; group++ {
			from, to := m[2*group], m[2*group+1]
			if from < 0 {
				continue
			}
			out.WriteString(msg[end:from])
			out.WriteString(maskPart(group, msg[from:to]))
			end = to
		}
	}
	return out.String() + msg[end:]
}

func maskPart(group int, text string) string {
	switch {
	case group == 1 && !strings.HasPrefix(strings.ToLower(text), "file:"):
		return text
	case group > 1 && group < 5 && strings.Contains(text, "://"): // a sentence, not a path
		words := strings.Split(text, " ")
		for i := range words {
			words[i] = scrubFolders(words[i])
		}
		return strings.Join(words, " ")
	case group == 5:
		prefix := pathPrefixRe.FindString(text)
		path := strings.TrimRight(text[len(prefix):], ":,.;)]}!?")
		if path == "" || strings.HasSuffix(path, "/") && strings.HasPrefix(text[len(prefix)+len(path):], ".") {
			path = text[len(prefix):] // "../.." ends in dots of its own
		}
		return prefix + maskFolders(path) + text[len(prefix)+len(path):]
	}
	return maskFolders(text)
}

// maskFolders returns the last part of a path, with a mark for its folders.
func maskFolders(path string) string {
	const separators = `/\`
	trimmed := strings.TrimRight(path, separators)
	i := strings.LastIndexAny(trimmed, separators)
	if trimmed == "" || i < 0 && trimmed == path || !strings.ContainsFunc(path, unicode.IsLetter) {
		return path // "/", not a path, or numbers such as 3/4
	}
	folders, base, separator := strings.Trim(trimmed[:max(i, 0)], separators), trimmed[i+1:], "/"
	if strings.Contains(path, `\`) {
		separator = `\`
	}
	if trimmed != path { // it ends in a separator: the last part is a folder too
		if strings.Trim(trimmed, "./"+`\`) == "" {
			return path
		}
		folders, base = trimmed, ""
	}
	if path[0] == '/' {
		switch {
		case base == "":
			return "/" + redactedWord + "/"
		case folders == "":
			return "/" + redactedWord
		}
		return "/" + base
	}
	if strings.Trim(folders, "./"+`\`) == "" {
		return path // only . and ..
	}
	return redactedWord + separator + base
}

// WithWords makes ScrubMessage mask these words, in any case, where they stand
// alone.
func WithWords(words []string) Option {
	return func(s *Sanitizer) {
		if len(words) == 0 {
			return
		}
		quoted := make([]string, len(words))
		for i, w := range words {
			quoted[i] = regexp.QuoteMeta(w)
		}
		// Longest first, so a word that holds another is masked whole.
		slices.SortFunc(quoted, func(a, b string) int { return len(b) - len(a) })
		s.words = regexp.MustCompile("(?i)" + strings.Join(quoted, "|"))
	}
}

func (s *Sanitizer) scrubWords(msg string) string {
	if s.words == nil {
		return msg
	}
	var out strings.Builder
	end := 0
	for _, m := range s.words.FindAllStringIndex(msg, -1) {
		before, _ := utf8.DecodeLastRuneInString(msg[:m[0]])
		first, _ := utf8.DecodeRuneInString(msg[m[0]:])
		last, _ := utf8.DecodeLastRuneInString(msg[:m[1]])
		after, _ := utf8.DecodeRuneInString(msg[m[1]:])
		if (inWord(before) || before == '.') && inWord(first) || inWord(last) && inWord(after) {
			continue
		}
		out.WriteString(msg[end:m[0]] + redactedWord)
		end = m[1]
	}
	return out.String() + msg[end:]
}

func inWord(r rune) bool {
	return r != utf8.RuneError && (r == '_' || r == '-' || unicode.IsLetter(r) || unicode.IsDigit(r))
}
