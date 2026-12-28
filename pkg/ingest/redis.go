package ingest

import "strings"

// RedisTranscriptCounts counts recorded requests and their error replies in a
// Redis batch. Multi-line replies are prefixed line by line with "-- ".
func RedisTranscriptCounts(transcript string) (requests, failures int) {
	var input string
	for line := range strings.SplitSeq(transcript, "\n") {
		if reply, ok := strings.CutPrefix(line, "-- "); ok {
			if input == "" {
				continue
			}
			requests++
			if strings.HasPrefix(reply, "(error) ") || input == "(protocol error)" {
				failures++
			}
			input = ""
		} else if strings.TrimSpace(line) != "" {
			input = line
		}
	}
	return requests, failures
}
