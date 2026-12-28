package ingest

import "testing"

func TestRedisTranscriptCounts(t *testing.T) {
	const transcript = "\"--\" argument\n-- (error) ERR unknown command\n" +
		"ECHO example\n-- \"(error) this is a value, not a failure\"\n" +
		"PING\n-- PONG\n" +
		"CONFIG GET example\n-- 1) \"name\"\n-- 2) \"value\"\n" +
		"(protocol error)\n-- invalid multibulk length\n"
	requests, failures := RedisTranscriptCounts(transcript)
	if requests != 5 || failures != 2 {
		t.Errorf("got %d requests and %d errors, want 5 and 2", requests, failures)
	}
}
