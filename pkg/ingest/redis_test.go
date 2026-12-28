package ingest

import "testing"

func TestRedisTranscriptCounts(t *testing.T) {
	const transcript = "\"--\" argument\n-- (error) ERR unknown command\n" +
		"ECHO example\n-- \"(error) this is a value, not a failure\"\n" +
		"PING\n-- PONG\n" +
		"CONFIG GET example\n-- 1) \"name\"\n-- 2) \"value\"\n" +
		"(protocol error)\n-- invalid multibulk length\n"
	requests, failures := RedisTranscriptCounts(transcript)
	if requests != 4 || failures != 2 {
		t.Errorf("got %d requests and %d errors, want 4 and 2", requests, failures)
	}
}

func TestRedisTranscriptReplyOutcomes(t *testing.T) {
	var stats RedisTranscriptStats
	stats.Add("GET / HTTP/1.1\n-- (reply discarded before write) (error) ERR wrong number of arguments\n" +
		"Host: example.test\n-- (connection closed: possible security attack)\n" +
		"(binary inline input)\n-- (no reply: NUL byte before the line terminator)\n")
	stats.Add("PING\n-- (reply delivery unconfirmed) PONG\n" +
		"(protocol error)\n-- (reply delivery unconfirmed) (error) ERR Protocol error\n" +
		"(protocol error)\n-- invalid multibulk length\n" +
		"ECHO example\n-- \"sample\"\n-- continuation\n")
	want := RedisTranscriptStats{Commands: 3, RepliesSent: 2, ErrorReplies: 1, ConnectionEvents: 4, DiscardedReplies: 1, UnconfirmedReplies: 2}
	if stats != want {
		t.Errorf("got %+v, want %+v", stats, want)
	}
}
