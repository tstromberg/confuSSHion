package ingest

import "strings"

type RedisOutcome uint8

const (
	RedisReply RedisOutcome = iota
	RedisProtocolError
	RedisIncompleteInput
	RedisConnectionClosed
	RedisDiscardedReply
	RedisUnconfirmedReply
)

// RedisExchange is a command or connection event recorded in a Redis batch.
type RedisExchange struct {
	Input     string
	Lines     []string
	Outcome   RedisOutcome
	IsCommand bool
}

func (e RedisExchange) ErrorReply() bool {
	return e.Outcome == RedisProtocolError ||
		(e.Outcome == RedisReply && len(e.Lines) > 0 && strings.HasPrefix(e.Lines[0], "(error) "))
}

// RedisExchanges parses the first outcome line and any "-- " continuation
// lines of each exchange. Batch event inputs duplicate the first row.
func RedisExchanges(transcript string) []RedisExchange {
	var exchanges []RedisExchange
	var input string
	for line := range strings.SplitSeq(transcript, "\n") {
		reply, ok := strings.CutPrefix(line, "-- ")
		if !ok {
			if strings.TrimSpace(line) != "" {
				input = line
			}
			continue
		}
		if input == "" {
			if len(exchanges) != 0 {
				exchanges[len(exchanges)-1].Lines = append(exchanges[len(exchanges)-1].Lines, reply)
			}
			continue
		}
		e := RedisExchange{Input: input, IsCommand: true}
		switch {
		case strings.HasPrefix(reply, "(reply delivery unconfirmed) "):
			e.Outcome = RedisUnconfirmedReply
			e.IsCommand = input != "(protocol error)"
		case input == "(protocol error)":
			e.Outcome, e.IsCommand = RedisProtocolError, false
		case input == "(binary inline input)":
			e.Outcome, e.IsCommand = RedisIncompleteInput, false
		case strings.HasPrefix(reply, "(connection closed: "):
			e.Outcome, e.IsCommand = RedisConnectionClosed, false
		case strings.HasPrefix(reply, "(reply discarded before write) "):
			e.Outcome = RedisDiscardedReply
		}
		e.Lines = []string{reply}
		exchanges = append(exchanges, e)
		input = ""
	}
	return exchanges
}

// RedisTranscriptStats describes recorded protocol activity. RepliesSent
// counts replies written by the simulator, regardless of whether the peer read them.
type RedisTranscriptStats struct {
	Commands           int `json:"commands"`
	RepliesSent        int `json:"replies_sent"`
	ErrorReplies       int `json:"error_replies"`
	ConnectionEvents   int `json:"connection_events"`
	DiscardedReplies   int `json:"discarded_replies"`
	UnconfirmedReplies int `json:"unconfirmed_replies"`
}

func (s *RedisTranscriptStats) Add(transcript string) {
	for _, e := range RedisExchanges(transcript) {
		if e.IsCommand {
			s.Commands++
		} else {
			s.ConnectionEvents++
		}
		switch e.Outcome {
		case RedisReply, RedisProtocolError:
			s.RepliesSent++
			if e.ErrorReply() {
				s.ErrorReplies++
			}
		case RedisDiscardedReply:
			s.DiscardedReplies++
		case RedisUnconfirmedReply:
			s.UnconfirmedReplies++
		}
	}
}

func RedisTranscriptCounts(transcript string) (requests, failures int) {
	var stats RedisTranscriptStats
	stats.Add(transcript)
	return stats.Commands, stats.ErrorReplies
}
