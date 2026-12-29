package redis

import "strings"

type redisCmdSpec struct {
	name     string
	arity    int
	flags    []string
	firstKey int
	lastKey  int
	step     int
}

// redisCmdTable lists core Redis commands in the 6-element wire format
// returned by COMMAND and COMMAND INFO.
var redisCmdTable = []redisCmdSpec{
	{"ping", -1, []string{"stale", "fast"}, 0, 0, 0},
	{"echo", 2, []string{"fast"}, 0, 0, 0},
	{"quit", 1, []string{"fast"}, 0, 0, 0},
	{"auth", -2, []string{"noscript", "loading", "stale", "fast", "no_auth"}, 0, 0, 0},
	{"hello", -1, []string{"noscript", "loading", "stale", "fast", "no_auth"}, 0, 0, 0},
	{"select", 2, []string{"loading", "fast"}, 0, 0, 0},
	{"info", -1, []string{"loading", "stale"}, 0, 0, 0},
	{"client", -2, []string{"admin", "noscript", "loading", "stale"}, 0, 0, 0},
	{"config", -2, []string{"admin", "noscript", "loading", "stale"}, 0, 0, 0},
	{"command", -1, []string{"loading", "stale"}, 0, 0, 0},
	{"time", 1, []string{"random", "loading", "stale", "fast"}, 0, 0, 0},
	{"role", 1, []string{"noscript", "loading", "stale", "fast"}, 0, 0, 0},
	{"save", 1, []string{"admin", "noscript"}, 0, 0, 0},
	{"bgsave", -1, []string{"admin", "noscript"}, 0, 0, 0},
	{"lastsave", 1, []string{"loading", "stale", "fast"}, 0, 0, 0},
	{"dbsize", 1, []string{"readonly", "fast"}, 0, 0, 0},
	{"flushdb", -1, []string{"write"}, 0, 0, 0},
	{"flushall", -1, []string{"write"}, 0, 0, 0},
	{"keys", 2, []string{"readonly", "sort_for_script"}, 0, 0, 0},
	{"scan", -2, []string{"readonly", "random"}, 0, 0, 0},
	{"get", 2, []string{"readonly", "fast"}, 1, 1, 1},
	{"set", -3, []string{"write", "denyoom"}, 1, 1, 1},
	{"setex", 4, []string{"write", "denyoom"}, 1, 1, 1},
	{"psetex", 4, []string{"write", "denyoom"}, 1, 1, 1},
	{"setnx", 3, []string{"write", "denyoom", "fast"}, 1, 1, 1},
	{"mget", -2, []string{"readonly", "fast"}, 1, -1, 1},
	{"mset", -3, []string{"write", "denyoom"}, 1, -1, 2},
	{"del", -2, []string{"write"}, 1, -1, 1},
	{"unlink", -2, []string{"write", "fast"}, 1, -1, 1},
	{"exists", -2, []string{"readonly", "fast"}, 1, -1, 1},
	{"type", 2, []string{"readonly", "fast"}, 1, 1, 1},
	{"ttl", 2, []string{"readonly", "random", "fast"}, 1, 1, 1},
	{"pttl", 2, []string{"readonly", "random", "fast"}, 1, 1, 1},
	{"expire", 3, []string{"write", "fast"}, 1, 1, 1},
	{"persist", 2, []string{"write", "fast"}, 1, 1, 1},
	{"incr", 2, []string{"write", "denyoom", "fast"}, 1, 1, 1},
	{"decr", 2, []string{"write", "denyoom", "fast"}, 1, 1, 1},
	{"append", 3, []string{"write", "denyoom", "fast"}, 1, 1, 1},
	{"strlen", 2, []string{"readonly", "fast"}, 1, 1, 1},
	{"hset", -4, []string{"write", "denyoom", "fast"}, 1, 1, 1},
	{"hget", 3, []string{"readonly", "fast"}, 1, 1, 1},
	{"hgetall", 2, []string{"readonly", "random"}, 1, 1, 1},
	{"hdel", -3, []string{"write", "fast"}, 1, 1, 1},
	{"lpush", -3, []string{"write", "denyoom", "fast"}, 1, 1, 1},
	{"rpush", -3, []string{"write", "denyoom", "fast"}, 1, 1, 1},
	{"lpop", -2, []string{"write", "fast"}, 1, 1, 1},
	{"rpop", -2, []string{"write", "fast"}, 1, 1, 1},
	{"lrange", 4, []string{"readonly"}, 1, 1, 1},
	{"sadd", -3, []string{"write", "denyoom", "fast"}, 1, 1, 1},
	{"smembers", 2, []string{"readonly", "sort_for_script"}, 1, 1, 1},
	{"zadd", -4, []string{"write", "denyoom", "fast"}, 1, 1, 1},
	{"zrange", -4, []string{"readonly"}, 1, 1, 1},
	{"publish", 3, []string{"pubsub", "loading", "stale", "fast"}, 0, 0, 0},
	{"subscribe", -2, []string{"pubsub", "noscript", "loading", "stale"}, 0, 0, 0},
	{"slaveof", 3, []string{"admin", "noscript", "stale"}, 0, 0, 0},
	{"replicaof", 3, []string{"admin", "noscript", "stale"}, 0, 0, 0},
	{"module", -2, []string{"admin", "noscript"}, 0, 0, 0},
	{"eval", -3, []string{"noscript", "movablekeys"}, 0, 0, 0},
	{"evalsha", -3, []string{"noscript", "movablekeys"}, 0, 0, 0},
	{"script", -2, []string{"noscript"}, 0, 0, 0},
	{"acl", -2, []string{"admin", "noscript", "loading", "stale"}, 0, 0, 0},
	{"memory", -2, []string{"readonly", "random"}, 0, 0, 0},
	{"latency", -2, []string{"admin", "noscript", "loading", "stale"}, 0, 0, 0},
	{"slowlog", -2, []string{"admin", "random", "loading", "stale"}, 0, 0, 0},
	{"monitor", 1, []string{"admin", "noscript", "loading", "stale"}, 0, 0, 0},
	{"debug", -2, []string{"admin", "noscript", "loading", "stale"}, 0, 0, 0},
	{"shutdown", -1, []string{"admin", "noscript", "loading", "stale"}, 0, 0, 0},
}

func commandSpecReply(s redisCmdSpec) reply {
	flags := make([]reply, len(s.flags))
	for i, f := range s.flags {
		flags[i] = simple(f)
	}
	return array(bulk(s.name), integer(s.arity), array(flags...), integer(s.firstKey), integer(s.lastKey), integer(s.step))
}

func (*conn) commandCmd(argv []string) reply {
	if len(argv) == 0 {
		out := make([]reply, len(redisCmdTable))
		for i, s := range redisCmdTable {
			out[i] = commandSpecReply(s)
		}
		return array(out...)
	}
	switch strings.ToLower(argv[0]) {
	case "count":
		return integer(len(redisCmdTable))
	case "list":
		out := make([]reply, len(redisCmdTable))
		for i, s := range redisCmdTable {
			out[i] = bulk(s.name)
		}
		return array(out...)
	case "info":
		out := make([]reply, 0, len(argv)-1)
		for _, want := range argv[1:] {
			lower := strings.ToLower(want)
			found := false
			for _, s := range redisCmdTable {
				if s.name == lower {
					out = append(out, commandSpecReply(s))
					found = true
					break
				}
			}
			if !found {
				out = append(out, nilBulk())
			}
		}
		return array(out...)
	default:
		return array()
	}
}
