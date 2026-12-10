package store

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// personalityProtocolLabel displays the protocol and any nonstandard port.
func personalityProtocolLabel(authMethod, localAddr string) string {
	proto := SessionProto(authMethod)
	defaultPort := map[string]int{
		"ssh": 22, "telnet": 23, "http": 80, "https": 443, "postgres": 5432, "redis": 6379, "docker": 2375, "styx": 564,
	}[proto]
	port := parseAddrPort(localAddr)
	if proto == "postgres" {
		proto = "postgresql"
	}
	if port > 0 && port != defaultPort {
		return proto + "/" + strconv.Itoa(port)
	}
	return proto
}

// loadPersonalityProtocols summarizes protocols and destination ports from
// all observed sessions for the requested page of personalities.
func (s *Store) loadPersonalityProtocols(ctx context.Context, bots []*Personality) error {
	if len(bots) == 0 {
		return nil
	}
	byHash := make(map[string]*Personality, len(bots))
	marks := make([]string, 0, len(bots))
	args := make([]any, 0, len(bots))
	for _, bot := range bots {
		byHash[bot.Hash] = bot
		marks = append(marks, "?")
		args = append(args, bot.Hash)
	}
	//nolint:gosec // marks contains only "?" placeholders
	rows, err := s.rdb.QueryContext(ctx, `SELECT DISTINCT personality_hash, auth_method, local_addr
		FROM sessions WHERE personality_hash IN (`+strings.Join(marks, ",")+`)`, args...)
	if err != nil {
		return fmt.Errorf("list personality protocols: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	for rows.Next() {
		var hash, method, local string
		if err := rows.Scan(&hash, &method, &local); err != nil {
			return fmt.Errorf("scan personality protocol: %w", err)
		}
		bot := byHash[hash]
		label := personalityProtocolLabel(method, local)
		if !slices.Contains(bot.Protocols, label) {
			bot.Protocols = append(bot.Protocols, label)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, bot := range bots {
		slices.Sort(bot.Protocols)
	}
	return nil
}
