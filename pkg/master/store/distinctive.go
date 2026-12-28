package store

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/fingerprint"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
)

// inputBehaviorPriority identifies client inputs that can explain a concrete
// action. It does not imply that the action succeeded.
func inputBehaviorPriority(line string) int {
	s := strings.ToLower(line)
	for _, marker := range []string{"authorized_keys", "chpasswd", "passwd", "crontab", "systemctl enable", "rc.local", "drop database", "drop table", "create role", "create user", "grant "} {
		if strings.Contains(s, marker) {
			return 2
		}
	}
	for _, marker := range []string{"wget ", "curl ", "tftp ", "chmod ", "nohup ", "base64 -d", "base64,-d", " /api/", " /cgi-bin/", " /actuator/"} {
		if strings.Contains(s, marker) {
			return 1
		}
	}
	return 0
}

// loadDistinctiveCommands selects one action-oriented input when available,
// fills remaining slots by rarity across personalities, and restores order.
func (s *Store) loadDistinctiveCommands(ctx context.Context, bots []*Personality) error {
	if len(bots) == 0 {
		return nil
	}
	rows, err := s.rdb.QueryContext(ctx, `SELECT canonical_text FROM personalities`)
	if err != nil {
		return fmt.Errorf("list personality commands: %w", err)
	}
	frequency := make(map[string]int)
	for rows.Next() {
		var canonical string
		if err := rows.Scan(&canonical); err != nil {
			_ = rows.Close()
			return err
		}
		seen := make(map[string]bool)
		for line := range strings.SplitSeq(canonical, "\n") {
			if line != "" && line != "<no commands sent>" && !seen[line] {
				frequency[line]++
				seen[line] = true
			}
		}
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return err
	}
	byHash := make(map[string]*Personality, len(bots))
	sessionMarks := make([]string, 0, len(bots))
	sessionArgs := make([]any, 0, len(bots))
	for _, bot := range bots {
		byHash[bot.Hash] = bot
		var latestID string
		qErr := s.rdb.QueryRowContext(ctx, `
			SELECT id FROM sessions WHERE personality_hash = ?
			ORDER BY start_time DESC, ingested_at DESC, id DESC LIMIT 1`, bot.Hash).Scan(&latestID)
		if qErr == nil && latestID != "" {
			sessionMarks = append(sessionMarks, "?")
			sessionArgs = append(sessionArgs, latestID)
		}
	}
	if len(sessionArgs) == 0 {
		return nil
	}
	//nolint:gosec // sessionMarks contains only "?" placeholders
	rows, err = s.rdb.QueryContext(ctx, `
		SELECT s.personality_hash, s.user, s.auth_user, s.auth_method, s.login_command,
		       COALESCE(e.kind, ''), COALESCE(e.input, '')
		FROM sessions s LEFT JOIN events e ON e.session_id = s.id
		WHERE s.id IN (`+strings.Join(sessionMarks, ",")+`)
		ORDER BY s.personality_hash, e.ts, e.id`, sessionArgs...)
	if err != nil {
		return fmt.Errorf("list latest personality inputs: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	bundles := make(map[string]*ingest.SessionBundle, len(bots))
	for rows.Next() {
		var hash, user, authUser, method, login, kind, input string
		if err := rows.Scan(&hash, &user, &authUser, &method, &login, &kind, &input); err != nil {
			return err
		}
		b := bundles[hash]
		if b == nil {
			b = &ingest.SessionBundle{User: user, AuthUser: authUser, AuthMethod: method, LoginCommand: login}
			bundles[hash] = b
		}
		if kind != "" {
			b.Events = append(b.Events, ingest.Event{Kind: kind, Input: input})
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for hash, bundle := range bundles {
		ordered := fingerprint.Compute(bundle).OrderedLines
		canonical := make(map[string]bool)
		for line := range strings.SplitSeq(byHash[hash].CanonicalText, "\n") {
			canonical[line] = true
		}
		seen := make(map[string]bool)
		type command struct {
			line         string
			index, count int
		}
		var commands []command
		for i, line := range ordered {
			if canonical[line] && !seen[line] {
				seen[line] = true
				commands = append(commands, command{line, i, frequency[line]})
			}
		}
		slices.SortStableFunc(commands, func(a, b command) int { return a.count - b.count })
		var selected []command
		bestAction := -1
		for i, cmd := range commands {
			if inputBehaviorPriority(cmd.line) > 0 && (bestAction < 0 || inputBehaviorPriority(cmd.line) > inputBehaviorPriority(commands[bestAction].line)) {
				bestAction = i
			}
		}
		if bestAction >= 0 {
			selected = append(selected, commands[bestAction])
		}
		for i, cmd := range commands {
			if len(selected) == 3 {
				break
			}
			if i != bestAction {
				selected = append(selected, cmd)
			}
		}
		slices.SortFunc(selected, func(a, b command) int { return a.index - b.index })
		for _, cmd := range selected {
			line := cmd.line
			if SessionProto(bundle.AuthMethod) == "postgres" {
				line = pgsql.RedactRolePasswords(line)
			}
			byHash[hash].DistinctiveCommands = append(byHash[hash].DistinctiveCommands, line)
		}
	}
	return nil
}
