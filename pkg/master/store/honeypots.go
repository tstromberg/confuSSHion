package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

// LiveEndpoint describes a currently online honeypot sensor serving a persona.
type LiveEndpoint struct {
	LastCheckin time.Time
	Sensor      string
	PublicHost  string
	SSHPort     int
	TelnetPort  int
}

type sensorCheckinRow struct {
	sensor     string
	env        string
	hostname   string
	os         string
	arch       string
	publicHost string
	lastSeen   int64
	sshPort    int
	telnetPort int
	explicit   int
}

// RecordCheckin persists an explicit live heartbeat from a honeypot sensor,
// replacing any prior active persona for that physical sensor.
func (s *Store) RecordCheckin(ctx context.Context, c *ingest.Checkin, seenAt time.Time) error {
	if c == nil || strings.TrimSpace(c.Sensor) == "" {
		return errors.New("checkin missing sensor")
	}
	if seenAt.IsZero() {
		seenAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sensor_checkins (
			sensor, env, hostname, os, arch, public_host, ssh_port, telnet_port, explicit, last_seen
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
		ON CONFLICT(sensor) DO UPDATE SET
			env         = excluded.env,
			hostname    = excluded.hostname,
			os          = excluded.os,
			arch        = excluded.arch,
			public_host = COALESCE(NULLIF(excluded.public_host, ''), sensor_checkins.public_host),
			ssh_port    = excluded.ssh_port,
			telnet_port = excluded.telnet_port,
			explicit    = 1,
			last_seen   = excluded.last_seen`,
		strings.TrimSpace(c.Sensor),
		strings.TrimSpace(c.Env),
		strings.TrimSpace(c.Hostname),
		strings.TrimSpace(c.OS),
		strings.TrimSpace(c.Arch),
		strings.TrimSpace(c.PublicHost),
		clampPort(c.SSHPort),
		clampPort(c.TelnetPort),
		seenAt.UTC().Unix(),
	)
	if err != nil {
		return fmt.Errorf("record checkin %s: %w", c.Sensor, err)
	}
	return nil
}

// TouchSensorFromSession passively updates a sensor's online presence from a
// newly completed session so sensors predating /api/v1/ingest/checkin still
// appear online with inferred SSH/Telnet ports. Historical backfills older than
// OnlineWindow are ignored, and fresh explicit checkins are never overwritten.
func (s *Store) TouchSensorFromSession(ctx context.Context, bundle *ingest.SessionBundle, publicHost string, seenAt time.Time) error {
	if bundle == nil || strings.TrimSpace(bundle.Sensor) == "" {
		return nil
	}
	if seenAt.IsZero() {
		seenAt = time.Now().UTC()
	}
	ref := bundle.EndTime
	if ref.IsZero() {
		ref = bundle.StartTime
	}
	if !ref.IsZero() && seenAt.Sub(ref) > OnlineWindow {
		return nil
	}

	sensor := strings.TrimSpace(bundle.Sensor)
	publicHost = strings.TrimSpace(publicHost)
	port := parseAddrPort(bundle.LocalAddr)
	var sshPort, telnetPort int
	switch SessionProto(bundle.AuthMethod) {
	case "ssh":
		sshPort = port
	case "telnet":
		telnetPort = port
	default:
	}

	existing, found, err := s.getSensorCheckin(ctx, sensor)
	if err != nil {
		return err
	}
	seenUnix := seenAt.UTC().Unix()
	cutoffUnix := seenAt.UTC().Add(-OnlineWindow).Unix()

	if found {
		samePersona := existing.env == bundle.Env && existing.hostname == bundle.Hostname
		if existing.explicit == 1 && existing.lastSeen >= cutoffUnix {
			if !samePersona {
				return nil
			}
			_, err = s.db.ExecContext(ctx, `
				UPDATE sensor_checkins
				SET last_seen = MAX(last_seen, ?),
				    public_host = COALESCE(NULLIF(?, ''), public_host)
				WHERE sensor = ?`,
				seenUnix, publicHost, sensor,
			)
			return err
		}
		if samePersona {
			if sshPort == 0 {
				sshPort = existing.sshPort
			}
			if telnetPort == 0 {
				telnetPort = existing.telnetPort
			}
			if publicHost == "" {
				publicHost = existing.publicHost
			}
			if existing.lastSeen > seenUnix {
				seenUnix = existing.lastSeen
			}
		}
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO sensor_checkins (
			sensor, env, hostname, os, arch, public_host, ssh_port, telnet_port, explicit, last_seen
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
		ON CONFLICT(sensor) DO UPDATE SET
			env         = excluded.env,
			hostname    = excluded.hostname,
			os          = excluded.os,
			arch        = excluded.arch,
			public_host = COALESCE(NULLIF(excluded.public_host, ''), sensor_checkins.public_host),
			ssh_port    = excluded.ssh_port,
			telnet_port = excluded.telnet_port,
			explicit    = 0,
			last_seen   = excluded.last_seen`,
		sensor,
		strings.TrimSpace(bundle.Env),
		strings.TrimSpace(bundle.Hostname),
		strings.TrimSpace(bundle.OS),
		strings.TrimSpace(bundle.Arch),
		publicHost,
		clampPort(sshPort),
		clampPort(telnetPort),
		seenUnix,
	)
	if err != nil {
		return fmt.Errorf("touch sensor from session %s: %w", sensor, err)
	}
	return nil
}

// TouchSensorFromAuth passively refreshes a sensor's online presence from a
// recent batch of auth attempts without overwriting explicit checkins.
func (s *Store) TouchSensorFromAuth(ctx context.Context, batch *ingest.AuthBatch, publicHost string, seenAt time.Time) error {
	if batch == nil || strings.TrimSpace(batch.Sensor) == "" || len(batch.Attempts) == 0 {
		return nil
	}
	if seenAt.IsZero() {
		seenAt = time.Now().UTC()
	}
	var latest time.Time
	for i := range batch.Attempts {
		if batch.Attempts[i].TS.After(latest) {
			latest = batch.Attempts[i].TS
		}
	}
	if !latest.IsZero() && seenAt.Sub(latest) > OnlineWindow {
		return nil
	}

	sensor := strings.TrimSpace(batch.Sensor)
	publicHost = strings.TrimSpace(publicHost)
	seenUnix := seenAt.UTC().Unix()
	cutoffUnix := seenAt.UTC().Add(-OnlineWindow).Unix()

	existing, found, err := s.getSensorCheckin(ctx, sensor)
	if err != nil {
		return err
	}
	if found {
		if existing.hostname == batch.Hostname || batch.Hostname == "" {
			_, err = s.db.ExecContext(ctx, `
				UPDATE sensor_checkins
				SET last_seen = MAX(last_seen, ?),
				    public_host = COALESCE(NULLIF(?, ''), public_host)
				WHERE sensor = ?`,
				seenUnix, publicHost, sensor,
			)
			return err
		}
		if existing.explicit == 1 && existing.lastSeen >= cutoffUnix {
			return nil
		}
	}

	// Infer env and terminal port from the sensor's most recent session on this hostname.
	var envName, localAddr, authMethod string
	scanErr := s.rdb.QueryRowContext(ctx, `
		SELECT env, local_addr, auth_method
		FROM sessions
		WHERE hostname = ? AND (sensor = ? OR ? = '')
		ORDER BY start_time DESC LIMIT 1`,
		batch.Hostname, sensor, sensor,
	).Scan(&envName, &localAddr, &authMethod)
	if scanErr != nil {
		envName = ""
	}
	if envName == "" {
		scanErr = s.rdb.QueryRowContext(ctx, `
			SELECT env, local_addr, auth_method
			FROM sessions
			WHERE hostname = ?
			ORDER BY start_time DESC LIMIT 1`,
			batch.Hostname,
		).Scan(&envName, &localAddr, &authMethod)
		if scanErr != nil {
			envName = ""
		}
	}
	if envName == "" && batch.Hostname == "" {
		return nil
	}

	var sshPort, telnetPort int
	if port := parseAddrPort(localAddr); port > 0 {
		switch SessionProto(authMethod) {
		case "ssh":
			sshPort = port
		case "telnet":
			telnetPort = port
		default:
		}
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO sensor_checkins (
			sensor, env, hostname, os, arch, public_host, ssh_port, telnet_port, explicit, last_seen
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
		ON CONFLICT(sensor) DO UPDATE SET
			env         = excluded.env,
			hostname    = excluded.hostname,
			os          = excluded.os,
			arch        = excluded.arch,
			public_host = COALESCE(NULLIF(excluded.public_host, ''), sensor_checkins.public_host),
			ssh_port    = excluded.ssh_port,
			telnet_port = excluded.telnet_port,
			explicit    = 0,
			last_seen   = excluded.last_seen`,
		sensor,
		envName,
		strings.TrimSpace(batch.Hostname),
		strings.TrimSpace(batch.OS),
		strings.TrimSpace(batch.Arch),
		publicHost,
		clampPort(sshPort),
		clampPort(telnetPort),
		seenUnix,
	)
	if err != nil {
		return fmt.Errorf("touch sensor from auth %s: %w", sensor, err)
	}
	return nil
}

// TouchSensorFromRequests passively refreshes a sensor's online presence from a
// recent batch of HTTP/HTTPS/Docker requests so HTTP-heavy sensors appear online
// on /hosts without overwriting fresh explicit checkins for rotated personas.
func (s *Store) TouchSensorFromRequests(ctx context.Context, batch *ingest.RequestBatch, publicHost string, seenAt time.Time) error {
	if batch == nil || strings.TrimSpace(batch.Sensor) == "" || len(batch.Records) == 0 {
		return nil
	}
	if seenAt.IsZero() {
		seenAt = time.Now().UTC()
	}

	var latestRec *ingest.RequestRecord
	for i := range batch.Records {
		rec := &batch.Records[i]
		if strings.TrimSpace(rec.Hostname) == "" && strings.TrimSpace(rec.Env) == "" {
			continue
		}
		if latestRec == nil || !rec.TS.Before(latestRec.TS) {
			latestRec = rec
		}
	}
	if latestRec == nil {
		return nil
	}
	if !latestRec.TS.IsZero() && seenAt.Sub(latestRec.TS) > OnlineWindow {
		return nil
	}

	sensor := strings.TrimSpace(batch.Sensor)
	envName := strings.TrimSpace(latestRec.Env)
	hostname := strings.TrimSpace(latestRec.Hostname)
	osName := strings.TrimSpace(latestRec.OS)
	arch := strings.TrimSpace(latestRec.Arch)
	publicHost = strings.TrimSpace(publicHost)
	seenUnix := seenAt.UTC().Unix()
	cutoffUnix := seenAt.UTC().Add(-OnlineWindow).Unix()

	existing, found, err := s.getSensorCheckin(ctx, sensor)
	if err != nil {
		return err
	}
	var sshPort, telnetPort int
	if found {
		samePersona := (envName == "" || existing.env == envName) && (hostname == "" || existing.hostname == hostname)
		if existing.explicit == 1 && existing.lastSeen >= cutoffUnix {
			if !samePersona {
				return nil
			}
			_, err = s.db.ExecContext(ctx, `
				UPDATE sensor_checkins
				SET last_seen = MAX(last_seen, ?),
				    public_host = COALESCE(NULLIF(?, ''), public_host)
				WHERE sensor = ?`,
				seenUnix, publicHost, sensor,
			)
			return err
		}
		if samePersona {
			sshPort = existing.sshPort
			telnetPort = existing.telnetPort
			envName = firstNonEmpty(envName, existing.env)
			hostname = firstNonEmpty(hostname, existing.hostname)
			osName = firstNonEmpty(osName, existing.os)
			arch = firstNonEmpty(arch, existing.arch)
			publicHost = firstNonEmpty(publicHost, existing.publicHost)
			seenUnix = max(seenUnix, existing.lastSeen)
		}
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO sensor_checkins (
			sensor, env, hostname, os, arch, public_host, ssh_port, telnet_port, explicit, last_seen
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
		ON CONFLICT(sensor) DO UPDATE SET
			env         = excluded.env,
			hostname    = excluded.hostname,
			os          = excluded.os,
			arch        = excluded.arch,
			public_host = COALESCE(NULLIF(excluded.public_host, ''), sensor_checkins.public_host),
			ssh_port    = excluded.ssh_port,
			telnet_port = excluded.telnet_port,
			explicit    = 0,
			last_seen   = excluded.last_seen`,
		sensor,
		envName,
		hostname,
		osName,
		arch,
		publicHost,
		clampPort(sshPort),
		clampPort(telnetPort),
		seenUnix,
	)
	if err != nil {
		return fmt.Errorf("touch sensor from requests %s: %w", sensor, err)
	}
	return nil
}

func (s *Store) getSensorCheckin(ctx context.Context, sensor string) (sensorCheckinRow, bool, error) {
	var row sensorCheckinRow
	err := s.rdb.QueryRowContext(ctx, `
		SELECT sensor, env, hostname, os, arch, public_host, ssh_port, telnet_port, explicit, last_seen
		FROM sensor_checkins
		WHERE sensor = ?`, sensor,
	).Scan(
		&row.sensor, &row.env, &row.hostname, &row.os, &row.arch,
		&row.publicHost, &row.sshPort, &row.telnetPort, &row.explicit, &row.lastSeen,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return sensorCheckinRow{}, false, nil
	}
	if err != nil {
		return sensorCheckinRow{}, false, fmt.Errorf("get sensor checkin %s: %w", sensor, err)
	}
	return row, true, nil
}

func (s *Store) listActiveCheckins(ctx context.Context, cutoff time.Time) ([]sensorCheckinRow, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT sensor, env, hostname, os, arch, public_host, ssh_port, telnet_port, explicit, last_seen
		FROM sensor_checkins
		WHERE last_seen >= ?
		ORDER BY last_seen DESC, sensor ASC`,
		cutoff.UTC().Unix(),
	)
	if err != nil {
		return nil, fmt.Errorf("list active checkins: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []sensorCheckinRow
	for rows.Next() {
		var r sensorCheckinRow
		scanErr := rows.Scan(
			&r.sensor, &r.env, &r.hostname, &r.os, &r.arch,
			&r.publicHost, &r.sshPort, &r.telnetPort, &r.explicit, &r.lastSeen,
		)
		if scanErr != nil {
			return nil, fmt.Errorf("scan active checkin: %w", scanErr)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func clampPort(p int) int {
	if p < 1 || p > 65535 {
		return 0
	}
	return p
}

func parseAddrPort(addr string) int {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(portStr)
	if err != nil {
		return 0
	}
	return clampPort(p)
}

// ListHoneypots returns one summary row per distinct (hostname, env) virtual
// honeypot personality across all physical nodes, ordered by session count and
// recency. Physical nodes can rotate personalities without splitting a
// personality's virtual hostname into duplicate entries.
func (s *Store) ListHoneypots(ctx context.Context) ([]StatsSummary, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT hostname, env,
		       MAX(os), MAX(arch),
		       COUNT(*),
		       COUNT(DISTINCT remote_ip),
		       COUNT(DISTINCT personality_hash),
		       COALESCE(SUM(command_count), 0),
		       COALESCE(SUM(error_count), 0),
		       COALESCE(SUM(duration_ms), 0),
		       MAX(start_time)
		FROM sessions
		GROUP BY hostname, env
		ORDER BY COUNT(*) DESC, MAX(start_time) DESC`)
	if err != nil {
		return nil, fmt.Errorf("list honeypots: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []StatsSummary
	for rows.Next() {
		var hp StatsSummary
		var totalMS, lastSec int64
		scanErr := rows.Scan(
			&hp.Hostname, &hp.Env,
			&hp.OS, &hp.Arch,
			&hp.TotalSessions, &hp.UniqueIPs, &hp.TotalSpecies,
			&hp.TotalCommands, &hp.TotalErrors, &totalMS, &lastSec,
		)
		if scanErr != nil {
			return nil, fmt.Errorf("scan honeypot: %w", scanErr)
		}
		hp.TotalWastedSec = totalMS / 1000
		if lastSec > 0 {
			hp.LastSeen = time.Unix(lastSec, 0).UTC()
		}
		out = append(out, hp)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.populateHoneypotAuthCounts(ctx, out); err != nil {
		return nil, err
	}

	active, err := s.listActiveCheckins(ctx, time.Now().UTC().Add(-OnlineWindow))
	if err != nil {
		return nil, err
	}
	out = mergeActiveCheckins(out, active)
	slices.SortFunc(out, compareHoneypots)
	return out, nil
}

// authCounter tallies login attempts by hostname, then OS. Attempts are only
// ever appended, so after one full count each update reads just the new rows
// rather than all of the millions before them.
type authCounter struct {
	counts map[string]map[string]int64
	lastID int64 // highest attempt counted
	mu     sync.Mutex
}

// update counts attempts recorded since the last call and returns the totals,
// which callers must not modify.
func (c *authCounter) update(ctx context.Context, db *sql.DB) (map[string]map[string]int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// The full count reads only idx_auth_host_os; the rest seek by rowid.
	query, args := `SELECT hostname, os, COUNT(*), MAX(id) FROM auth_attempts GROUP BY hostname, os`, []any(nil)
	if c.lastID > 0 {
		query = `SELECT hostname, os, COUNT(*), MAX(id) FROM auth_attempts NOT INDEXED WHERE id > ? GROUP BY hostname, os`
		args = []any{c.lastID}
	}
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("count honeypot auth attempts: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	total := make(map[string]map[string]int64, len(c.counts))
	for host, byOS := range c.counts {
		total[host] = maps.Clone(byOS)
	}
	lastID := c.lastID
	for rows.Next() {
		var host, osName string
		var n, id int64
		if err := rows.Scan(&host, &osName, &n, &id); err != nil {
			return nil, fmt.Errorf("scan honeypot auth count: %w", err)
		}
		if total[host] == nil {
			total[host] = make(map[string]int64)
		}
		total[host][osName] += n
		lastID = max(lastID, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("count honeypot auth attempts: %w", err)
	}
	c.counts, c.lastID = total, lastID
	return total, nil
}

func (s *Store) populateHoneypotAuthCounts(ctx context.Context, hosts []StatsSummary) error {
	if len(hosts) == 0 {
		return nil
	}
	byHostOS, err := s.authCounts.update(ctx, s.rdb)
	if err != nil {
		return err
	}
	for i := range hosts {
		h := hosts[i].Hostname
		if hosts[i].OS == "" {
			for _, n := range byHostOS[h] {
				hosts[i].TotalAuthAttempts += n
			}
			continue
		}
		m := byHostOS[h]
		hosts[i].TotalAuthAttempts = m[""] + m[hosts[i].OS]
	}
	return nil
}

func mergeActiveCheckins(hosts []StatsSummary, active []sensorCheckinRow) []StatsSummary {
	if len(active) == 0 {
		return hosts
	}
	type hostKey struct {
		hostname string
		env      string
	}
	idxByKey := make(map[hostKey]int, len(hosts))
	idxByHost := make(map[string][]int, len(hosts))
	for i := range hosts {
		idxByKey[hostKey{hosts[i].Hostname, hosts[i].Env}] = i
		idxByHost[hosts[i].Hostname] = append(idxByHost[hosts[i].Hostname], i)
	}

	for i := range active {
		c := active[i]
		if c.hostname == "" && c.env == "" {
			continue
		}
		ep := LiveEndpoint{
			LastCheckin: time.Unix(c.lastSeen, 0).UTC(),
			Sensor:      c.sensor,
			PublicHost:  c.publicHost,
			SSHPort:     c.sshPort,
			TelnetPort:  c.telnetPort,
		}
		idx, ok := idxByKey[hostKey{c.hostname, c.env}]
		if !ok && c.env == "" && len(idxByHost[c.hostname]) == 1 {
			idx = idxByHost[c.hostname][0]
			ok = true
		}
		if !ok {
			idx = len(hosts)
			hosts = append(hosts, StatsSummary{
				Hostname: c.hostname,
				Env:      c.env,
				OS:       c.os,
				Arch:     c.arch,
			})
			idxByKey[hostKey{c.hostname, c.env}] = idx
			idxByHost[c.hostname] = append(idxByHost[c.hostname], idx)
		}
		hp := &hosts[idx]
		hp.Online = true
		if ep.LastCheckin.After(hp.LastCheckin) {
			hp.LastCheckin = ep.LastCheckin
		}
		if hp.OS == "" {
			hp.OS = c.os
		}
		if hp.Arch == "" {
			hp.Arch = c.arch
		}
		hp.Live = append(hp.Live, ep)
	}
	return hosts
}

func compareHoneypots(a, b StatsSummary) int { //nolint:gocritic // slices.SortFunc requires value parameters
	if a.Online != b.Online {
		if a.Online {
			return -1
		}
		return 1
	}
	if c := cmp.Compare(b.TotalSessions, a.TotalSessions); c != 0 {
		return c
	}
	aRecent := a.LastSeen
	if a.LastCheckin.After(aRecent) {
		aRecent = a.LastCheckin
	}
	bRecent := b.LastSeen
	if b.LastCheckin.After(bRecent) {
		bRecent = b.LastCheckin
	}
	if !aRecent.Equal(bRecent) {
		if bRecent.After(aRecent) {
			return 1
		}
		return -1
	}
	if c := cmp.Compare(a.Hostname, b.Hostname); c != 0 {
		return c
	}
	return cmp.Compare(a.Env, b.Env)
}

// GetHoneypotStats computes the per-honeypot dossier for a given
// (sensor, hostname, env). When sensor is empty (the default per-personality
// view), metrics aggregate across all physical nodes that hosted (hostname, env).
func (s *Store) GetHoneypotStats(ctx context.Context, sensor, hostname, env string) (*StatsSummary, error) {
	hp := &StatsSummary{
		Sensor:   sensor,
		Hostname: hostname,
		Env:      env,
	}

	whereSQL, args := buildHoneypotWhere("s.", sensor, hostname, env)
	var osVal, archVal, envVal sql.NullString
	var totalMS, lastSec int64
	summaryQ := `SELECT MAX(s.os), MAX(s.arch), MAX(s.env),
		COUNT(*), COUNT(DISTINCT s.remote_ip), COUNT(DISTINCT s.personality_hash),
		COALESCE(SUM(s.command_count), 0), COALESCE(SUM(s.error_count), 0),
		COALESCE(SUM(s.duration_ms), 0), COALESCE(MAX(s.start_time), 0)
		FROM sessions s WHERE ` + whereSQL
	err := s.rdb.QueryRowContext(ctx, summaryQ, args...).Scan(
		&osVal, &archVal, &envVal,
		&hp.TotalSessions, &hp.UniqueIPs, &hp.TotalSpecies,
		&hp.TotalCommands, &hp.TotalErrors, &totalMS, &lastSec,
	)
	if err != nil {
		return nil, fmt.Errorf("honeypot summary: %w", err)
	}
	hp.OS = osVal.String
	hp.Arch = archVal.String
	if hp.Env == "" {
		hp.Env = envVal.String
	}
	hp.TotalWastedSec = totalMS / 1000
	if lastSec > 0 {
		hp.LastSeen = time.Unix(lastSec, 0).UTC()
	}

	// Auth attempts targeting this honeypot.
	authWhere, authArgs := buildAuthWhere(sensor, hostname, hp.OS)
	authCntQ := `SELECT COUNT(*) FROM auth_attempts WHERE ` + authWhere
	_ = s.rdb.QueryRowContext(ctx, authCntQ, authArgs...).Scan(&hp.TotalAuthAttempts) //nolint:errcheck // zero ok

	// Top bot species that hit this honeypot.
	speciesQ := `SELECT COALESCE(p.name, s.personality_hash), COALESCE(p.archetype, ''), s.personality_hash, COUNT(*)
		FROM sessions s LEFT JOIN personalities p ON p.hash = s.personality_hash
		WHERE ` + whereSQL + `
		GROUP BY s.personality_hash ORDER BY COUNT(*) DESC LIMIT 10`
	if v, qErr := s.queryStatRows(ctx, speciesQ, args...); qErr == nil {
		hp.TopSpecies = v
		fillMaxPercents(hp.TopSpecies)
	}

	// Top credentials tried against this honeypot.
	credQ := `SELECT user || ':' || secret, user, secret, COUNT(*)
		FROM auth_attempts
		WHERE ` + authWhere + ` AND method IN ('password', 'keyboard-interactive', '')
		GROUP BY user, secret ORDER BY COUNT(*) DESC LIMIT 10`
	if v, qErr := s.queryStatRows(ctx, credQ, authArgs...); qErr == nil {
		hp.TopCreds = v
		fillMaxPercents(hp.TopCreds)
	}

	// Top suspect IPs visiting this honeypot.
	ipQ := `SELECT s.remote_ip, '', '', COUNT(*) FROM sessions s
		WHERE ` + whereSQL + ` GROUP BY s.remote_ip ORDER BY COUNT(*) DESC LIMIT 10`
	if v, qErr := s.queryStatRows(ctx, ipQ, args...); qErr == nil {
		hp.TopIPs = v
		fillMaxPercents(hp.TopIPs)
	}

	// Top badges earned on this honeypot.
	badgeQ := `SELECT b.badge, '', '', COUNT(*)
		FROM session_badges b JOIN sessions s ON s.id = b.session_id
		WHERE ` + whereSQL + ` GROUP BY b.badge ORDER BY COUNT(*) DESC LIMIT 10`
	if v, qErr := s.queryStatRows(ctx, badgeQ, args...); qErr == nil {
		hp.TopBadges = v
		fillMaxPercents(hp.TopBadges)
	}

	// Top missing commands for this honeypot's OS.
	if hp.OS != "" {
		const missingQ = `SELECT command, os, '', count FROM missing_cmd_stats WHERE os = ? ORDER BY count DESC LIMIT 10`
		if v, qErr := s.queryStatRows(ctx, missingQ, hp.OS); qErr == nil {
			hp.TopMissingCmds = v
			fillMaxPercents(hp.TopMissingCmds)
		}
	}

	// Top commands executed on this honeypot (counted by distinct sessions).
	if cmds, cErr := s.honeypotTopCommands(ctx, whereSQL, args); cErr == nil {
		hp.TopCommands = cmds
	}

	// Files dropped on this honeypot.
	if samples, sErr := s.ListSamplesByHoneypot(ctx, sensor, hostname, env, 30); sErr == nil {
		hp.Samples = samples
	}

	// Active live checkins matching this honeypot.
	s.populateHoneypotLive(ctx, hp, sensor, hostname, env)

	return hp, nil
}

func (s *Store) populateHoneypotLive(ctx context.Context, hp *StatsSummary, sensor, hostname, env string) {
	cutoff := time.Now().UTC().Add(-OnlineWindow).Unix()
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT sensor, env, hostname, os, arch, public_host, ssh_port, telnet_port, last_seen
		FROM sensor_checkins
		WHERE (? = '' OR sensor = ?)
		  AND (? = '' OR hostname = ?)
		  AND (? = '' OR env = ?)
		  AND last_seen >= ?
		ORDER BY last_seen DESC, sensor ASC`,
		sensor, sensor, hostname, hostname, env, env, cutoff,
	)
	if err != nil {
		return
	}
	defer rows.Close() //nolint:errcheck // read-only query

	for rows.Next() {
		var r sensorCheckinRow
		scanErr := rows.Scan(
			&r.sensor, &r.env, &r.hostname, &r.os, &r.arch,
			&r.publicHost, &r.sshPort, &r.telnetPort, &r.lastSeen,
		)
		if scanErr != nil {
			return
		}
		ts := time.Unix(r.lastSeen, 0).UTC()
		hp.Online = true
		if ts.After(hp.LastCheckin) {
			hp.LastCheckin = ts
		}
		if hp.OS == "" {
			hp.OS = r.os
		}
		if hp.Arch == "" {
			hp.Arch = r.arch
		}
		if hp.Env == "" {
			hp.Env = r.env
		}
		hp.Live = append(hp.Live, LiveEndpoint{
			LastCheckin: ts,
			Sensor:      r.sensor,
			PublicHost:  r.publicHost,
			SSHPort:     r.sshPort,
			TelnetPort:  r.telnetPort,
		})
	}
	if err := rows.Err(); err != nil {
		return
	}
}

func buildHoneypotWhere(prefix, sensor, hostname, env string) (sqlFrag string, args []any) {
	var parts []string
	if sensor != "" {
		parts = append(parts, prefix+"sensor = ?")
		args = append(args, sensor)
	}
	if hostname != "" {
		parts = append(parts, prefix+"hostname = ?")
		args = append(args, hostname)
	}
	if env != "" {
		parts = append(parts, prefix+"env = ?")
		args = append(args, env)
	}
	if len(parts) == 0 {
		return "1=1", nil
	}
	return strings.Join(parts, " AND "), args
}

func buildAuthWhere(sensor, hostname, osName string) (sqlFrag string, args []any) {
	var parts []string
	if sensor != "" {
		parts = append(parts, "sensor = ?")
		args = append(args, sensor)
	}
	if hostname != "" {
		parts = append(parts, "hostname = ?")
		args = append(args, hostname)
	}
	if osName != "" {
		parts = append(parts, "(os = '' OR os = ?)")
		args = append(args, osName)
	}
	if len(parts) == 0 {
		return "1=1", nil
	}
	return strings.Join(parts, " AND "), args
}

// honeypotTopCommands counts distinct sessions on this honeypot that ran each
// program, matching the stats page's command board methodology.
func (s *Store) honeypotTopCommands(ctx context.Context, whereSQL string, args []any) ([]StatRow, error) {
	q := `
		SELECT s.id, '', e.input FROM events e JOIN sessions s ON s.id = e.session_id
		WHERE ` + whereSQL + ` AND e.kind IN ('cmd', 'exec')
		UNION ALL
		SELECT s.id, s.auth_method, s.login_command FROM sessions s
		WHERE ` + whereSQL + ` AND s.login_command != ''
		ORDER BY 1`
	qArgs := make([]any, 0, len(args)*2)
	qArgs = append(qArgs, args...)
	qArgs = append(qArgs, args...)
	rows, err := s.rdb.QueryContext(ctx, q, qArgs...)
	if err != nil {
		return nil, fmt.Errorf("honeypot top commands: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	progs := map[string]int64{}
	seen := map[string]bool{}
	var current string
	for rows.Next() {
		var id, method, line string
		if err := rows.Scan(&id, &method, &line); err != nil {
			return nil, fmt.Errorf("scan honeypot command: %w", err)
		}
		if p := SessionProto(method); method != "" && p != "ssh" && p != "telnet" {
			continue
		}
		if id != current {
			current = id
			clear(seen)
		}
		for _, c := range commandUses(line) {
			if !seen[c.program] {
				seen[c.program] = true
				progs[c.program]++
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("honeypot top commands: %w", err)
	}
	return topRows(progs, "/sessions?q="), nil
}
