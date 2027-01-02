// Package store persists confuSSHion sessions, events, authentication
// attempts, per-IP VFS overlays, deduplicated file blobs, and cached LLM
// responses in SQLite.
//
// All timestamps are stored as UTC Unix seconds. When opened with an empty
// path, the store runs in memory.
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	_ "modernc.org/sqlite" // register pure-Go sqlite driver
)

// Node kind constants stored in the nodes table.
const (
	KindFile     = 1
	KindDir      = 2
	KindSymlink  = 3
	KindWhiteout = 4
)

// DefaultOverlayTTL is how long an idle per-IP overlay is retained before
// expiration.
const DefaultOverlayTTL = 30 * 24 * time.Hour

const schema = `
CREATE TABLE IF NOT EXISTS blobs (
	sha256   BLOB PRIMARY KEY,
	size     INTEGER NOT NULL,
	data     BLOB NOT NULL,
	seen_at  INTEGER NOT NULL,
	verdict  TEXT
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS overlays (
	env       TEXT NOT NULL,
	ip        TEXT NOT NULL,
	last_used INTEGER NOT NULL,
	PRIMARY KEY (env, ip)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS nodes (
	env    TEXT NOT NULL,
	ip     TEXT NOT NULL,
	path   TEXT NOT NULL,
	kind   INTEGER NOT NULL,
	mode   INTEGER NOT NULL,
	uid    INTEGER NOT NULL,
	gid    INTEGER NOT NULL,
	mtime  INTEGER NOT NULL,
	target TEXT,
	sha256 BLOB REFERENCES blobs,
	PRIMARY KEY (env, ip, path)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS sessions (
	sid            TEXT PRIMARY KEY,
	env            TEXT NOT NULL,
	hostname       TEXT NOT NULL,
	os             TEXT NOT NULL,
	arch           TEXT NOT NULL,
	user           TEXT NOT NULL,
	auth_user      TEXT NOT NULL DEFAULT '',
	auth_method    TEXT NOT NULL DEFAULT '',
	password       TEXT NOT NULL DEFAULT '',
	public_key     TEXT NOT NULL DEFAULT '',
	client_version TEXT NOT NULL DEFAULT '',
	remote_addr    TEXT NOT NULL,
	remote_ip      TEXT NOT NULL,
	local_addr     TEXT NOT NULL,
	login_command  TEXT NOT NULL DEFAULT '',
	start_time     INTEGER NOT NULL,
	end_time       INTEGER NOT NULL DEFAULT 0,
	llm_calls       INTEGER NOT NULL DEFAULT 0,
	rx_bytes        INTEGER NOT NULL DEFAULT 0,
	tx_bytes        INTEGER NOT NULL DEFAULT 0,
	keystrokes_json TEXT NOT NULL DEFAULT ''
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS events (
	id        INTEGER PRIMARY KEY AUTOINCREMENT,
	sid       TEXT NOT NULL REFERENCES sessions(sid) ON DELETE CASCADE,
	ts        INTEGER NOT NULL,
	kind      TEXT NOT NULL,
	input     TEXT NOT NULL DEFAULT '',
	output    TEXT NOT NULL DEFAULT '',
	exit_code INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_sid ON events(sid, id);

CREATE TABLE IF NOT EXISTS auth_attempts (
	id             INTEGER PRIMARY KEY AUTOINCREMENT,
	ts             INTEGER NOT NULL,
	sid            TEXT NOT NULL,
	remote_ip      TEXT NOT NULL,
	user           TEXT NOT NULL,
	method         TEXT NOT NULL,
	secret         TEXT NOT NULL DEFAULT '',
	client_version TEXT NOT NULL DEFAULT '',
	accepted       INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_auth_attempts_ip_accepted ON auth_attempts(remote_ip, accepted, id);

CREATE TABLE IF NOT EXISTS session_connections (
	sid TEXT PRIMARY KEY REFERENCES sessions(sid) ON DELETE CASCADE,
	connection_id TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ssh_requests (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts INTEGER NOT NULL,
	connection_id TEXT NOT NULL,
	type TEXT NOT NULL,
	value TEXT NOT NULL,
	payload BLOB NOT NULL,
	want_reply INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ssh_requests_connection ON ssh_requests(connection_id, id);

CREATE TABLE IF NOT EXISTS llm_cache (
	cache_key  TEXT PRIMARY KEY,
	response   TEXT NOT NULL,
	created_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS llm_fallbacks (
	id             INTEGER PRIMARY KEY AUTOINCREMENT,
	sid            TEXT NOT NULL REFERENCES sessions(sid) ON DELETE CASCADE,
	ts             INTEGER NOT NULL,
	path           TEXT NOT NULL,
	args           TEXT NOT NULL DEFAULT '',
	command        TEXT NOT NULL DEFAULT '',
	is_base_binary INTEGER NOT NULL DEFAULT 0,
	cached         INTEGER NOT NULL DEFAULT 0,
	elapsed_ms     INTEGER NOT NULL DEFAULT 0,
	exit_code      INTEGER NOT NULL DEFAULT 0,
	stdout         TEXT NOT NULL DEFAULT '',
	stderr         TEXT NOT NULL DEFAULT '',
	error          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_llm_fallbacks_sid ON llm_fallbacks(sid, id);

CREATE TABLE IF NOT EXISTS shell_unsupported (
	id      INTEGER PRIMARY KEY AUTOINCREMENT,
	sid     TEXT NOT NULL REFERENCES sessions(sid) ON DELETE CASCADE,
	ts      INTEGER NOT NULL,
	kind    TEXT NOT NULL,
	detail  TEXT NOT NULL DEFAULT '',
	command TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_shell_unsupported_sid ON shell_unsupported(sid, id);

CREATE TABLE IF NOT EXISTS sample_refs (
	id      INTEGER PRIMARY KEY AUTOINCREMENT,
	sha256  BLOB NOT NULL REFERENCES blobs(sha256) ON DELETE CASCADE,
	sid     TEXT NOT NULL,
	ts      INTEGER NOT NULL,
	op      TEXT NOT NULL,
	path    TEXT NOT NULL,
	command TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sample_refs_sha256 ON sample_refs(sha256, id);
CREATE INDEX IF NOT EXISTS idx_sample_refs_sid ON sample_refs(sid, id);

CREATE TABLE IF NOT EXISTS sync_state (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS session_sync (
	sid       TEXT PRIMARY KEY REFERENCES sessions(sid) ON DELETE CASCADE,
	synced_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS ip_passwords (
	remote_ip  TEXT NOT NULL,
	user       TEXT NOT NULL,
	password   TEXT NOT NULL,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (remote_ip, user)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS planted_keys (
	remote_ip  TEXT NOT NULL,
	path       TEXT NOT NULL,
	user       TEXT NOT NULL,
	pubkey     TEXT NOT NULL,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (remote_ip, path, pubkey)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_planted_keys_pubkey ON planted_keys(pubkey, user);

CREATE TABLE IF NOT EXISTS request_records (
	id               INTEGER PRIMARY KEY AUTOINCREMENT,
	ts               INTEGER NOT NULL,
	protocol         TEXT NOT NULL,
	env              TEXT NOT NULL DEFAULT '',
	hostname         TEXT NOT NULL DEFAULT '',
	os               TEXT NOT NULL DEFAULT '',
	arch             TEXT NOT NULL DEFAULT '',
	remote_addr      TEXT NOT NULL DEFAULT '',
	remote_ip        TEXT NOT NULL DEFAULT '',
	local_addr       TEXT NOT NULL DEFAULT '',
	port             INTEGER NOT NULL DEFAULT 0,
	method           TEXT NOT NULL DEFAULT '',
	target           TEXT NOT NULL DEFAULT '',
	host             TEXT NOT NULL DEFAULT '',
	user_agent       TEXT NOT NULL DEFAULT '',
	headers_json     TEXT NOT NULL DEFAULT '{}',
	body              BLOB NOT NULL DEFAULT X'',
	body_bytes       INTEGER NOT NULL DEFAULT 0,
	body_complete    INTEGER NOT NULL DEFAULT 1,
	status           INTEGER NOT NULL DEFAULT 0,
	response_bytes   INTEGER NOT NULL DEFAULT 0,
	response_headers TEXT NOT NULL DEFAULT '',
	response_preview TEXT NOT NULL DEFAULT '',
	disposition      TEXT NOT NULL DEFAULT '',
	session_sid      TEXT NOT NULL DEFAULT '',
	synced_at        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_request_records_sync ON request_records(synced_at, id);
`

// Store wraps a SQLite database holding honeypot state.
type Store struct {
	db *sql.DB
}

// Session describes one SSH session.
type Session struct {
	StartTime     time.Time
	EndTime       time.Time
	SID           string
	Env           string
	Hostname      string
	OS            string
	Arch          string
	User          string
	AuthUser      string
	AuthMethod    string
	Password      string
	PublicKey     string
	ClientVersion string
	RemoteAddr    string
	RemoteIP      string
	LocalAddr     string
	LoginCommand  string
	Keystrokes    string
	Events        []Event
	RXBytes       int64
	TXBytes       int64
	LLMCalls      int
}

// Event describes one recorded event inside a session.
type Event struct {
	TS       time.Time
	SID      string
	Kind     string
	Input    string
	Output   string
	ID       int64
	ExitCode int
}

// LLMFallback records one command execution handled by the LLM fallback
// (either served from llm_cache or via a live LLM request).
type LLMFallback struct {
	TS           time.Time
	SID          string
	Path         string
	Args         string
	Command      string
	Stdout       string
	Stderr       string
	Error        string
	ID           int64
	ElapsedMS    int64
	ExitCode     int
	IsBaseBinary bool
	Cached       bool
}

// ShellUnsupported records one shell syntax/feature construct encountered that
// the evaluator does not yet handle (from shell.Shell.OnUnsupported).
type ShellUnsupported struct {
	TS      time.Time
	SID     string
	Kind    string
	Detail  string
	Command string
	ID      int64
}

// AuthAttempt describes a login attempt (password, keyboard-interactive, or
// public key).
type AuthAttempt struct {
	TS            time.Time
	SID           string
	RemoteIP      string
	User          string
	Method        string
	Secret        string
	ClientVersion string
	ID            int64
	Accepted      bool
}

// Blob describes a deduplicated captured file stored by SHA-256.
type Blob struct {
	SeenAt  time.Time
	Verdict string
	SHA256  []byte
	Data    []byte
	Refs    []SampleRef
	Size    int64
}

// HexSHA256 returns the lowercase hex digest of the blob.
func (b Blob) HexSHA256() string {
	return hex.EncodeToString(b.SHA256)
}

// OpPartial is the SampleRef operation of a write cut short by a lost
// connection. The blob is a fragment, so it must not be shared as a sample of
// the whole file.
const OpPartial = "partial"

// SampleRef associates a captured blob with a session, file operation
// ("write", OpPartial, "read", "scp", "sftp"), path, and the command that
// referenced it.
type SampleRef struct {
	TS      time.Time
	SID     string
	Op      string
	Path    string
	Command string
	SHA256  []byte
	ID      int64
}

// HexSHA256 returns the lowercase hex digest of the referenced blob.
func (r SampleRef) HexSHA256() string {
	return hex.EncodeToString(r.SHA256)
}

// Node describes one persisted overlay entry for an (env, ip) pair.
type Node struct {
	MTime  time.Time
	Path   string
	Target string
	SHA256 []byte
	Data   []byte
	Kind   int
	Mode   uint32
	UID    int
	GID    int
}

// Open opens or creates the SQLite database at dbPath. An empty dbPath opens
// an in-memory database.
func Open(ctx context.Context, dbPath string) (*Store, error) {
	dsn := dbPath
	inMem := dsn == ""
	if inMem {
		dsn = ":memory:"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", dsn, err)
	}
	// SQLite handles concurrent writers cleanly with a single pooled connection
	// (and :memory: requires a single connection to share state).
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
	}
	if !inMem {
		pragmas = append(pragmas, "PRAGMA journal_mode = WAL;")
	}
	for _, pragma := range pragmas {
		if _, err := db.ExecContext(ctx, pragma); err != nil {
			return nil, errors.Join(fmt.Errorf("exec %s: %w", pragma, err), db.Close())
		}
	}
	if _, err := db.ExecContext(ctx, schema); err != nil {
		return nil, errors.Join(fmt.Errorf("init schema: %w", err), db.Close())
	}
	if err := ensureSessionColumns(ctx, db); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return &Store{db: db}, nil
}

func ensureSessionColumns(ctx context.Context, db *sql.DB) error {
	cols, err := listSessionColumns(ctx, db)
	if err != nil {
		return err
	}
	for _, col := range []struct {
		name string
		ddl  string
	}{
		{"rx_bytes", `ALTER TABLE sessions ADD COLUMN rx_bytes INTEGER NOT NULL DEFAULT 0`},
		{"tx_bytes", `ALTER TABLE sessions ADD COLUMN tx_bytes INTEGER NOT NULL DEFAULT 0`},
		{"keystrokes_json", `ALTER TABLE sessions ADD COLUMN keystrokes_json TEXT NOT NULL DEFAULT ''`},
	} {
		if !cols[col.name] {
			if _, err := db.ExecContext(ctx, col.ddl); err != nil {
				return fmt.Errorf("migrate sessions.%s: %w", col.name, err)
			}
		}
	}
	return nil
}

func listSessionColumns(ctx context.Context, db *sql.DB) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(sessions)`)
	if err != nil {
		return nil, fmt.Errorf("inspect sessions columns: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only pragma query

	cols := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return nil, fmt.Errorf("scan sessions column: %w", err)
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sessions columns: %w", err)
	}
	return cols, nil
}

// Close closes the database.
func (s *Store) Close() error {
	return s.db.Close()
}

// SaveSession inserts or updates a session record.
func (s *Store) SaveSession(ctx context.Context, sess *Session) error {
	var endSec int64
	if !sess.EndTime.IsZero() {
		endSec = sess.EndTime.UTC().Unix()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sessions (
			sid, env, hostname, os, arch, user, auth_user, auth_method, password,
			public_key, client_version, remote_addr, remote_ip, local_addr,
			login_command, start_time, end_time, llm_calls, rx_bytes, tx_bytes, keystrokes_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(sid) DO UPDATE SET
			auth_user = excluded.auth_user,
			auth_method = excluded.auth_method,
			password = excluded.password,
			public_key = excluded.public_key,
			client_version = excluded.client_version,
			end_time = excluded.end_time,
			llm_calls = excluded.llm_calls,
			rx_bytes = excluded.rx_bytes,
			tx_bytes = excluded.tx_bytes,
			keystrokes_json = CASE WHEN excluded.keystrokes_json != '' THEN excluded.keystrokes_json ELSE sessions.keystrokes_json END`,
		sess.SID, sess.Env, sess.Hostname, sess.OS, sess.Arch, sess.User,
		sess.AuthUser, sess.AuthMethod, sess.Password, sess.PublicKey,
		sess.ClientVersion, sess.RemoteAddr, sess.RemoteIP, sess.LocalAddr,
		sess.LoginCommand, sess.StartTime.UTC().Unix(), endSec, sess.LLMCalls,
		sess.RXBytes, sess.TXBytes, sess.Keystrokes,
	)
	if err != nil {
		return fmt.Errorf("save session %s: %w", sess.SID, err)
	}
	return nil
}

// GetSession returns the session and its events.
func (s *Store) GetSession(ctx context.Context, sid string) (*Session, error) {
	var sess Session
	var startSec, endSec int64
	err := s.db.QueryRowContext(ctx, `
		SELECT sid, env, hostname, os, arch, user, auth_user, auth_method, password,
		       public_key, client_version, remote_addr, remote_ip, local_addr,
		       login_command, start_time, end_time, llm_calls, rx_bytes, tx_bytes, keystrokes_json
		FROM sessions WHERE sid = ?`, sid).Scan(
		&sess.SID, &sess.Env, &sess.Hostname, &sess.OS, &sess.Arch, &sess.User,
		&sess.AuthUser, &sess.AuthMethod, &sess.Password, &sess.PublicKey,
		&sess.ClientVersion, &sess.RemoteAddr, &sess.RemoteIP, &sess.LocalAddr,
		&sess.LoginCommand, &startSec, &endSec, &sess.LLMCalls,
		&sess.RXBytes, &sess.TXBytes, &sess.Keystrokes,
	)
	if err != nil {
		return nil, fmt.Errorf("get session %s: %w", sid, err)
	}
	sess.StartTime = time.Unix(startSec, 0).UTC()
	if endSec > 0 {
		sess.EndTime = time.Unix(endSec, 0).UTC()
	}
	events, err := s.ListEvents(ctx, sid)
	if err != nil {
		return nil, err
	}
	sess.Events = events
	return &sess, nil
}

// ListSessions returns up to limit sessions ordered newest first.
func (s *Store) ListSessions(ctx context.Context, limit int) ([]*Session, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT sid, env, hostname, os, arch, user, auth_user, auth_method, password,
		       public_key, client_version, remote_addr, remote_ip, local_addr,
		       login_command, start_time, end_time, llm_calls, rx_bytes, tx_bytes, keystrokes_json
		FROM sessions ORDER BY start_time DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []*Session
	for rows.Next() {
		var sess Session
		var startSec, endSec int64
		err = rows.Scan(
			&sess.SID, &sess.Env, &sess.Hostname, &sess.OS, &sess.Arch, &sess.User,
			&sess.AuthUser, &sess.AuthMethod, &sess.Password, &sess.PublicKey,
			&sess.ClientVersion, &sess.RemoteAddr, &sess.RemoteIP, &sess.LocalAddr,
			&sess.LoginCommand, &startSec, &endSec, &sess.LLMCalls,
			&sess.RXBytes, &sess.TXBytes, &sess.Keystrokes,
		)
		if err != nil {
			return nil, fmt.Errorf("scan session: %w", err)
		}
		sess.StartTime = time.Unix(startSec, 0).UTC()
		if endSec > 0 {
			sess.EndTime = time.Unix(endSec, 0).UTC()
		}
		out = append(out, &sess)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sessions: %w", err)
	}
	return out, nil
}

// AppendEvent appends an event to a session.
func (s *Store) AppendEvent(ctx context.Context, ev *Event) error {
	ts := ev.TS
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO events (sid, ts, kind, input, output, exit_code)
		VALUES (?, ?, ?, ?, ?, ?)`,
		ev.SID, ts.UTC().Unix(), ev.Kind, ev.Input, ev.Output, ev.ExitCode,
	)
	if err != nil {
		return fmt.Errorf("append event: %w", err)
	}
	if id, idErr := res.LastInsertId(); idErr == nil {
		ev.ID = id
	}
	return nil
}

// ListEvents returns all events for sid in chronological order.
func (s *Store) ListEvents(ctx context.Context, sid string) ([]Event, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, sid, ts, kind, input, output, exit_code
		FROM events WHERE sid = ? ORDER BY id ASC`, sid)
	if err != nil {
		return nil, fmt.Errorf("list events: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []Event
	for rows.Next() {
		var ev Event
		var tsSec int64
		if err := rows.Scan(&ev.ID, &ev.SID, &tsSec, &ev.Kind, &ev.Input, &ev.Output, &ev.ExitCode); err != nil {
			return nil, fmt.Errorf("scan event: %w", err)
		}
		ev.TS = time.Unix(tsSec, 0).UTC()
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate events: %w", err)
	}
	return out, nil
}

// RecordAuth records an authentication attempt.
func (s *Store) RecordAuth(ctx context.Context, attempt *AuthAttempt) error {
	ts := attempt.TS
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	accepted := 0
	if attempt.Accepted {
		accepted = 1
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO auth_attempts (ts, sid, remote_ip, user, method, secret, client_version, accepted)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		ts.UTC().Unix(), attempt.SID, attempt.RemoteIP, attempt.User,
		attempt.Method, attempt.Secret, attempt.ClientVersion, accepted,
	)
	if err != nil {
		return fmt.Errorf("record auth: %w", err)
	}
	return nil
}

// AcceptedCred identifies the first accepted credential for a remote IP.
type AcceptedCred struct {
	TS     time.Time
	User   string
	Method string
	Secret string
}

// FirstAcceptedCred returns the first username, auth method, and secret
// accepted from remoteIP over SSH or telnet since the last persona rotation
// (other services record methods such as "pgsql/password"), or a zero
// AcceptedCred if none has been accepted yet.
func (s *Store) FirstAcceptedCred(ctx context.Context, remoteIP string) (AcceptedCred, error) {
	var minID int64
	if raw, err := s.GetSyncState(ctx, "auth_lock_after_id"); err == nil && raw != "" {
		if parsed, parseErr := strconv.ParseInt(raw, 10, 64); parseErr == nil {
			minID = parsed
		}
	}
	var cred AcceptedCred
	var tsUnix int64
	err := s.db.QueryRowContext(ctx, `
		SELECT ts, user, method, secret FROM auth_attempts
		WHERE remote_ip = ? AND accepted = 1 AND user != '' AND id > ? AND method NOT LIKE '%/%'
		ORDER BY id ASC
		LIMIT 1`, remoteIP, minID,
	).Scan(&tsUnix, &cred.User, &cred.Method, &cred.Secret)
	if errors.Is(err, sql.ErrNoRows) {
		return AcceptedCred{}, nil
	}
	if err != nil {
		return AcceptedCred{}, fmt.Errorf("first accepted cred: %w", err)
	}
	if tsUnix > 0 {
		cred.TS = time.Unix(tsUnix, 0).UTC()
	}
	return cred, nil
}

// SetIPPassword persists a password change made inside a session from remoteIP
// (e.g. via chpasswd, passwd, or net user) so subsequent logins from remoteIP
// enforce the updated password across restarts until the next persona rotation.
func (s *Store) SetIPPassword(ctx context.Context, remoteIP, user, password string) error {
	if remoteIP == "" || user == "" || password == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO ip_passwords (remote_ip, user, password, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(remote_ip, user) DO UPDATE SET
			password = excluded.password,
			updated_at = excluded.updated_at`,
		remoteIP, user, password, time.Now().UTC().Unix(),
	)
	if err != nil {
		return fmt.Errorf("set ip password: %w", err)
	}
	return nil
}

// LookupIPPassword returns the updated password set for (remoteIP, user), if any.
func (s *Store) LookupIPPassword(ctx context.Context, remoteIP, user string) (password string, found bool, err error) {
	if remoteIP == "" || user == "" {
		return "", false, nil
	}
	err = s.db.QueryRowContext(ctx, `
		SELECT password FROM ip_passwords
		WHERE remote_ip = ? AND user = ?`,
		remoteIP, user,
	).Scan(&password)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("lookup ip password: %w", err)
	}
	return password, true, nil
}

// ClearIPPasswords removes all persisted per-IP password overrides.
func (s *Store) ClearIPPasswords(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM ip_passwords`); err != nil {
		return fmt.Errorf("clear ip passwords: %w", err)
	}
	return nil
}

// ReplacePlantedKeys replaces the set of authorized SSH public keys recorded
// for (remoteIP, keyPath) with pubkeys (or deletes them when pubkeys is empty).
func (s *Store) ReplacePlantedKeys(ctx context.Context, remoteIP, keyPath, user string, pubkeys []string) error {
	if remoteIP == "" || keyPath == "" {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin replace planted keys: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit

	if _, err := tx.ExecContext(ctx, `DELETE FROM planted_keys WHERE remote_ip = ? AND path = ?`, remoteIP, keyPath); err != nil {
		return fmt.Errorf("delete planted keys: %w", err)
	}
	now := time.Now().UTC().Unix()
	for _, pk := range pubkeys {
		if pk == "" {
			continue
		}
		_, err := tx.ExecContext(ctx, `
			INSERT OR REPLACE INTO planted_keys (remote_ip, path, user, pubkey, updated_at)
			VALUES (?, ?, ?, ?, ?)`,
			remoteIP, keyPath, user, pk, now,
		)
		if err != nil {
			return fmt.Errorf("insert planted key: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit planted keys: %w", err)
	}
	return nil
}

// HasPlantedKey reports whether pubkey was planted into an authorized_keys
// file applicable to user (case-insensitive) since the last persona rotation.
func (s *Store) HasPlantedKey(ctx context.Context, user, pubkey string) (bool, error) {
	if pubkey == "" {
		return false, nil
	}
	var one int
	err := s.db.QueryRowContext(ctx, `
		SELECT 1 FROM planted_keys
		WHERE pubkey = ? AND (user = '' OR LOWER(user) = LOWER(?))
		LIMIT 1`,
		pubkey, user,
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lookup planted key: %w", err)
	}
	return true, nil
}

// ClearPlantedKeys removes all persisted planted SSH public keys.
func (s *Store) ClearPlantedKeys(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM planted_keys`); err != nil {
		return fmt.Errorf("clear planted keys: %w", err)
	}
	return nil
}

// ListAuthAttempts returns authentication attempts recorded for sid.
func (s *Store) ListAuthAttempts(ctx context.Context, sid string) ([]AuthAttempt, error) {
	query := `
		SELECT id, ts, sid, remote_ip, user, method, secret, client_version, accepted
		FROM auth_attempts`
	var args []any
	if sid != "" {
		query += ` WHERE sid = ?`
		args = append(args, sid)
	}
	if sid == "" {
		query += ` ORDER BY id DESC`
	} else {
		query += ` ORDER BY id ASC`
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list auth attempts: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []AuthAttempt
	for rows.Next() {
		var att AuthAttempt
		var tsSec int64
		var acc int
		if err := rows.Scan(&att.ID, &tsSec, &att.SID, &att.RemoteIP, &att.User, &att.Method, &att.Secret, &att.ClientVersion, &acc); err != nil {
			return nil, fmt.Errorf("scan auth attempt: %w", err)
		}
		att.TS = time.Unix(tsSec, 0).UTC()
		att.Accepted = acc != 0
		out = append(out, att)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate auth attempts: %w", err)
	}
	return out, nil
}

// PutBlob deduplicates data by SHA-256 and stores it in the blobs table,
// returning its digest and whether this is the first time the blob was seen.
func (s *Store) PutBlob(ctx context.Context, data []byte, seenAt time.Time) (digest []byte, inserted bool, err error) {
	if seenAt.IsZero() {
		seenAt = time.Now().UTC()
	}
	if data == nil {
		data = []byte{}
	}
	sum := sha256.Sum256(data)
	digest = sum[:]
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO blobs (sha256, size, data, seen_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(sha256) DO NOTHING`,
		digest, len(data), data, seenAt.UTC().Unix(),
	)
	if err != nil {
		return nil, false, fmt.Errorf("put blob: %w", err)
	}
	n, _ := res.RowsAffected() //nolint:errcheck // sqlite always supports RowsAffected
	return digest, n > 0, nil
}

// GetBlob retrieves a blob by raw SHA-256 bytes.
func (s *Store) GetBlob(ctx context.Context, digest []byte) (*Blob, error) {
	var blob Blob
	var seenSec int64
	var verdict sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT sha256, size, data, seen_at, verdict
		FROM blobs WHERE sha256 = ?`, digest).Scan(
		&blob.SHA256, &blob.Size, &blob.Data, &seenSec, &verdict,
	)
	if err != nil {
		return nil, fmt.Errorf("get blob: %w", err)
	}
	blob.SeenAt = time.Unix(seenSec, 0).UTC()
	blob.Verdict = verdict.String
	return &blob, nil
}

// SetBlobVerdict stores a JSON verdict string on a blob.
func (s *Store) SetBlobVerdict(ctx context.Context, digest []byte, verdict string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE blobs SET verdict = ? WHERE sha256 = ?`, verdict, digest)
	if err != nil {
		return fmt.Errorf("set blob verdict: %w", err)
	}
	return nil
}

// ListBlobs returns captured blobs ordered newest first (without loading blob
// data payloads).
func (s *Store) ListBlobs(ctx context.Context, limit int) ([]Blob, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT sha256, size, seen_at, verdict
		FROM blobs ORDER BY seen_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list blobs: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []Blob
	for rows.Next() {
		var blob Blob
		var seenSec int64
		var verdict sql.NullString
		if err := rows.Scan(&blob.SHA256, &blob.Size, &seenSec, &verdict); err != nil {
			return nil, fmt.Errorf("scan blob: %w", err)
		}
		blob.SeenAt = time.Unix(seenSec, 0).UTC()
		blob.Verdict = verdict.String
		out = append(out, blob)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate blobs: %w", err)
	}
	_ = rows.Close() //nolint:errcheck // release single sqlite conn before nested queries
	for i := range out {
		refs, refErr := s.ListSampleRefsByHash(ctx, out[i].SHA256)
		if refErr != nil {
			return nil, refErr
		}
		out[i].Refs = refs
	}
	return out, nil
}

// PendingBlob identifies a dropped blob that does not yet have a final
// Atomdrift verdict in the local store.
type PendingBlob struct {
	SHA256 []byte
	Path   string
	Size   int64
}

// ListPendingVerdictBlobs returns dropped blobs larger than minSize bytes that
// have no stored verdict (or a transient unanalyzed/unavailable verdict),
// newest first, without loading their payload bytes.
func (s *Store) ListPendingVerdictBlobs(ctx context.Context, minSize, limit int) ([]PendingBlob, error) {
	if limit <= 0 {
		limit = 128
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT b.sha256, b.size,
		       COALESCE((SELECT r.path FROM sample_refs r
		                 WHERE r.sha256 = b.sha256 AND r.op != 'read'
		                 ORDER BY r.id DESC LIMIT 1), '')
		FROM blobs b
		WHERE b.size > ?
		  AND (b.verdict IS NULL OR b.verdict = ''
		       OR b.verdict LIKE '%"status":"unanalyzed"%'
		       OR b.verdict LIKE '%"status":"unavailable"%')
		  AND EXISTS (SELECT 1 FROM sample_refs r WHERE r.sha256 = b.sha256 AND r.op != 'read')
		ORDER BY b.seen_at DESC
		LIMIT ?`, minSize, limit)
	if err != nil {
		return nil, fmt.Errorf("list pending verdict blobs: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []PendingBlob
	for rows.Next() {
		var pb PendingBlob
		if err := rows.Scan(&pb.SHA256, &pb.Size, &pb.Path); err != nil {
			return nil, fmt.Errorf("scan pending blob: %w", err)
		}
		out = append(out, pb)
	}
	return out, rows.Err()
}

// RecordSampleRef records an association between a blob digest and a command
// or transfer that created or read it.
func (s *Store) RecordSampleRef(ctx context.Context, ref *SampleRef) error {
	ts := ref.TS
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sample_refs (sha256, sid, ts, op, path, command)
		VALUES (?, ?, ?, ?, ?, ?)`,
		ref.SHA256, ref.SID, ts.UTC().Unix(), ref.Op, ref.Path, ref.Command,
	)
	if err != nil {
		return fmt.Errorf("record sample ref: %w", err)
	}
	return nil
}

// HasSampleWrite reports whether digest has been recorded as a written sample,
// whole or partial.
func (s *Store) HasSampleWrite(ctx context.Context, digest []byte) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM sample_refs WHERE sha256 = ? AND op IN ('write', ?) LIMIT 1`, digest, OpPartial,
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check sample write %x: %w", digest, err)
	}
	return true, nil
}

// ListSampleRefsByHash returns all recorded command/transfer references for a
// blob digest in chronological order.
func (s *Store) ListSampleRefsByHash(ctx context.Context, digest []byte) ([]SampleRef, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, sha256, sid, ts, op, path, command
		FROM sample_refs WHERE sha256 = ? ORDER BY id ASC`, digest)
	if err != nil {
		return nil, fmt.Errorf("list sample refs by hash: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	return scanSampleRefs(rows)
}

// ListSampleRefsBySession returns all recorded sample references for a session.
func (s *Store) ListSampleRefsBySession(ctx context.Context, sid string) ([]SampleRef, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, sha256, sid, ts, op, path, command
		FROM sample_refs WHERE sid = ? ORDER BY id ASC`, sid)
	if err != nil {
		return nil, fmt.Errorf("list sample refs by session: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	return scanSampleRefs(rows)
}

func scanSampleRefs(rows *sql.Rows) ([]SampleRef, error) {
	var out []SampleRef
	for rows.Next() {
		var ref SampleRef
		var tsSec int64
		err := rows.Scan(&ref.ID, &ref.SHA256, &ref.SID, &tsSec, &ref.Op, &ref.Path, &ref.Command)
		if err != nil {
			return nil, fmt.Errorf("scan sample ref: %w", err)
		}
		ref.TS = time.Unix(tsSec, 0).UTC()
		out = append(out, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sample refs: %w", err)
	}
	return out, nil
}

// SaveNode persists one overlay entry for (env, ip), deduplicating regular
// file contents into blobs and updating the overlay's last-used timestamp.
func (s *Store) SaveNode(ctx context.Context, env, ip string, node *Node) error {
	now := time.Now().UTC()
	var digest []byte
	if node.Kind == KindFile {
		var err error
		digest, _, err = s.PutBlob(ctx, node.Data, now)
		if err != nil {
			return err
		}
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO overlays (env, ip, last_used) VALUES (?, ?, ?)
		ON CONFLICT(env, ip) DO UPDATE SET last_used = excluded.last_used`,
		env, ip, now.Unix(),
	)
	if err != nil {
		return fmt.Errorf("touch overlay: %w", err)
	}

	mtime := node.MTime
	if mtime.IsZero() {
		mtime = now
	}
	var target sql.NullString
	if node.Target != "" {
		target = sql.NullString{String: node.Target, Valid: true}
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO nodes (env, ip, path, kind, mode, uid, gid, mtime, target, sha256)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(env, ip, path) DO UPDATE SET
			kind = excluded.kind,
			mode = excluded.mode,
			uid = excluded.uid,
			gid = excluded.gid,
			mtime = excluded.mtime,
			target = excluded.target,
			sha256 = excluded.sha256`,
		env, ip, node.Path, node.Kind, node.Mode, node.UID, node.GID,
		mtime.UTC().Unix(), target, digest,
	)
	if err != nil {
		return fmt.Errorf("save node %s: %w", node.Path, err)
	}
	return nil
}

// DeleteNode removes an overlay entry for (env, ip, path).
func (s *Store) DeleteNode(ctx context.Context, env, ip, p string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM nodes WHERE env = ? AND ip = ? AND path = ?`, env, ip, p)
	if err != nil {
		return fmt.Errorf("delete node %s: %w", p, err)
	}
	return nil
}

// LoadNodes loads all persisted overlay entries for (env, ip) and updates the
// overlay's last-used timestamp. Files with the same content share its Data.
func (s *Store) LoadNodes(ctx context.Context, env, ip string) ([]Node, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT n.path, n.kind, n.mode, n.uid, n.gid, n.mtime, n.target, n.sha256, b.data
		FROM nodes n
		LEFT JOIN blobs b ON n.sha256 = b.sha256
		WHERE n.env = ? AND n.ip = ?
		ORDER BY n.path ASC`, env, ip)
	if err != nil {
		return nil, fmt.Errorf("load nodes: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []Node
	contents := make(map[string][]byte) // by SHA-256
	for rows.Next() {
		var node Node
		var mtimeSec int64
		var target sql.NullString
		err = rows.Scan(
			&node.Path, &node.Kind, &node.Mode, &node.UID, &node.GID,
			&mtimeSec, &target, &node.SHA256, &node.Data,
		)
		if err != nil {
			return nil, fmt.Errorf("scan node: %w", err)
		}
		if data, ok := contents[string(node.SHA256)]; ok {
			node.Data = data
		} else if len(node.SHA256) > 0 {
			contents[string(node.SHA256)] = node.Data
		}
		node.MTime = time.Unix(mtimeSec, 0).UTC()
		node.Target = target.String
		out = append(out, node)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate nodes: %w", err)
	}
	if len(out) > 0 {
		_, err = s.db.ExecContext(ctx, `UPDATE overlays SET last_used = ? WHERE env = ? AND ip = ?`,
			time.Now().UTC().Unix(), env, ip)
		if err != nil {
			return nil, fmt.Errorf("touch overlay: %w", err)
		}
	}
	return out, nil
}

// ExpireOverlays deletes overlays (and their nodes) not used since cutoff.
// Blobs remain retained for analysis/history.
func (s *Store) ExpireOverlays(ctx context.Context, cutoff time.Time) (int64, error) {
	cutSec := cutoff.UTC().Unix()
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM nodes WHERE (env, ip) IN (
			SELECT env, ip FROM overlays WHERE last_used < ?
		)`, cutSec)
	if err != nil {
		return 0, fmt.Errorf("expire overlay nodes: %w", err)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM overlays WHERE last_used < ?`, cutSec)
	if err != nil {
		return 0, fmt.Errorf("expire overlays: %w", err)
	}
	n, _ := res.RowsAffected() //nolint:errcheck // sqlite always supports RowsAffected
	return n, nil
}

// ClearOverlays removes all persisted per-IP filesystem overlays and nodes
// while retaining blobs, sessions, events, and audit history.
func (s *Store) ClearOverlays(ctx context.Context) (int64, error) {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM nodes`); err != nil {
		return 0, fmt.Errorf("clear overlay nodes: %w", err)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM overlays`)
	if err != nil {
		return 0, fmt.Errorf("clear overlays: %w", err)
	}
	n, _ := res.RowsAffected() //nolint:errcheck // sqlite always supports RowsAffected
	return n, nil
}

// SyncPersonaState records activePersona in sync_state and, when the persona
// has changed from a previously recorded one, clears persisted filesystem
// overlays and advances auth_lock_since so returning attackers see a clean
// filesystem and fresh auth state for the new OS. Reboots under the same
// persona preserve overlays and auth locks.
func (s *Store) SyncPersonaState(ctx context.Context, activePersona string) (changed bool, cleared int64, err error) {
	if activePersona == "" {
		return false, 0, nil
	}
	prev, err := s.GetSyncState(ctx, "active_persona")
	if err != nil {
		return false, 0, err
	}
	if prev == activePersona {
		return false, 0, nil
	}
	if prev != "" {
		cleared, err = s.ClearOverlays(ctx)
		if err != nil {
			return false, 0, err
		}
		if err := s.ClearIPPasswords(ctx); err != nil {
			return false, 0, err
		}
		if err := s.ClearPlantedKeys(ctx); err != nil {
			return false, 0, err
		}
		var maxAuthID int64
		if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM auth_attempts`).Scan(&maxAuthID); err != nil {
			return false, 0, fmt.Errorf("find latest auth attempt: %w", err)
		}
		if err := s.SetSyncState(ctx, "auth_lock_after_id", strconv.FormatInt(maxAuthID, 10)); err != nil {
			return false, 0, err
		}
		changed = true
	}
	if err := s.SetSyncState(ctx, "active_persona", activePersona); err != nil {
		return false, 0, err
	}
	return changed, cleared, nil
}

// GetCache retrieves a cached LLM response for key.
func (s *Store) GetCache(ctx context.Context, key string) (resp string, found bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT response FROM llm_cache WHERE cache_key = ?`, key).Scan(&resp)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("get cache: %w", err)
	}
	return resp, true, nil
}

// PutCache stores a cached LLM response for key.
func (s *Store) PutCache(ctx context.Context, key, response string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO llm_cache (cache_key, response, created_at)
		VALUES (?, ?, ?)
		ON CONFLICT(cache_key) DO UPDATE SET
			response = excluded.response,
			created_at = excluded.created_at`,
		key, response, time.Now().UTC().Unix(),
	)
	if err != nil {
		return fmt.Errorf("put cache: %w", err)
	}
	return nil
}

// RecordLLMFallback appends a per-program LLM fallback record for a session.
func (s *Store) RecordLLMFallback(ctx context.Context, rec *LLMFallback) error {
	if rec == nil || rec.SID == "" {
		return nil
	}
	ts := rec.TS.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	isBase := 0
	if rec.IsBaseBinary {
		isBase = 1
	}
	cached := 0
	if rec.Cached {
		cached = 1
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO llm_fallbacks (
			sid, ts, path, args, command, is_base_binary, cached,
			elapsed_ms, exit_code, stdout, stderr, error
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.SID, ts.Unix(), rec.Path, rec.Args, rec.Command, isBase, cached,
		rec.ElapsedMS, rec.ExitCode, rec.Stdout, rec.Stderr, rec.Error,
	)
	if err != nil {
		return fmt.Errorf("record llm fallback: %w", err)
	}
	return nil
}

// ListLLMFallbacksBySession returns all LLM fallback records recorded for sid.
func (s *Store) ListLLMFallbacksBySession(ctx context.Context, sid string) ([]LLMFallback, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, sid, ts, path, args, command, is_base_binary, cached,
		       elapsed_ms, exit_code, stdout, stderr, error
		FROM llm_fallbacks
		WHERE sid = ?
		ORDER BY id`, sid)
	if err != nil {
		return nil, fmt.Errorf("list llm fallbacks for %s: %w", sid, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []LLMFallback
	for rows.Next() {
		var rec LLMFallback
		var tsUnix int64
		var isBase, cached int
		err := rows.Scan(
			&rec.ID, &rec.SID, &tsUnix, &rec.Path, &rec.Args, &rec.Command,
			&isBase, &cached, &rec.ElapsedMS, &rec.ExitCode, &rec.Stdout, &rec.Stderr, &rec.Error,
		)
		if err != nil {
			return nil, fmt.Errorf("scan llm fallback: %w", err)
		}
		rec.TS = time.Unix(tsUnix, 0).UTC()
		rec.IsBaseBinary = isBase != 0
		rec.Cached = cached != 0
		out = append(out, rec)
	}
	return out, rows.Err()
}

// RecordShellUnsupported appends an unsupported shell construct observation for a session.
func (s *Store) RecordShellUnsupported(ctx context.Context, rec *ShellUnsupported) error {
	if rec == nil || rec.SID == "" || rec.Kind == "" {
		return nil
	}
	ts := rec.TS.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO shell_unsupported (sid, ts, kind, detail, command)
		VALUES (?, ?, ?, ?, ?)`,
		rec.SID, ts.Unix(), rec.Kind, rec.Detail, rec.Command,
	)
	if err != nil {
		return fmt.Errorf("record shell unsupported: %w", err)
	}
	return nil
}

// ListShellUnsupportedBySession returns all unsupported shell constructs recorded for sid.
func (s *Store) ListShellUnsupportedBySession(ctx context.Context, sid string) ([]ShellUnsupported, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, sid, ts, kind, detail, command
		FROM shell_unsupported
		WHERE sid = ?
		ORDER BY id`, sid)
	if err != nil {
		return nil, fmt.Errorf("list shell unsupported for %s: %w", sid, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []ShellUnsupported
	for rows.Next() {
		var rec ShellUnsupported
		var tsUnix int64
		if err := rows.Scan(&rec.ID, &rec.SID, &tsUnix, &rec.Kind, &rec.Detail, &rec.Command); err != nil {
			return nil, fmt.Errorf("scan shell unsupported: %w", err)
		}
		rec.TS = time.Unix(tsUnix, 0).UTC()
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetSyncState retrieves a persisted sync cursor value by key.
func (s *Store) GetSyncState(ctx context.Context, key string) (string, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM sync_state WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("get sync state %s: %w", key, err)
	}
	return val, nil
}

// SetSyncState upserts a persisted sync cursor value.
func (s *Store) SetSyncState(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sync_state (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	if err != nil {
		return fmt.Errorf("set sync state %s: %w", key, err)
	}
	return nil
}

// ListUnsyncedSessions returns up to limit completed session IDs that have not
// yet been uploaded to the master server.
func (s *Store) ListUnsyncedSessions(ctx context.Context, limit int) ([]string, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT s.sid
		FROM sessions s
		LEFT JOIN session_sync ss ON s.sid = ss.sid
		WHERE s.end_time > 0 AND ss.sid IS NULL
		ORDER BY s.start_time ASC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list unsynced sessions: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []string
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			return nil, fmt.Errorf("scan unsynced session: %w", err)
		}
		out = append(out, sid)
	}
	return out, rows.Err()
}

// EndOpenSessions ends every session that has no end time, at its last
// event, or at its start if it has none, and reports how many it ended. A
// crash or kill leaves sessions open, and ListUnsyncedSessions skips open
// sessions, so call this at startup, before any new session begins.
func (s *Store) EndOpenSessions(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE sessions
		SET end_time = MAX(start_time, COALESCE((SELECT MAX(ts) FROM events WHERE events.sid = sessions.sid), 0))
		WHERE end_time = 0`)
	if err != nil {
		return 0, fmt.Errorf("end open sessions: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("end open sessions: %w", err)
	}
	return n, nil
}

// MarkSessionSynced records that sid has been successfully uploaded.
func (s *Store) MarkSessionSynced(ctx context.Context, sid string, at time.Time) error {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO session_sync (sid, synced_at) VALUES (?, ?)
		ON CONFLICT(sid) DO UPDATE SET synced_at = excluded.synced_at`,
		sid, at.UTC().Unix(),
	)
	if err != nil {
		return fmt.Errorf("mark session synced %s: %w", sid, err)
	}
	return nil
}

// ListAuthAttemptsAfter returns up to limit auth attempts with id > afterID in
// ascending ID order for batched syncing.
func (s *Store) ListAuthAttemptsAfter(ctx context.Context, afterID int64, limit int) ([]AuthAttempt, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, ts, sid, remote_ip, user, method, secret, client_version, accepted
		FROM auth_attempts
		WHERE id > ?
		ORDER BY id ASC
		LIMIT ?`, afterID, limit)
	if err != nil {
		return nil, fmt.Errorf("list auth attempts after %d: %w", afterID, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []AuthAttempt
	for rows.Next() {
		var att AuthAttempt
		var tsSec int64
		var acc int
		if err := rows.Scan(&att.ID, &tsSec, &att.SID, &att.RemoteIP, &att.User, &att.Method, &att.Secret, &att.ClientVersion, &acc); err != nil {
			return nil, fmt.Errorf("scan auth attempt: %w", err)
		}
		att.TS = time.Unix(tsSec, 0).UTC()
		att.Accepted = acc != 0
		out = append(out, att)
	}
	return out, rows.Err()
}

// GetBlobMeta returns a Blob populated with Size, Verdict, and up to a 512-byte
// magic header prefix in Data (without loading full blob payloads).
func (s *Store) GetBlobMeta(ctx context.Context, digest []byte) (*Blob, error) {
	var blob Blob
	var rawVerdict sql.NullString
	err := s.db.QueryRowContext(ctx,
		`SELECT size, verdict, substr(data, 1, 512) FROM blobs WHERE sha256 = ?`,
		digest,
	).Scan(&blob.Size, &rawVerdict, &blob.Data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil //nolint:nilnil // nil signals blob not found
	}
	if err != nil {
		return nil, fmt.Errorf("get blob meta: %w", err)
	}
	blob.SHA256 = digest
	blob.Verdict = rawVerdict.String
	return &blob, nil
}
