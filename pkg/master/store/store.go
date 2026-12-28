// Package store persists aggregated honeypot telemetry, bot personalities,
// cross-OS alter-ego links, badges, FTS5 search indexes, and pre-aggregated
// leaderboards in SQLite for cmd/master (bots.atomdrift.org).
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
	"github.com/tstromberg/confuSSHion/pkg/ingest"
	_ "modernc.org/sqlite" // register pure-Go sqlite driver
)

// SupersessionGap is the maximum idle gap between logins from the same IP and
// credentials to the same honeypot that are merged into one supersession.
const SupersessionGap = 4 * time.Hour

// OnlineWindow is how recently a sensor must have checked in (or reported live
// traffic) to be shown as online right now on /hosts.
const OnlineWindow = 10 * time.Minute

// A merge recomputes its whole session, so merging without limit makes ingest
// quadratic in repeat logins. A session that reaches either limit stops
// absorbing logins and the next login starts a new one.
const (
	maxMergedLogins   = 200
	maxMergedCommands = 5000
)

const supersessionMigrationKey = "supersessions_v1"

const schema = `
CREATE TABLE IF NOT EXISTS personalities (
	hash              TEXT PRIMARY KEY,
	canonical_text    TEXT NOT NULL DEFAULT '',
	name              TEXT NOT NULL,
	latin_name        TEXT NOT NULL DEFAULT '',
	archetype         TEXT NOT NULL DEFAULT '',
	roast             TEXT NOT NULL DEFAULT '',
	dignity_score     TEXT NOT NULL DEFAULT '',
	signature_move    TEXT NOT NULL DEFAULT '',
	llm_status        TEXT NOT NULL DEFAULT 'pending',
	llm_os_count      INTEGER NOT NULL DEFAULT 0,
	llm_attempts      INTEGER NOT NULL DEFAULT 0,
	llm_next_retry    INTEGER NOT NULL DEFAULT 0,
	llm_hint          TEXT NOT NULL DEFAULT '',
	llm_session_id    TEXT NOT NULL DEFAULT '',
	first_seen        INTEGER NOT NULL,
	last_seen         INTEGER NOT NULL,
	sightings         INTEGER NOT NULL DEFAULT 0,
	total_commands    INTEGER NOT NULL DEFAULT 0,
	total_errors      INTEGER NOT NULL DEFAULT 0,
	total_duration_ms INTEGER NOT NULL DEFAULT 0,
	best_session_id   TEXT NOT NULL DEFAULT '',
	best_score        INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS personality_aliases (
	old_hash TEXT PRIMARY KEY,
	new_hash TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS personality_links (
	hash_a     TEXT NOT NULL,
	hash_b     TEXT NOT NULL,
	reason     TEXT NOT NULL,
	evidence   TEXT NOT NULL DEFAULT '',
	first_seen INTEGER NOT NULL,
	last_seen  INTEGER NOT NULL,
	count      INTEGER NOT NULL DEFAULT 1,
	PRIMARY KEY (hash_a, hash_b, reason)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_plinks_b ON personality_links(hash_b);

CREATE TABLE IF NOT EXISTS personality_env_roasts (
	personality_hash TEXT NOT NULL,
	env              TEXT NOT NULL,
	title            TEXT NOT NULL DEFAULT '',
	roast            TEXT NOT NULL DEFAULT '',
	llm_status       TEXT NOT NULL DEFAULT 'pending',
	llm_attempts     INTEGER NOT NULL DEFAULT 0,
	llm_next_retry   INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (personality_hash, env)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS sessions (
	id               TEXT PRIMARY KEY,
	sensor           TEXT NOT NULL,
	sid              TEXT NOT NULL,
	connection_id    TEXT NOT NULL DEFAULT '',
	env              TEXT NOT NULL,
	hostname         TEXT NOT NULL,
	os               TEXT NOT NULL,
	arch             TEXT NOT NULL,
	user             TEXT NOT NULL,
	auth_user        TEXT NOT NULL DEFAULT '',
	auth_method      TEXT NOT NULL DEFAULT '',
	password         TEXT NOT NULL DEFAULT '',
	public_key       TEXT NOT NULL DEFAULT '',
	client_version   TEXT NOT NULL DEFAULT '',
	remote_addr      TEXT NOT NULL,
	remote_ip        TEXT NOT NULL,
	local_addr       TEXT NOT NULL,
	login_command    TEXT NOT NULL DEFAULT '',
	start_time       INTEGER NOT NULL,
	end_time         INTEGER NOT NULL DEFAULT 0,
	duration_ms      INTEGER NOT NULL DEFAULT 0,
	llm_calls        INTEGER NOT NULL DEFAULT 0,
	rx_bytes         INTEGER NOT NULL DEFAULT 0,
	tx_bytes         INTEGER NOT NULL DEFAULT 0,
	command_count    INTEGER NOT NULL DEFAULT 0,
	error_count      INTEGER NOT NULL DEFAULT 0,
	comedy_score     INTEGER NOT NULL DEFAULT 0,
	personality_hash TEXT NOT NULL DEFAULT '',
	exact_hash       TEXT NOT NULL DEFAULT '',
	opening_hash     TEXT NOT NULL DEFAULT '',
	is_new_species   INTEGER NOT NULL DEFAULT 0,
	ingested_at      INTEGER NOT NULL,
	login_count      INTEGER NOT NULL DEFAULT 1,
	interaction_hash TEXT NOT NULL DEFAULT '',
	keystrokes_json  TEXT NOT NULL DEFAULT '',
	humanoid_score   INTEGER NOT NULL DEFAULT 0,
	humanoid_signals TEXT NOT NULL DEFAULT '',
	UNIQUE(sensor, sid)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_sessions_start ON sessions(start_time DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_ip ON sessions(remote_ip, start_time DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_host ON sessions(hostname, start_time DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user, start_time DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_pass ON sessions(password, start_time DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_bot ON sessions(personality_hash, start_time DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_score ON sessions(comedy_score DESC, start_time DESC);
CREATE TABLE IF NOT EXISTS session_progress (
	session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
	revision TEXT NOT NULL,
	status TEXT NOT NULL,
	score INTEGER,
	report TEXT NOT NULL DEFAULT '',
	attempts INTEGER NOT NULL DEFAULT 0,
	next_retry INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_sessions_super ON sessions(
	sensor, env, hostname, remote_ip, user, auth_user, auth_method, password, public_key, end_time DESC
);

CREATE TABLE IF NOT EXISTS session_logins (
	sensor         TEXT NOT NULL,
	sid            TEXT NOT NULL,
	login_id       TEXT NOT NULL DEFAULT '',
	session_id     TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
	connection_id  TEXT NOT NULL DEFAULT '',
	remote_addr    TEXT NOT NULL DEFAULT '',
	client_version TEXT NOT NULL DEFAULT '',
	login_command  TEXT NOT NULL DEFAULT '',
	start_time     INTEGER NOT NULL,
	end_time       INTEGER NOT NULL DEFAULT 0,
	duration_ms    INTEGER NOT NULL DEFAULT 0,
	rx_bytes       INTEGER NOT NULL DEFAULT 0,
	tx_bytes       INTEGER NOT NULL DEFAULT 0,
	llm_calls      INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (sensor, sid)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_session_logins_session ON session_logins(session_id, start_time ASC);
CREATE INDEX IF NOT EXISTS idx_session_logins_legacy ON session_logins(login_id);

CREATE TABLE IF NOT EXISTS events (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
	ts         INTEGER NOT NULL,
	kind       TEXT NOT NULL,
	input      TEXT NOT NULL DEFAULT '',
	output     TEXT NOT NULL DEFAULT '',
	exit_code  INTEGER NOT NULL DEFAULT 0,
	login_sid  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id, id);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC, id DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
	session_id UNINDEXED,
	input,
	output
);

CREATE TABLE IF NOT EXISTS auth_attempts (
	id             INTEGER PRIMARY KEY AUTOINCREMENT,
	sensor         TEXT NOT NULL,
	local_id       INTEGER NOT NULL DEFAULT 0,
	ts             INTEGER NOT NULL,
	session_id     TEXT NOT NULL DEFAULT '',
	sid            TEXT NOT NULL DEFAULT '',
	hostname       TEXT NOT NULL DEFAULT '',
	os             TEXT NOT NULL DEFAULT '',
	remote_ip      TEXT NOT NULL,
	user           TEXT NOT NULL,
	method         TEXT NOT NULL,
	secret         TEXT NOT NULL DEFAULT '',
	client_version TEXT NOT NULL DEFAULT '',
	accepted       INTEGER NOT NULL DEFAULT 0
);
DROP INDEX IF EXISTS idx_auth_sensor_local;
CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_sensor_host_local ON auth_attempts(sensor, hostname, local_id) WHERE local_id > 0;
CREATE INDEX IF NOT EXISTS idx_auth_ip ON auth_attempts(remote_ip, ts DESC);
CREATE INDEX IF NOT EXISTS idx_auth_session ON auth_attempts(session_id, id);

CREATE TABLE IF NOT EXISTS ssh_requests (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
	ts         INTEGER NOT NULL,
	type       TEXT NOT NULL,
	value      TEXT NOT NULL DEFAULT '',
	payload    TEXT NOT NULL DEFAULT '',
	want_reply INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ssh_req_session ON ssh_requests(session_id, id);

CREATE TABLE IF NOT EXISTS samples (
	sha256            TEXT PRIMARY KEY,
	size              INTEGER NOT NULL DEFAULT 0,
	first_seen        INTEGER NOT NULL,
	verdict           TEXT NOT NULL DEFAULT '',
	file_type         TEXT NOT NULL DEFAULT '',
	llm_desc          TEXT NOT NULL DEFAULT '',
	llm_status        TEXT NOT NULL DEFAULT 'pending',
	llm_attempts      INTEGER NOT NULL DEFAULT 0,
	llm_next_retry    INTEGER NOT NULL DEFAULT 0,
	report_json       TEXT NOT NULL DEFAULT '',
	report_fetched_at INTEGER NOT NULL DEFAULT 0,
	shape             TEXT NOT NULL DEFAULT ''
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS sample_refs (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	sha256     TEXT NOT NULL REFERENCES samples(sha256) ON DELETE CASCADE,
	session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
	ts         INTEGER NOT NULL,
	op         TEXT NOT NULL,
	path       TEXT NOT NULL,
	command    TEXT NOT NULL DEFAULT '',
	login_sid  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sref_sha ON sample_refs(sha256, id);
CREATE INDEX IF NOT EXISTS idx_sref_sess ON sample_refs(session_id, id);

CREATE TABLE IF NOT EXISTS session_badges (
	session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
	badge      TEXT NOT NULL,
	PRIMARY KEY (session_id, badge)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_badges_name ON session_badges(badge, session_id);

CREATE TABLE IF NOT EXISTS session_c2 (
	session_id       TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
	host             TEXT NOT NULL,
	personality_hash TEXT NOT NULL,
	PRIMARY KEY (session_id, host)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_c2_host ON session_c2(host, personality_hash);

CREATE TABLE IF NOT EXISTS session_pubkeys (
	session_id       TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
	pubkey_fp        TEXT NOT NULL,
	personality_hash TEXT NOT NULL,
	PRIMARY KEY (session_id, pubkey_fp)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_pubkeys_fp ON session_pubkeys(pubkey_fp, personality_hash);

CREATE TABLE IF NOT EXISTS cred_stats (
	user           TEXT NOT NULL,
	password       TEXT NOT NULL,
	accepted_count INTEGER NOT NULL DEFAULT 0,
	rejected_count INTEGER NOT NULL DEFAULT 0,
	last_seen      INTEGER NOT NULL,
	PRIMARY KEY (user, password)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_cred_total ON cred_stats((accepted_count + rejected_count) DESC);

CREATE TABLE IF NOT EXISTS missing_cmd_stats (
	os      TEXT NOT NULL,
	command TEXT NOT NULL,
	count   INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (os, command)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS llm_fallbacks (
	id             INTEGER PRIMARY KEY AUTOINCREMENT,
	session_id     TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
	login_sid      TEXT NOT NULL DEFAULT '',
	ts             INTEGER NOT NULL,
	env            TEXT NOT NULL DEFAULT '',
	os             TEXT NOT NULL DEFAULT '',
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
CREATE INDEX IF NOT EXISTS idx_llm_fb_ts ON llm_fallbacks(ts DESC);
CREATE INDEX IF NOT EXISTS idx_llm_fb_env_path ON llm_fallbacks(env, path);
CREATE INDEX IF NOT EXISTS idx_llm_fb_sess ON llm_fallbacks(session_id, login_sid);

CREATE TABLE IF NOT EXISTS shell_unsupported (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
	login_sid  TEXT NOT NULL DEFAULT '',
	ts         INTEGER NOT NULL,
	env        TEXT NOT NULL DEFAULT '',
	os         TEXT NOT NULL DEFAULT '',
	kind       TEXT NOT NULL,
	detail     TEXT NOT NULL DEFAULT '',
	command    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_shell_unsup_ts ON shell_unsupported(ts DESC);
CREATE INDEX IF NOT EXISTS idx_shell_unsup_env_kind ON shell_unsupported(env, kind);
CREATE INDEX IF NOT EXISTS idx_shell_unsup_sess ON shell_unsupported(session_id, id);

CREATE TABLE IF NOT EXISTS canary_hits (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	received_at     INTEGER NOT NULL,
	event_time      TEXT NOT NULL DEFAULT '',
	channel         TEXT NOT NULL DEFAULT '',
	token_type      TEXT NOT NULL DEFAULT '',
	token           TEXT NOT NULL DEFAULT '',
	memo            TEXT NOT NULL DEFAULT '',
	src_ip          TEXT NOT NULL DEFAULT '',
	user_agent      TEXT NOT NULL DEFAULT '',
	geo_summary     TEXT NOT NULL DEFAULT '',
	additional_json TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_canary_ip ON canary_hits(src_ip, received_at DESC);

CREATE TABLE IF NOT EXISTS master_meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS sensor_checkins (
	sensor      TEXT PRIMARY KEY,
	env         TEXT NOT NULL DEFAULT '',
	hostname    TEXT NOT NULL DEFAULT '',
	os          TEXT NOT NULL DEFAULT '',
	arch        TEXT NOT NULL DEFAULT '',
	public_host TEXT NOT NULL DEFAULT '',
	ssh_port    INTEGER NOT NULL DEFAULT 0,
	telnet_port INTEGER NOT NULL DEFAULT 0,
	explicit    INTEGER NOT NULL DEFAULT 0,
	last_seen   INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_checkins_host_env ON sensor_checkins(hostname, env, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_checkins_seen ON sensor_checkins(last_seen DESC);

CREATE TABLE IF NOT EXISTS request_records (
	id               INTEGER PRIMARY KEY AUTOINCREMENT,
	sensor           TEXT NOT NULL,
	local_id         INTEGER NOT NULL,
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
	body             BLOB NOT NULL DEFAULT X'',
	body_bytes       INTEGER NOT NULL DEFAULT 0,
	body_complete    INTEGER NOT NULL DEFAULT 1,
	status           INTEGER NOT NULL DEFAULT 0,
	response_bytes   INTEGER NOT NULL DEFAULT 0,
	response_headers TEXT NOT NULL DEFAULT '',
	response_preview TEXT NOT NULL DEFAULT '',
	disposition      TEXT NOT NULL DEFAULT '',
	session_sid      TEXT NOT NULL DEFAULT '',
	UNIQUE(sensor, local_id)
);
CREATE INDEX IF NOT EXISTS idx_request_records_ts ON request_records(ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_request_records_proto_ts ON request_records(protocol, ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_request_records_ip_ts ON request_records(remote_ip, ts DESC, id DESC);
`

// Store wraps the cmd/master SQLite database. For file-backed databases in WAL
// mode, db handles serialized writes and transactions while rdb serves
// concurrent read-only queries without blocking on in-flight writes.
type Store struct {
	db         *sql.DB
	rdb        *sql.DB
	authCounts authCounter
}

// Session represents one ingested honeypot session with enrichment metadata.
type Session struct {
	StartTime          time.Time
	EndTime            time.Time
	ID                 string
	Sensor             string
	SID                string
	ConnectionID       string
	Env                string
	Hostname           string
	OS                 string
	Arch               string
	User               string
	AuthUser           string
	AuthMethod         string
	Password           string
	PublicKey          string
	ClientVersion      string
	RemoteAddr         string
	RemoteIP           string
	LocalAddr          string
	LoginCommand       string
	PersonalityHash    string
	PersonalityName    string
	PersonalityLatin   string
	PersonalityRoast   string
	PersonalityDignity string
	SessionTitle       string
	ExactHash          string
	OpeningHash        string
	Keystrokes         *ingest.KeystrokeStats
	Redis              *ingest.RedisTranscriptStats
	Badges             []string
	HumanoidSignals    []string
	Events             []ingest.Event
	AuthAttempts       []ingest.AuthAttempt
	SSHRequests        []ingest.SSHRequest
	Samples            []ingest.Sample
	SampleViews        []SampleView
	Logins             []SessionLogin
	DurationMS         int64
	RXBytes            int64
	TXBytes            int64
	LLMCalls           int
	LoginCount         int
	CommandCount       int
	ErrorCount         int
	ComedyScore        int
	HumanoidScore      int
	PersonalityCount   int
	Repeats            int // in a deduplicated listing, sessions this one stands for
	IsNewSpecies       bool
	IsHumanoid         bool
}

// SessionFilter narrows session listings for pivot pages and search.
type SessionFilter struct {
	Sensor          string
	Proto           string
	IP              string
	User            string
	Password        string
	Cred            string
	Hostname        string
	OS              string
	Client          string
	Badge           string
	PersonalityHash string
	Query           string
	Sort            string
	Limit           int
	Offset          int
	InterestingOnly bool
	UniqueSpecies   bool
	HumanoidOnly    bool
	// Dedupe lists each interaction once per honeypot: the newest matching
	// session, with Repeats counting all of them.
	Dedupe bool
	// DedupeInputs lists each interaction once across all honeypots: the top
	// matching session for the requested sort order, with Repeats counting all
	// matching sessions that sent the same canonicalized inputs.
	DedupeInputs bool
}

// PersonalityFilter narrows /bots species listings.
type PersonalityFilter struct {
	Proto    string
	Sort     string
	Limit    int
	Offset   int
	BotsOnly bool // exclude personalities whose sessions are all humanoid
}

// NormalizeProto canonicalizes a user-supplied protocol filter to one of
// "ssh", "telnet", "http", "https", "postgres", "redis", "docker", "styx", or
// "" for all.
func NormalizeProto(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "ssh", "telnet", "http", "https", "postgres", "redis", "docker", "styx":
		return strings.ToLower(strings.TrimSpace(raw))
	case "pgsql", "postgresql", "pg":
		return "postgres"
	case "9p", "9p2000":
		return "styx"
	default:
		return ""
	}
}

// SessionProto classifies a session's auth_method into its protocol:
// "postgres", "redis", "docker", "styx", "https", "http", "telnet", or "ssh".
func SessionProto(authMethod string) string {
	m := strings.ToLower(strings.TrimSpace(authMethod))
	switch {
	case m == "postgres" || strings.HasPrefix(m, "postgres/") ||
		m == "postgresql" || strings.HasPrefix(m, "postgresql/") ||
		m == "pgsql" || strings.HasPrefix(m, "pgsql/"):
		return "postgres"
	case m == "redis" || strings.HasPrefix(m, "redis/"):
		return "redis"
	case m == "styx" || strings.HasPrefix(m, "styx/"):
		return "styx"
	case m == "docker" || strings.HasPrefix(m, "docker/") ||
		strings.HasPrefix(m, "http/docker") || strings.HasPrefix(m, "https/docker"):
		return "docker"
	case m == "https" || strings.HasPrefix(m, "https/"):
		return "https"
	case m == "http" || strings.HasPrefix(m, "http/"):
		return "http"
	case m == "telnet" || strings.HasPrefix(m, "telnet/"):
		return "telnet"
	default:
		return "ssh"
	}
}

// IsHTTP reports whether the session was recorded over HTTP, including Docker API sessions.
func (s *Session) IsHTTP() bool {
	switch SessionProto(s.AuthMethod) {
	case "http", "https", "docker":
		return true
	default:
		return false
	}
}

// CountsHTTPBodyBytes reports when RX and TX are HTTP body counters.
func (s *Session) CountsHTTPBodyBytes() bool {
	if !s.IsHTTP() {
		return false
	}
	for _, ev := range s.Events {
		if ev.Kind == "http-response" {
			return true
		}
	}
	return false
}

// Personality is a Field Guide entry for one canonical bot behavior strain.
type Personality struct {
	FirstSeen           time.Time
	LastSeen            time.Time
	Hash                string
	CanonicalText       string
	Name                string
	LatinName           string
	Archetype           string
	Roast               string
	DignityScore        string
	SignatureMove       string
	LLMStatus           string
	LLMHint             string
	LLMSessionID        string
	BestSessionID       string
	Targets             []string
	TopCreds            []StatRow
	AlterEgos           []PersonalityLink
	DroppedFiles        []PersonalityFile
	DistinctiveCommands []string
	Protocols           []string
	ProgressScore       *int
	ProgressSessionID   string
	TotalDurationMS     int64
	Sightings           int
	RecentSightings     int
	UniqueIPs           int
	TotalCommands       int
	TotalErrors         int
	BestScore           int
	LLMOSCount          int
	LLMAttempts         int
}

// PersonalityFile identifies a captured file dropped by a bot.
type PersonalityFile struct {
	SHA256 string
	Path   string
}

// PersonalityLink connects two OS-specific behaviors of the same adaptive bot.
type PersonalityLink struct {
	FirstSeen  time.Time
	LastSeen   time.Time
	OtherHash  string
	OtherName  string
	OtherArche string
	Reason     string
	Evidence   string
	OtherOSes  []string
	Count      int
}

// SuspectSummary is the per-IP rap sheet shown on /ip/<ip>.
type SuspectSummary struct {
	FirstSeen      time.Time
	LastSeen       time.Time
	IP             string
	PassportOSes   []string
	MoodSwings     []StatRow
	TopPasswords   []StatRow
	TopUsers       []StatRow
	Badges         []string
	Clients        []string
	RecentAuth     []ingest.AuthAttempt
	TotalSessions  int
	TotalAuthTries int
	RejectedAuth   int
	TotalCommands  int
	TotalErrors    int
}

// StatsSummary holds aggregated leaderboards and comedy counters for /stats
// as well as per-honeypot dossiers on /hosts and /host/<sensor>/<hostname>/<env>.
type StatsSummary struct {
	LastSeen           time.Time
	LastCheckin        time.Time
	Sensor             string
	Hostname           string
	Env                string
	OS                 string
	Arch               string
	TopCreds           []StatRow
	TopUsers           []StatRow
	TopPasswords       []StatRow
	ArtisanalPasswords []StatRow
	TopCommands        []StatRow
	TopMissingCmds     []StatRow
	TopSpecies         []StatRow
	TopClients         []StatRow
	TopIPs             []StatRow
	TopBadges          []StatRow
	Samples            []SampleView
	Live               []LiveEndpoint
	TotalWastedSec     int64
	TotalSessions      int64
	TotalAuthAttempts  int64
	TotalCommands      int64
	TotalErrors        int64
	TotalSamples       int64
	TotalSpecies       int64
	UniqueIPs          int64
	Online             bool
}

// StatRow is a generic leaderboard row for credentials, victims, IPs, and tags.
type StatRow struct {
	Label    string
	Sublabel string
	Extra    string
	Link     string
	Count    int64
	Percent  float64
}

// Award represents one Hall of Shame trophy on /awards.
type Award struct {
	Title       string
	Subtitle    string
	Winner      string
	Metric      string
	SessionID   string
	Personality string
	Link        string
}

// SampleView summarizes a captured file hash, its filetype, cached Atomdrift
// Beamline findings/description, and referencing sessions/honeypots.
type SampleView struct {
	FirstSeen       time.Time
	ReportFetchedAt time.Time
	Report          *atomdrift.ReportSummary
	SHA256          string
	FileType        string
	Verdict         string
	Outcome         string
	Reason          string
	AtomdriftReason string
	LLMDesc         string
	LLMStatus       string
	Findings        []atomdrift.Finding
	SummaryTraits   []atomdrift.Trait
	Refs            []StatRow
	Honeypots       []string
	HoneypotCounts  []SampleHoneypot
	Paths           []string
	Commands        []string
	Size            int64
	RefCount        int
	TotalDrops      int
	LLMAttempts     int
}

// Open opens or initializes the master SQLite database. Empty dbPath uses memory.
func Open(ctx context.Context, dbPath string) (*Store, error) {
	dsn := dbPath
	inMem := dsn == ""
	if inMem {
		dsn = ":memory:"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open master sqlite %q: %w", dsn, err)
	}
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 10000;",
		"PRAGMA temp_store = MEMORY;",
		"PRAGMA cache_size = -32000;",
	}
	if !inMem {
		pragmas = append(pragmas, "PRAGMA journal_mode = WAL;", "PRAGMA synchronous = NORMAL;")
	}
	for _, pragma := range pragmas {
		if _, err := db.ExecContext(ctx, pragma); err != nil {
			return nil, errors.Join(fmt.Errorf("exec %s: %w", pragma, err), db.Close())
		}
	}
	if _, err := db.ExecContext(ctx, schema); err != nil {
		return nil, errors.Join(fmt.Errorf("init master schema: %w", err), db.Close())
	}
	if err := ensurePersonalityColumns(ctx, db); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if err := ensureSampleColumns(ctx, db); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if err := ensureSupersessionColumns(ctx, db); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if err := ensureHumanoidColumns(ctx, db); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if err := ensurePerformanceIndexes(ctx, db); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	rdb := db
	if !inMem {
		rdb, err = openReadPool(ctx, dbPath)
		if err != nil {
			return nil, errors.Join(err, db.Close())
		}
	}
	st := &Store{db: db, rdb: rdb}
	if err := st.maybeCompactSessions(ctx); err != nil {
		return nil, errors.Join(err, st.Close())
	}
	if err := st.backfillInteractions(ctx); err != nil {
		return nil, errors.Join(err, st.Close())
	}
	if err := st.backfillHumanoid(ctx); err != nil {
		return nil, errors.Join(err, st.Close())
	}
	if err := st.dedupePersonalities(ctx); err != nil {
		return nil, errors.Join(err, st.Close())
	}
	if err := st.requeueOSPollutedPersonalities(ctx); err != nil {
		return nil, errors.Join(err, st.Close())
	}
	return st, nil
}

func openReadPool(ctx context.Context, dbPath string) (*sql.DB, error) {
	escaped := strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(filepath.ToSlash(dbPath))
	readDSN := "file:" + escaped +
		"?_pragma=query_only(1)&_pragma=busy_timeout(5000)" +
		"&_pragma=temp_store(MEMORY)&_pragma=cache_size(-16000)&_pragma=foreign_keys(1)"
	rdb, err := sql.Open("sqlite", readDSN)
	if err != nil {
		return nil, fmt.Errorf("open master sqlite reader %q: %w", dbPath, err)
	}
	conns := max(4, runtime.NumCPU())
	rdb.SetMaxOpenConns(conns)
	rdb.SetMaxIdleConns(conns)
	if err := rdb.PingContext(ctx); err != nil {
		return nil, errors.Join(fmt.Errorf("ping master sqlite reader %q: %w", dbPath, err), rdb.Close())
	}
	return rdb, nil
}

func ensurePerformanceIndexes(ctx context.Context, db *sql.DB) error {
	indexes := []string{
		`CREATE INDEX IF NOT EXISTS idx_sref_sha_sess_op ON sample_refs(sha256, session_id, op, path)`,
		`DROP INDEX IF EXISTS idx_sref_sha_sess`, // prefix of idx_sref_sha_sess_op
		`CREATE INDEX IF NOT EXISTS idx_sref_ts ON sample_refs(ts DESC, id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_auth_ts_id ON auth_attempts(ts DESC, id DESC)`,
		`DROP INDEX IF EXISTS idx_auth_ts`, // prefix of idx_auth_ts_id
		`CREATE INDEX IF NOT EXISTS idx_canary_received_id ON canary_hits(received_at DESC, id DESC)`,
		`DROP INDEX IF EXISTS idx_canary_received`, // prefix of idx_canary_received_id
		`CREATE INDEX IF NOT EXISTS idx_samples_first_seen ON samples(first_seen DESC, sha256, size)`,
		`CREATE INDEX IF NOT EXISTS idx_samples_shape ON samples(shape, first_seen DESC, sha256, size)`,
		`CREATE INDEX IF NOT EXISTS idx_samples_report ON samples(report_fetched_at, first_seen DESC, size)`,
		`CREATE INDEX IF NOT EXISTS idx_events_login ON events(session_id, id) WHERE kind = 'login' AND output != ''`,
		`CREATE INDEX IF NOT EXISTS idx_auth_sensor_host_sid ON auth_attempts(sensor, hostname, sid)`,
		`CREATE INDEX IF NOT EXISTS idx_auth_host_os ON auth_attempts(hostname, os)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_dedupe ON sessions(hostname, env, interaction_hash, start_time DESC, id)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_interaction ON sessions(interaction_hash, start_time DESC, id)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_host_env_start ON sessions(hostname, env, start_time DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_ingested ON sessions(ingested_at ASC, id ASC)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_bot_env_score ON sessions(personality_hash, env, comedy_score DESC, start_time DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_humanoid ON sessions(humanoid_score DESC, start_time DESC) WHERE humanoid_score > 0`,
	}
	for _, ddl := range indexes {
		if _, err := db.ExecContext(ctx, ddl); err != nil {
			return fmt.Errorf("create performance index: %w", err)
		}
	}
	return nil
}

func ensureSupersessionColumns(ctx context.Context, db *sql.DB) error {
	sessCols, err := listTableColumns(ctx, db, "sessions")
	if err != nil {
		return err
	}
	if !sessCols["login_count"] {
		if _, err := db.ExecContext(ctx, `ALTER TABLE sessions ADD COLUMN login_count INTEGER NOT NULL DEFAULT 1`); err != nil {
			return fmt.Errorf("migrate sessions.login_count: %w", err)
		}
	}
	if !sessCols["interaction_hash"] {
		if _, err := db.ExecContext(ctx, `ALTER TABLE sessions ADD COLUMN interaction_hash TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("migrate sessions.interaction_hash: %w", err)
		}
	}
	evCols, err := listTableColumns(ctx, db, "events")
	if err != nil {
		return err
	}
	if !evCols["login_sid"] {
		if _, err := db.ExecContext(ctx, `ALTER TABLE events ADD COLUMN login_sid TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("migrate events.login_sid: %w", err)
		}
	}
	refCols, err := listTableColumns(ctx, db, "sample_refs")
	if err != nil {
		return err
	}
	if !refCols["login_sid"] {
		if _, err := db.ExecContext(ctx, `ALTER TABLE sample_refs ADD COLUMN login_sid TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("migrate sample_refs.login_sid: %w", err)
		}
	}
	return nil
}

func ensureSampleColumns(ctx context.Context, db *sql.DB) error {
	cols, err := listTableColumns(ctx, db, "samples")
	if err != nil {
		return err
	}
	for _, col := range []struct {
		name string
		ddl  string
	}{
		{"file_type", `ALTER TABLE samples ADD COLUMN file_type TEXT NOT NULL DEFAULT ''`},
		{"llm_desc", `ALTER TABLE samples ADD COLUMN llm_desc TEXT NOT NULL DEFAULT ''`},
		{"llm_status", `ALTER TABLE samples ADD COLUMN llm_status TEXT NOT NULL DEFAULT 'pending'`},
		{"llm_attempts", `ALTER TABLE samples ADD COLUMN llm_attempts INTEGER NOT NULL DEFAULT 0`},
		{"llm_next_retry", `ALTER TABLE samples ADD COLUMN llm_next_retry INTEGER NOT NULL DEFAULT 0`},
		{"report_json", `ALTER TABLE samples ADD COLUMN report_json TEXT NOT NULL DEFAULT ''`},
		{"report_fetched_at", `ALTER TABLE samples ADD COLUMN report_fetched_at INTEGER NOT NULL DEFAULT 0`},
	} {
		if !cols[col.name] {
			if _, err := db.ExecContext(ctx, col.ddl); err != nil {
				return fmt.Errorf("migrate samples.%s: %w", col.name, err)
			}
		}
	}
	if cols["shape"] {
		return nil
	}
	return addSampleShapes(ctx, db)
}

func ensurePersonalityColumns(ctx context.Context, db *sql.DB) error {
	cols, err := listTableColumns(ctx, db, "personalities")
	if err != nil {
		return err
	}
	for _, col := range []struct {
		name string
		ddl  string
	}{
		{"llm_attempts", `ALTER TABLE personalities ADD COLUMN llm_attempts INTEGER NOT NULL DEFAULT 0`},
		{"llm_next_retry", `ALTER TABLE personalities ADD COLUMN llm_next_retry INTEGER NOT NULL DEFAULT 0`},
		{"llm_hint", `ALTER TABLE personalities ADD COLUMN llm_hint TEXT NOT NULL DEFAULT ''`},
		{"llm_session_id", `ALTER TABLE personalities ADD COLUMN llm_session_id TEXT NOT NULL DEFAULT ''`},
	} {
		if !cols[col.name] {
			if _, err := db.ExecContext(ctx, col.ddl); err != nil {
				return fmt.Errorf("migrate personalities.%s: %w", col.name, err)
			}
		}
	}
	return nil
}

func listTableColumns(ctx context.Context, db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return nil, fmt.Errorf("inspect %s columns: %w", table, err)
	}
	defer rows.Close() //nolint:errcheck // read-only pragma query

	cols := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return nil, fmt.Errorf("scan %s column: %w", table, err)
		}
		cols[name] = true
	}
	return cols, rows.Err()
}

// Close closes the database handles.
func (s *Store) Close() error {
	var errs []error
	if s.rdb != nil && s.rdb != s.db {
		errs = append(errs, s.rdb.Close())
	}
	if s.db != nil {
		errs = append(errs, s.db.Close())
	}
	return errors.Join(errs...)
}

// MakeSessionID derives a deterministic URL-safe primary key for (sensor, sid).
func MakeSessionID(sensor, sid string) string {
	cleanSID := sanitizeToken(sid)
	if cleanSID == "" {
		sum := sha256.Sum256([]byte(sensor + ":" + sid))
		return hex.EncodeToString(sum[:])[:12]
	}
	if strings.TrimSpace(sensor) == "" {
		return cleanSID
	}
	sum := sha256.Sum256([]byte(sensor))
	return cleanSID + "-" + hex.EncodeToString(sum[:])[:4]
}

func sanitizeToken(raw string) string {
	var sb strings.Builder
	for i := range len(raw) {
		ch := raw[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
			sb.WriteByte(ch)
		}
	}
	return sb.String()
}
