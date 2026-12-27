// Package pgsql simulates a PostgreSQL server left reachable with a weak
// password for its postgres superuser, the way botnets such as PGMiner find
// them: they brute-force the login, then run shell commands through
// COPY ... FROM PROGRAM (the disputed CVE-2019-9193), drop files with large
// objects, or load C functions. Commands are read out as text and run in the
// persona's simulated shell as the server's OS account; nothing is executed
// for real.
package pgsql

import (
	"crypto/md5" //nolint:gosec // PostgreSQL's md5 password hashes, shown in pg_shadow
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Port is PostgreSQL's port.
const Port = 5432

// Host is a persona that runs a PostgreSQL server.
type Host interface {
	PostgreSQL() *Instance
}

// Bounds on the state clients leave, so none can exhaust memory: past
// maxClientState bytes, writes fail as on a full disk, and past maxClients
// addresses, every client's state is forgotten.
const (
	maxClients     = 64
	maxClientState = 4 << 20
)

// Install describes one PostgreSQL server on a persona. Paths are in the
// persona's own style; Windows paths start with a drive letter.
type Install struct {
	Started       time.Time
	Hostname      string
	Version       string // what version() returns
	ServerVersion string // the server_version parameter, such as "16.10 (Ubuntu 16.10-0ubuntu0.24.04.1)"
	Cluster       string // cluster_name, shown in process titles (Debian's "16/main"); may be empty
	Bin           string // directory holding postgres, psql, and pg_ctl
	DataDir       string
	ConfigDir     string // holds postgresql.conf and pg_hba.conf; defaults to DataDir
	SocketDir     string // Unix socket directory, such as /var/run/postgresql; empty on Windows
	LogFile       string
	TimeZone      string // defaults to Etc/UTC
	Service       string // service name, such as postgresql; empty leaves the persona to start it
	Database      string // an application database besides postgres, such as inventory
	Password      string // the postgres role's password, shown hashed in pg_shadow
	Account       webapp.Account
	Major         int // major version, such as 16 (or 9 for 9.x)
	PID           int // the postmaster; its workers follow
	Init          webapp.Init
}

// Instance is one simulated PostgreSQL server. What each client creates (its
// tables, large objects, and role changes) is kept in memory, bounded, so a
// client's later connections find it, as they would on a real server.
type Instance struct { //nolint:govet // Install leads, as embedded fields should
	Install

	clients map[string]*client
	mu      sync.Mutex
}

// client is what one remote address has done to the server.
type client struct {
	tables    map[string]map[string]*table // database -> table name -> table
	objects   map[uint32][]byte
	functions map[string]string // name to C symbol, or "program:" and a command
	roles     map[string]*pgRole
	members   []pgRoleMember
	databases []*pgDB
	used      int // bytes of rows and large objects, against maxClientState
	nextOID   uint32
	demoted   bool // ALTER ROLE postgres NOSUPERUSER
	mu        sync.Mutex
}

type pgRoleMember struct {
	roleOID     uint32
	memberOID   uint32
	grantorOID  uint32
	adminOption bool
}

type predefinedRole struct {
	name     string
	oid      uint32
	minMajor int
}

// predefinedRoles are PostgreSQL's built-in non-login system roles with their
// catalog OIDs and the major version that introduced each.
var predefinedRoles = []predefinedRole{
	{"pg_monitor", 3373, 10},
	{"pg_read_all_settings", 3374, 10},
	{"pg_read_all_stats", 3375, 10},
	{"pg_stat_scan_tables", 3377, 10},
	{"pg_signal_backend", 4200, 10},
	{"pg_checkpoint", 4544, 15},
	{"pg_use_reserved_connections", 4550, 16},
	{"pg_read_server_files", 4569, 11},
	{"pg_write_server_files", 4570, 11},
	{"pg_execute_server_program", 4571, 11},
	{"pg_database_owner", 6171, 14},
	{"pg_read_all_data", 6181, 14},
	{"pg_write_all_data", 6182, 14},
	{"pg_create_subscription", 6304, 16},
	{"pg_maintain", 6337, 17},
}

type pgRole struct {
	validUntil  *string
	name        string
	password    string
	oid         uint32
	connLimit   int
	super       bool
	inherit     bool
	createRole  bool
	createDB    bool
	canLogin    bool
	replication bool
	bypassRLS   bool
	hasPassword bool
}

func (r *pgRole) passwordHash() string {
	sum := md5.Sum([]byte(r.password + r.name)) //nolint:gosec // PostgreSQL's format
	return "md5" + hex.EncodeToString(sum[:])
}

type pgDB struct {
	name       string
	oid        uint32
	isTemplate bool
	allowConn  bool
}

type table struct {
	name      string
	cols      []column
	rows      [][]*string
	dataBytes int
	nextSeq   int64
}

func (t *table) appendRows(size int, rows ...[]*string) {
	t.rows = append(t.rows, rows...)
	t.dataBytes += size
}

// New returns the server described by in.
func New(in *Install) *Instance {
	i := &Instance{Install: *in, clients: map[string]*client{}}
	if i.ConfigDir == "" {
		i.ConfigDir = i.DataDir
	}
	if i.TimeZone == "" {
		i.TimeZone = "Etc/UTC"
	}
	if i.Account.Group == "" {
		i.Account.Group = i.Account.Name
	}
	return i
}

// client returns the state of the client at ip, creating it.
func (i *Instance) client(ip string) *client {
	i.mu.Lock()
	defer i.mu.Unlock()
	c, ok := i.clients[ip]
	if !ok {
		if len(i.clients) >= maxClients {
			clear(i.clients)
		}
		c = &client{
			tables:    map[string]map[string]*table{},
			objects:   map[uint32][]byte{},
			functions: map[string]string{},
			roles: map[string]*pgRole{
				"postgres": {
					name: "postgres", oid: 10, password: i.Password, connLimit: -1,
					super: true, inherit: true, createRole: true, createDB: true, canLogin: true, replication: true, bypassRLS: true,
				},
			},
			nextOID: 16_400,
		}
		for _, pr := range predefinedRoles {
			if i.Major >= pr.minMajor {
				c.roles[pr.name] = &pgRole{
					name: pr.name, oid: pr.oid, connLimit: -1, inherit: true,
				}
			}
		}
		if i.Major >= 10 {
			for _, roleOID := range []uint32{3374, 3375, 3377} {
				c.members = append(c.members, pgRoleMember{roleOID: roleOID, memberOID: 3373, grantorOID: 10})
			}
		}
		baseOIDs := []uint32{5, 1, 4, 16_384}
		for n, db := range i.databases() {
			c.databases = append(c.databases, &pgDB{
				name:       db,
				oid:        baseOIDs[min(n, len(baseOIDs)-1)],
				isTemplate: db == "template0" || db == "template1",
				allowConn:  db != "template0",
			})
		}
		if i.Database != "" {
			c.tables[i.Database] = seedAppTables(i.Database)
		}
		i.clients[ip] = c
	}
	return c
}

// existingClient returns the state of the client at ip without creating one.
func (i *Instance) existingClient(ip string) *client {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.clients[ip]
}

// hasClientRole reports whether ip has a role named user in its client state.
func (i *Instance) hasClientRole(ip, user string) bool {
	c := i.existingClient(ip)
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.roles[user]
	return ok
}

// roleLoginDenied reports whether ip has a role named user with NOLOGIN.
func (i *Instance) roleLoginDenied(ip, user string) bool {
	c := i.existingClient(ip)
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.roles[user]
	return ok && !r.canLogin
}

// clientRolePassword returns the password explicitly set for user in ip's
// session via CREATE ROLE or ALTER ROLE, if any.
func (i *Instance) clientRolePassword(ip, user string) (string, bool) {
	c := i.existingClient(ip)
	if c == nil {
		return "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.roles[user]
	if !ok || !r.hasPassword {
		return "", false
	}
	return r.password, true
}

// hasDatabase reports whether database exists for ip and whether it allows
// connections.
func (i *Instance) hasDatabase(ip, database string) (exists, allowConn bool) {
	if c := i.existingClient(ip); c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		for _, db := range c.databases {
			if db.name == database {
				return true, db.allowConn
			}
		}
		return false, false
	}
	if !slices.Contains(i.databases(), database) {
		return false, false
	}
	return true, database != "template0"
}

// reserve takes n bytes of the client's budget, reporting false, taking
// nothing, if they don't fit. Call it with c.mu held.
func (c *client) reserve(n int) bool {
	if c.used+n > maxClientState {
		return false
	}
	c.used += n
	return true
}

// dbTables returns the table map for db, creating it if needed.
// Call it with c.mu held.
func (c *client) dbTables(db string) map[string]*table {
	m := c.tables[db]
	if m == nil {
		m = map[string]*table{}
		c.tables[db] = m
	}
	return m
}

// recount recomputes the budget used after rows or objects are removed.
// Call it with c.mu held.
func (c *client) recount() {
	c.used = 0
	for _, dbTbls := range c.tables {
		c.used += tableDataBytes(dbTbls)
	}
	for _, o := range c.objects {
		c.used += objectOverhead + len(o)
	}
}

func tableDataBytes(tables map[string]*table) int {
	var size int
	for _, t := range tables {
		size += t.dataBytes
	}
	return size
}

func makeSeedTable(name string, cols []column, rows [][]string) *table {
	t := &table{name: name, cols: cols, nextSeq: int64(len(rows))}
	for _, r := range rows {
		row := make([]*string, len(r))
		for k, v := range r {
			row[k] = new(v)
		}
		t.appendRows(rowBytes(row), row)
	}
	return t
}

// seedAppTables populates a persona's application database with realistic decoy
// tables so schema enumeration and dumps against the app DB look convincing.
func seedAppTables(db string) map[string]*table {
	switch db {
	case "buildbot":
		return map[string]*table{
			"builders": makeSeedTable("builders",
				[]column{
					{name: "id", oid: oidInt4, isSerial: true},
					{name: "name", oid: oidText},
					{name: "arch", oid: oidText},
					{name: "active", oid: oidBool},
				},
				[][]string{
					{"1", "debian-riscv64-nightly", "riscv64", "t"},
					{"2", "kernel-lts-build", "riscv64", "t"},
					{"3", "pkg-staging-check", "riscv64", "f"},
				}),
			"builds": makeSeedTable("builds",
				[]column{
					{name: "id", oid: oidInt4, isSerial: true},
					{name: "builder_id", oid: oidInt4},
					{name: "status", oid: oidText},
					{name: "finished_at", oid: oidTstz},
				},
				[][]string{
					{"1041", "1", "success", "2026-12-04 03:14:22+00"},
					{"1042", "2", "success", "2026-12-04 06:02:11+00"},
					{"1043", "1", "failed", "2026-12-05 03:18:05+00"},
				}),
		}
	case "mlflow":
		return map[string]*table{
			"experiments": makeSeedTable("experiments",
				[]column{
					{name: "experiment_id", oid: oidInt4, isSerial: true},
					{name: "name", oid: oidText},
					{name: "lifecycle_stage", oid: oidText},
				},
				[][]string{
					{"0", "Default", "active"},
					{"1", "fraud-scorer-v3", "active"},
					{"2", "embeddings-eval", "active"},
				}),
			"runs": makeSeedTable("runs",
				[]column{
					{name: "run_uuid", oid: oidText},
					{name: "experiment_id", oid: oidInt4},
					{name: "status", oid: oidText},
					{name: "user_id", oid: oidText},
				},
				[][]string{
					{"9f3a81c2b4e14d80a1c7d3b9e2f0a112", "1", "FINISHED", "mlops"},
					{"4b2e77d1c80a44129e3b5c1a8d4f9031", "2", "FINISHED", "mlops"},
				}),
		}
	case "inventory":
		return map[string]*table{
			"assets": makeSeedTable("assets",
				[]column{
					{name: "id", oid: oidInt4, isSerial: true},
					{name: "asset_tag", oid: oidText},
					{name: "hostname", oid: oidText},
					{name: "rack", oid: oidText},
				},
				[][]string{
					{"1", "AST-0142", "core-sw-01", "R04-U12"},
					{"2", "AST-0189", "app-node-03", "R04-U18"},
					{"3", "AST-0204", "bak-nas-01", "R07-U04"},
				}),
			"audits": makeSeedTable("audits",
				[]column{
					{name: "id", oid: oidInt4, isSerial: true},
					{name: "asset_id", oid: oidInt4},
					{name: "checked_by", oid: oidText},
					{name: "checked_at", oid: oidTstz},
				},
				[][]string{
					{"1", "1", "ops", "2026-11-28 14:20:00+00"},
					{"2", "2", "ops", "2026-12-01 09:45:00+00"},
				}),
		}
	case "kccdb":
		return map[string]*table{
			"nodes": makeSeedTable("nodes",
				[]column{
					{name: "id", oid: oidInt4, isSerial: true},
					{name: "hostname", oid: oidText},
					{name: "ip_addr", oid: oidText},
					{name: "sector", oid: oidText},
				},
				[][]string{
					{"1", "kcc-ntp01", "10.76.1.10", "KCC-1"},
					{"2", "kcc-repo01", "10.76.1.20", "KCC-2"},
					{"3", "kcc-mail01", "10.76.1.25", "KCC-2"},
				}),
			"sync_log": makeSeedTable("sync_log",
				[]column{
					{name: "id", oid: oidInt4, isSerial: true},
					{name: "node_id", oid: oidInt4},
					{name: "status", oid: oidText},
					{name: "recorded_at", oid: oidTstz},
				},
				[][]string{
					{"1", "2", "ok", "2026-12-01 03:00:14+09"},
					{"2", "3", "ok", "2026-12-04 02:00:08+09"},
				}),
		}
	default:
		return map[string]*table{
			"accounts": makeSeedTable("accounts",
				[]column{
					{name: "id", oid: oidInt4, isSerial: true},
					{name: "username", oid: oidText},
					{name: "role", oid: oidText},
					{name: "active", oid: oidBool},
				},
				[][]string{
					{"1", "admin", "administrator", "t"},
					{"2", "service_sync", "automation", "t"},
					{"3", "reporting", "readonly", "t"},
				}),
			"audit_log": makeSeedTable("audit_log",
				[]column{
					{name: "id", oid: oidInt4, isSerial: true},
					{name: "actor", oid: oidText},
					{name: "action", oid: oidText},
					{name: "created_at", oid: oidTstz},
				},
				[][]string{
					{"1", "admin", "login", "2026-12-04 08:15:12+00"},
					{"2", "service_sync", "sync_batch", "2026-12-05 00:05:01+00"},
				}),
		}
	}
}

// objectOverhead is what an empty large object is charged.
const objectOverhead = 64

// rowBytes approximates the memory a row holds.
func rowBytes(row []*string) int {
	n := 24 + 8*len(row)
	for _, v := range row {
		if v != nil {
			n += len(*v)
		}
	}
	return n
}

// diskFull is the error for a write past a client's budget.
func diskFull() *pgError {
	e := sqlErr("53100", `could not extend file "base/16384/2613": No space left on device`)
	e.Hint = "Check free disk space."
	return e
}

// PasswordHash is the postgres role's password as pg_shadow shows it.
func (i *Instance) PasswordHash() string {
	sum := md5.Sum([]byte(i.Password + "postgres")) //nolint:gosec // PostgreSQL's format
	return "md5" + hex.EncodeToString(sum[:])
}

// windows reports whether the persona is Windows.
func (i *Instance) windows() bool { return i.Init == webapp.WindowsService }

// join builds a path under dir in its own style.
func join(dir string, elem ...string) string {
	sep := "/"
	if strings.Contains(dir, `\`) {
		sep = `\`
	}
	return strings.TrimRight(dir, sep) + sep + strings.Join(elem, sep)
}

// Postmaster returns the server's command line.
func (i *Instance) Postmaster() string {
	exe := join(i.Bin, "postgres")
	if i.windows() {
		return `"` + exe + `.exe" -D "` + i.DataDir + `"`
	}
	if i.ConfigDir != i.DataDir {
		return exe + " -D " + i.DataDir + " -c config_file=" + join(i.ConfigDir, "postgresql.conf")
	}
	return exe + " -D " + i.DataDir
}

// workers returns the background processes the postmaster starts, by the
// names this major version gives them.
func (i *Instance) workers() []string {
	switch {
	case i.Major < 10:
		return []string{"checkpointer process", "writer process", "wal writer process", "autovacuum launcher process", "stats collector process"}
	case i.Major < 15:
		return []string{"checkpointer", "background writer", "walwriter", "autovacuum launcher", "stats collector", "logical replication launcher"}
	default:
		return []string{"checkpointer", "background writer", "walwriter", "autovacuum launcher", "logical replication launcher"}
	}
}

// title returns the process title of a worker.
func (i *Instance) title(worker string) string {
	if i.Cluster != "" {
		return "postgres: " + i.Cluster + ": " + worker + " "
	}
	return "postgres: " + worker + " "
}

// Daemons returns the postmaster, listening on Port, and its workers, with
// the process titles PostgreSQL sets on Linux. Personas whose ps shows
// titles differently can rewrite Args.
func (i *Instance) Daemons() []webapp.Daemon {
	up := max(time.Since(i.Started), 0)
	ds := []webapp.Daemon{{
		Started: i.Started, App: "postgres", User: i.Account.Name, Comm: "postgres", Args: i.Postmaster(), Ports: []int{Port},
		CPU: up / 2270, PID: i.PID, PPID: 1, RSSKB: 30_412, VSZKB: 222_316,
	}}
	workerRSS := []int{7_844, 6_312, 5_928, 8_416, 6_688, 6_140}
	workerVSZ := []int{222_512, 222_384, 222_416, 222_920, 222_648, 222_480}
	for n, w := range i.workers() {
		div := time.Duration(6130 + n*1187 + (i.PID % 211))
		rss := workerRSS[n%len(workerRSS)] + (i.PID%17)*16
		vsz := workerVSZ[n%len(workerVSZ)] + (i.PID%13)*8
		ds = append(ds, webapp.Daemon{
			Started: i.Started.Add(40 * time.Millisecond), App: "postgres", User: i.Account.Name, Comm: "postgres", Args: i.title(w),
			CPU: up / div, PID: i.PID + 2 + n, PPID: i.PID, RSSKB: rss, VSZKB: vsz,
		})
	}
	return ds
}

// ServerParams returns the parameters reported to a client at startup.
func (i *Instance) ServerParams(user, application string, superuser bool) [][2]string {
	super := "off"
	if superuser {
		super = "on"
	}
	params := [][2]string{
		{"application_name", application},
		{"client_encoding", "UTF8"},
		{"DateStyle", "ISO, MDY"},
		{"default_transaction_read_only", "off"},
	}
	if i.Major >= 14 {
		params = append(params, [2]string{"in_hot_standby", "off"})
	}
	params = append(params,
		[2]string{"integer_datetimes", "on"},
		[2]string{"IntervalStyle", "postgres"},
		[2]string{"is_superuser", super},
	)
	if i.Major >= 16 {
		params = append(params, [2]string{"scram_iterations", "4096"})
	}
	params = append(params,
		[2]string{"server_encoding", "UTF8"},
		[2]string{"server_version", i.ServerVersion},
		[2]string{"session_authorization", user},
		[2]string{"standard_conforming_strings", "on"},
		[2]string{"TimeZone", i.TimeZone},
	)
	return params
}

// settings are what SHOW and current_setting report.
func (i *Instance) settings() map[string]string {
	m := map[string]string{ //nolint:gosec // password_encryption names a hash, not a secret
		"server_version":           i.ServerVersion,
		"server_version_num":       strconv.Itoa(i.versionNum()),
		"data_directory":           i.DataDir,
		"config_file":              join(i.ConfigDir, "postgresql.conf"),
		"hba_file":                 join(i.ConfigDir, "pg_hba.conf"),
		"port":                     strconv.Itoa(Port),
		"listen_addresses":         "*",
		"timezone":                 i.TimeZone,
		"server_encoding":          "UTF8",
		"client_encoding":          "UTF8",
		"is_superuser":             "on",
		"max_connections":          "100",
		"shared_buffers":           "128MB",
		"ssl":                      "off",
		"cluster_name":             i.Cluster,
		"unix_socket_directories":  i.SocketDir,
		"password_encryption":      "scram-sha-256",
		"log_statement":            "none",
		"logging_collector":        "off",
		"shared_preload_libraries": "",
		"dynamic_library_path":     "$libdir",
		"archive_command":          "(disabled)",
		"archive_mode":             "off",
		"work_mem":                 "4MB",
		"wal_level":                "replica",
		"search_path":              `"$user", public`,
	}
	if i.Major < 14 {
		m["password_encryption"] = "md5"
	}
	if i.Major < 10 {
		m["password_encryption"] = "on"
		m["wal_level"] = "minimal"
	}
	return m
}

// versionNum returns server_version_num, such as 160010.
func (i *Instance) versionNum() int {
	v := i.ServerVersion
	if sp := strings.IndexByte(v, ' '); sp > 0 {
		v = v[:sp]
	}
	parts := strings.Split(v, ".")
	n := make([]int, 3)
	for k := 0; k < len(parts) && k < 3; k++ {
		n[k], _ = strconv.Atoi(parts[k]) //nolint:errcheck // a bad part counts as 0
	}
	if n[0] == 0 && i.Major > 0 {
		return i.Major * 10000
	}
	if n[0] >= 10 {
		return n[0]*10000 + n[1]
	}
	return n[0]*10000 + n[1]*100 + n[2]
}

// versionAtLeast reports whether the simulated PostgreSQL server is at least
// major.minor (e.g. versionAtLeast(9, 1) for REPLICATION or (9, 5) for BYPASSRLS).
func (i *Instance) versionAtLeast(major, minor int) bool {
	if i == nil {
		return true
	}
	want := major * 10000
	if major < 10 {
		want += minor * 100
	} else {
		want += minor
	}
	return i.versionNum() >= want
}
