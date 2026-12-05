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
	tables    map[string]*table
	objects   map[uint32][]byte
	functions map[string]string // name to C symbol, or "program:" and a command
	used      int               // bytes of rows and large objects, against maxClientState
	nextOID   uint32
	demoted   bool // ALTER ROLE postgres NOSUPERUSER
	mu        sync.Mutex
}

type table struct {
	name string
	cols []column
	rows [][]*string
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
		c = &client{tables: map[string]*table{}, objects: map[uint32][]byte{}, functions: map[string]string{}, nextOID: 16_400}
		i.clients[ip] = c
	}
	return c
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

// recount recomputes the budget used after rows or objects are removed.
// Call it with c.mu held.
func (c *client) recount() {
	c.used = 0
	for _, t := range c.tables {
		for _, r := range t.rows {
			c.used += rowBytes(r)
		}
	}
	for _, o := range c.objects {
		c.used += objectOverhead + len(o)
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
		Started: i.Started, User: i.Account.Name, Comm: "postgres", Args: i.Postmaster(), Ports: []int{Port},
		CPU: up / 2400, PID: i.PID, PPID: 1, RSSKB: 30_412, VSZKB: 222_316,
	}}
	for n, w := range i.workers() {
		ds = append(ds, webapp.Daemon{
			Started: i.Started.Add(40 * time.Millisecond), User: i.Account.Name, Comm: "postgres", Args: i.title(w),
			CPU: up / time.Duration(6000+n*1000), PID: i.PID + 2 + n, PPID: i.PID, RSSKB: 6_204 + n*311, VSZKB: 222_448 + n*96,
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
		"server_version":          i.ServerVersion,
		"server_version_num":      strconv.Itoa(i.versionNum()),
		"data_directory":          i.DataDir,
		"config_file":             join(i.ConfigDir, "postgresql.conf"),
		"hba_file":                join(i.ConfigDir, "pg_hba.conf"),
		"port":                    strconv.Itoa(Port),
		"listen_addresses":        "*",
		"timezone":                i.TimeZone,
		"server_encoding":         "UTF8",
		"client_encoding":         "UTF8",
		"is_superuser":            "on",
		"max_connections":         "100",
		"shared_buffers":          "128MB",
		"ssl":                     "off",
		"cluster_name":            i.Cluster,
		"unix_socket_directories": i.SocketDir,
		"password_encryption":     "scram-sha-256",
	}
	if i.Major < 14 {
		m["password_encryption"] = "md5"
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
	if n[0] >= 10 {
		return n[0]*10000 + n[1]
	}
	return n[0]*10000 + n[1]*100 + n[2]
}
