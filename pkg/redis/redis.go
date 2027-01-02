// Package redis simulates a Redis server a persona runs on port 6379, open
// to the network the way the ones attackers find are: no password, often
// started as root from a source build or a forgotten package.
//
// Behavior follows Install.Version where Redis changed it: error texts,
// which commands exist, the RDB format SAVE writes, and the protected dir
// and dbfilename settings of 7.0 and later. Install.Platform decides where
// cron tables live, the event loop INFO reports, and path syntax.
//
// Each client address gets its own keyspace and configuration, like the
// PostgreSQL decoy's per-address catalog. Commands and replies are recorded
// through a Backend. SAVE writes a real RDB file into the persona's file
// system wherever CONFIG SET dir and dbfilename point, so the planted cron
// job or SSH key lands where the attacker aimed it, and a cron job's
// commands run as cron would run them.
//
// REPLICAOF makes the address's view a replica, as Redis does: it connects
// to the master through the Backend, which reaches only public addresses,
// and writes the payload of the full resynchronization where dir and
// dbfilename point, kept as a sample with the master as its source. MODULE
// LOAD accepts a shared object with RedisModule_OnLoad and registers the
// dotted commands its strings name; those that run a command or open a
// reverse shell run in the persona's shell, never the module's code. EVAL
// is recorded and runs nothing.
package redis

import (
	"cmp"
	"context"
	"crypto/sha1" //nolint:gosec // run IDs, not security
	"encoding/hex"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Port is Redis's port.
const Port = 6379

// Per-address state limits.
const (
	maxClients   = 1024    // addresses with their own keyspace
	maxKeys      = 4096    // keys one address may hold
	maxDataBytes = 4 << 20 // bytes of values one address may hold
)

// Host is a persona that runs a Redis server.
type Host interface {
	Redis() *Instance
}

// Platforms, by how Redis behaves on them.
const (
	Linux   = "linux" // the default
	BSD     = "bsd"
	Darwin  = "darwin"
	Solaris = "solaris"
	AIX     = "aix"
	Haiku   = "haiku"
	Windows = "windows" // Microsoft Open Tech's port
)

// Install describes a Redis installation.
type Install struct {
	Started  time.Time
	Keys     map[string]string // keys every client finds
	Conf     string            // the configuration file, or "" when started without one
	User     string            // the server's account; root on a hand-started build
	Group    string
	Bin      string // such as /usr/local/bin/redis-server
	Version  string // such as "6.0.16"
	Dir      string // the working directory, where dump.rdb goes
	Kernel   string // uname -srm, for INFO's os field
	GCC      string // the compiler version the build reports, such as "11.4.0"
	Hostname string
	Platform string // Linux when empty
	// CronSpool is the directory of per-user cron tables cron reads, such
	// as /var/spool/cron/crontabs/ on Debian or /var/spool/cron/ on Red Hat;
	// empty for the platform's usual one, or where no cron runs.
	CronSpool         string
	TotalSystemMemory int64       // host RAM in bytes for INFO; defaults to 33395740672 (~31.10G) when zero
	Bits              int         // the build's word size, 64 when zero
	DirMode           fs.FileMode // the data directory's mode, 0755 when zero
	PID               int
	PPID              int
}

// Instance is a running Redis server.
type Instance struct { //nolint:govet // Install leads, as embedded fields should
	Install

	runID         string
	replicationID string
	buildID       string
	mu            sync.Mutex
	state         map[string]*client // by client address
}

// client is one address's view of the server.
type client struct {
	saved   time.Time
	keys    map[string]string
	config  map[string]string
	modules map[string]module  // by name
	cancel  context.CancelFunc // ends the replication REPLICAOF started
	master  string             // host:port a REPLICAOF named, or ""
	size    int                // bytes of keys and values
	changes int                // writes since the last SAVE
	gen     int                // counts REPLICAOF commands, so a replication can tell it was superseded
	linkUp  bool               // a sync from master completed
}

// New returns the server in.
func New(in *Install) *Instance {
	if in.Platform == "" {
		in.Platform = Linux
	}
	in.Bits = cmp.Or(in.Bits, 64)
	in.DirMode = cmp.Or(in.DirMode, 0o755)
	if in.CronSpool == "" {
		in.CronSpool = map[string]string{
			Linux: "/var/spool/cron/crontabs/", BSD: "/var/cron/tabs/", Darwin: "/usr/lib/cron/tabs/",
			Solaris: "/var/spool/cron/crontabs/", AIX: "/var/spool/cron/crontabs/",
		}[in.Platform]
	}
	identity := in.Hostname + "redis" + in.Started.String()
	sum := sha1.Sum([]byte(identity))                          //nolint:gosec // run IDs, not security
	replication := sha1.Sum([]byte("replication:" + identity)) //nolint:gosec // replication IDs, not security
	// The simulated build is identified by its release and toolchain. The
	// checksum stays stable when the same build starts a new process.
	build := fmt.Sprintf("%s|%s|%d|%s", in.Version, in.Platform, in.Bits, in.GCC)
	return &Instance{
		Install: *in, runID: hex.EncodeToString(sum[:]), replicationID: hex.EncodeToString(replication[:]),
		buildID: fmt.Sprintf("%016x", crc64([]byte(build))), state: map[string]*client{},
	}
}

// client returns ip's state, created on first use.
func (i *Instance) client(ip string) *client {
	if c, ok := i.state[ip]; ok {
		return c
	}
	if len(i.state) >= maxClients {
		clear(i.state)
	}
	c := &client{keys: maps.Clone(i.Keys), config: i.defaultConfig(), saved: i.Started}
	for k, v := range c.keys {
		c.size += len(k) + len(v)
	}
	i.state[ip] = c
	return c
}

func (i *Instance) defaultConfig() map[string]string {
	return map[string]string{
		"dir": i.Dir, "dbfilename": "dump.rdb", "requirepass": "", "masterauth": "",
		"bind": "", "protected-mode": "no", "port": strconv.Itoa(Port), "maxmemory": "0",
		"appendonly": "no", "save": "3600 1 300 100 60 10000", "slave-read-only": "yes",
		"replica-read-only": "yes", "databases": "16", "logfile": "", "daemonize": "no",
		"timeout": "0", "tcp-keepalive": "300", "loglevel": "notice", "maxclients": "10000",
	}
}

// atLeast reports whether the server is version major.minor or later.
func (i *Instance) atLeast(major, minor int) bool {
	parts := strings.SplitN(i.Version, ".", 3)
	ma, _ := strconv.Atoi(parts[0]) //nolint:errcheck // a malformed version reads as 0
	var mi int
	if len(parts) > 1 {
		mi, _ = strconv.Atoi(parts[1]) //nolint:errcheck // a malformed version reads as 0
	}
	return ma > major || (ma == major && mi >= minor)
}

// Privileged reports whether the server may write anywhere: it runs as
// root, or on Windows, whose file permissions are not simulated.
func (i *Instance) Privileged() bool { return i.User == "root" || i.Platform == Windows }

// windows reports whether paths are Windows paths.
func (i *Instance) windows() bool { return i.Platform == Windows }

// multiplexer is the event loop INFO reports.
func (i *Instance) multiplexer() string {
	return map[string]string{
		Linux: "epoll", BSD: "kqueue", Darwin: "kqueue", Solaris: "evport", AIX: "select", Haiku: "select", Windows: "WinSock_IOCP",
	}[i.Platform]
}

// memAllocator is the allocator INFO reports. Redis defaults to jemalloc on
// Linux and libc on BSD, macOS, Solaris, AIX, Haiku, and Windows.
func (i *Instance) memAllocator() string {
	if i.Platform == Linux {
		return "jemalloc-5.1.0"
	}
	return "libc"
}

func (i *Instance) totalSystemMemory() int64 {
	if i.TotalSystemMemory > 0 {
		return i.TotalSystemMemory
	}
	return 33_395_740_672
}

// Daemons returns the server process. Where Redis can rename its process,
// it shows its listening address; elsewhere ps shows its command line.
func (i *Instance) Daemons() []webapp.Daemon {
	comm, args := "redis-server", i.Bin+" *:"+strconv.Itoa(Port)
	switch i.Platform {
	case Solaris, AIX, Haiku:
		args = strings.TrimSpace(i.Bin + " " + i.Conf)
	case Windows:
		comm, args = "redis-server.exe", `"`+i.Bin+`" --service-run "`+i.Conf+`"`
	default:
	}
	return []webapp.Daemon{{
		PID: i.PID, PPID: i.PPID, User: i.User, Comm: comm, Args: args,
		Started: i.Started, CPU: 41 * time.Second, RSSKB: 9_816, VSZKB: 63_248, Ports: []int{Port},
	}}
}

// Seed writes the installation into nodes.
func (i *Instance) Seed(nodes map[string]*vfs.Node, installed time.Time) {
	f := webapp.Files{Nodes: nodes, Owner: i.User, Group: i.Group, MTime: installed}
	root := webapp.RootGroup(nodes)
	dir := webapp.VFSPath(i.Dir)
	f.Dir(dir, i.User, i.Group, i.DirMode)
	f.File(dir+"/dump.rdb", i.User, i.Group, 0o644, string(i.rdb(i.Keys, installed)))
	bin := webapp.VFSPath(i.Bin)
	binDir, ext := bin[:strings.LastIndexByte(bin, '/')], ""
	magic := map[string][]byte{
		Darwin: []byte("\xcf\xfa\xed\xfe\x07\x00\x00\x01"), AIX: []byte("\x01\xf7"), Windows: []byte("MZ\x90\x00"),
	}[i.Platform]
	if magic == nil {
		magic = []byte("\x7fELF\x02\x01\x01")
	}
	if i.windows() {
		ext = ".exe"
	}
	f.Synthetic(bin, "root", root, 0o755, magic, 9_634_216)
	f.Synthetic(binDir+"/redis-cli"+ext, "root", root, 0o755, magic, 5_174_088)
	f.Synthetic(binDir+"/redis-benchmark"+ext, "root", root, 0o755, magic, 4_887_456)
}

// uptime returns how long the server has run.
func (i *Instance) uptime(now time.Time) time.Duration { return now.Sub(i.Started) }

// info returns INFO's report on sections (all when empty) for c.
func (i *Instance) info(c *client, section string, now time.Time) string {
	up := i.uptime(now)
	var b strings.Builder
	add := func(name string, kv ...string) {
		if section != "" && section != "all" && section != "everything" && section != "default" && !strings.EqualFold(section, name) {
			return
		}
		if b.Len() > 0 {
			b.WriteString("\r\n")
		}
		b.WriteString("# " + name + "\r\n")
		for j := 0; j+1 < len(kv); j += 2 {
			b.WriteString(kv[j] + ":" + kv[j+1] + "\r\n")
		}
	}
	itoa := strconv.Itoa
	server := []string{
		"redis_version", i.Version, "redis_git_sha1", "00000000", "redis_git_dirty", "0",
		"redis_build_id", i.buildID, "redis_mode", "standalone", "os", i.Kernel,
		"arch_bits", strconv.Itoa(i.Bits),
	}
	clients := []string{"connected_clients", "1"}
	if i.atLeast(6, 2) { // built as C11, without USE_PROCESSOR_CLOCK
		server = append(server, "monotonic_clock", "POSIX clock_gettime",
			"multiplexing_api", i.multiplexer(), "atomicvar_api", "c11-builtin",
			"gcc_version", i.GCC, "process_id", itoa(i.PID), "process_supervised", "no", "run_id", i.runID,
			"tcp_port", itoa(Port), "server_time_usec", strconv.FormatInt(now.UnixMicro(), 10))
		clients = append(clients, "cluster_connections", "0", "maxclients", c.config["maxclients"])
	} else {
		server = append(server, "multiplexing_api", i.multiplexer(), "atomicvar_api", "atomic-builtin",
			"gcc_version", i.GCC, "process_id", itoa(i.PID), "run_id", i.runID, "tcp_port", itoa(Port))
	}
	server = append(server, "uptime_in_seconds", itoa(int(up.Seconds())),
		"uptime_in_days", itoa(int(up.Hours()/24)), "hz", "10", "configured_hz", "10",
		"lru_clock", itoa(int(now.Unix()&0xffffff)), "executable", i.Bin, "config_file", i.Conf)
	clients = append(clients, "client_recent_max_input_buffer", "8",
		"client_recent_max_output_buffer", "0", "blocked_clients", "0")
	if i.atLeast(6, 0) {
		server = append(server, "io_threads_active", "0")
		clients = append(clients, "tracking_clients", "0", "clients_in_timeout_table", "0")
	}
	add("Server", server...)
	add("Clients", clients...)
	if i.atLeast(5, 0) {
		add("Memory", i.infoMemory(c)...)
		add("Persistence", i.infoPersistence(c)...)
		add("Stats", i.infoStats(up)...)
	} else {
		used := 866_000 + c.size
		const rss = 10_051_584
		total := i.totalSystemMemory()
		add("Memory", "used_memory", itoa(used), "used_memory_human", redisHumanBytes(int64(used)),
			"used_memory_rss", itoa(rss), "used_memory_rss_human", redisHumanBytes(rss), "used_memory_peak", itoa(used+41_216),
			"total_system_memory", strconv.FormatInt(total, 10), "total_system_memory_human", redisHumanBytes(total),
			"maxmemory", "0", "maxmemory_human", "0B", "maxmemory_policy", "noeviction",
			"mem_fragmentation_ratio", redisRatio(rss, used), "mem_allocator", i.memAllocator())
		add("Persistence", "loading", "0", "rdb_changes_since_last_save", itoa(c.changes),
			"rdb_bgsave_in_progress", "0", "rdb_last_save_time", itoa(int(c.saved.Unix())),
			"rdb_last_bgsave_status", "ok", "aof_enabled", "0", "aof_rewrite_in_progress", "0")
		add("Stats", "total_connections_received", itoa(1_000+int(up.Hours())*3),
			"total_commands_processed", itoa(40_000+int(up.Minutes())*7), "instantaneous_ops_per_sec", "0",
			"rejected_connections", "0", "expired_keys", "0", "evicted_keys", "0",
			"keyspace_hits", itoa(9_000+int(up.Minutes())), "keyspace_misses", "312")
	}
	replication := []string{"role", "master", "connected_slaves", "0"}
	if c.master != "" {
		host, port, _ := net.SplitHostPort(c.master) //nolint:errcheck // joined by REPLICAOF
		link, io := "down", "-1"
		if c.linkUp {
			link, io = "up", "1"
		}
		replication = []string{"role", "slave", "master_host", host, "master_port", port,
			"master_link_status", link, "master_last_io_seconds_ago", io, "master_sync_in_progress", "0",
			"slave_repl_offset", "1", "slave_priority", "100", "slave_read_only", "1", "connected_slaves", "0",
		}
	}
	if i.atLeast(4, 0) {
		replication = append(replication, "master_replid", i.replicationID, "master_replid2", strings.Repeat("0", 40))
	}
	replication = append(replication, "master_repl_offset", "0")
	if i.atLeast(4, 0) {
		replication = append(replication, "second_repl_offset", "-1")
	}
	replication = append(replication, "repl_backlog_active", "0", "repl_backlog_size", "1048576",
		"repl_backlog_first_byte_offset", "0", "repl_backlog_histlen", "0")
	add("Replication", replication...)
	add("CPU", "used_cpu_sys", "29.104822", "used_cpu_user", "12.448871",
		"used_cpu_sys_children", "0.002312", "used_cpu_user_children", "0.000801")
	if i.atLeast(6, 0) {
		add("Modules")
	}
	if i.atLeast(3, 0) {
		add("Cluster", "cluster_enabled", "0")
	}
	var ks []string
	if len(c.keys) > 0 {
		ks = []string{"db0", "keys=" + itoa(len(c.keys)) + ",expires=0,avg_ttl=0"}
	}
	add("Keyspace", ks...)
	return b.String()
}
