package openbsdarm64

import (
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// redisPID is the Redis server's process ID; OpenBSD hands out random ones.
const redisPID = 31507

// addRedis installs the redis package as the edge portal's job queue. The
// admin pointed the package's configuration at every address so the
// devices could reach it, then cleared protected mode with rcctl set redis
// flags instead of setting a password; rcctl enable added it to
// pkg_scripts.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -41)
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "wheel", MTime: installed}
	webapp.AddAccount(nodes, webapp.Account{
		Name: "_redis", UID: 686, GID: 686, GECOS: "Redis Server", Home: "/var/redis", Shell: "/sbin/nologin",
	}, installed)
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(30 * time.Second), Hostname: e.Config.Hostname, Version: "7.2.7", Platform: redis.BSD,
		User: "_redis", Group: "_redis", Bin: "/usr/local/sbin/redis-server", Conf: "/etc/redis/redis.conf",
		Dir: "/var/redis", Kernel: "OpenBSD " + osRelease + " arm64", GCC: "4.2.1", PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"bull:telemetry:id":            "48213",
			"bull:telemetry:stalled-check": "1796203511422",
			"portal:device:edge-0417:seen": "2026-12-02T17:44:09Z",
		},
	})
	e.redis.Seed(nodes, installed)
	f.File("/etc/redis/redis.conf", "root", "_redis", 0o640, redisConf)
	f.Dir("/var/run/redis", "_redis", "_redis", 0o755)
	f.File("/etc/rc.d/redis", "root", "wheel", 0o555, `#!/bin/ksh

daemon="/usr/local/sbin/redis-server"
daemon_flags="/etc/redis/redis.conf"
daemon_user="_redis"

. /etc/rc.d/rc.subr

pexp="redis-server: ${daemon}.*"
rc_reload=NO

rc_cmd $1
`)
	// rcctl set writes the flags; rcctl enable appends to pkg_scripts.
	const conf = "/etc/rc.conf.local"
	f.Append(conf, "redis_flags=/etc/redis/redis.conf --protected-mode no\n")
	lines := strings.Split(env.ReadNodeText(nodes[conf]), "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "pkg_scripts=") {
			lines[i] = l + " redis"
			webapp.Replace(nodes, conf, strings.Join(lines, "\n"), installed)
			return
		}
	}
	f.Append(conf, "pkg_scripts=redis\n")
}

// Redis implements redis.Host.
func (e *Env) Redis() *redis.Instance { return e.redis }

// redisConf is the package's configuration with the bind line the admin
// changed; the rest of the sample's comments are left out.
const redisConf = `# Redis configuration file example.
#
# Note that in order to read the configuration file, Redis must be
# started with the file path as first argument:
#
# ./redis-server /path/to/redis.conf

# bind 127.0.0.1 -::1
bind * -::*
protected-mode yes
port 6379
tcp-backlog 511
timeout 0
tcp-keepalive 300
daemonize yes
pidfile /var/run/redis/redis_6379.pid
loglevel notice
logfile ""
syslog-enabled yes
syslog-ident redis
databases 16
always-show-logo no
set-proc-title yes
proc-title-template "{title} {listen-addr} {server-mode}"
stop-writes-on-bgsave-error yes
rdbcompression yes
rdbchecksum yes
dbfilename dump.rdb
dir /var/redis/
appendonly no
`
