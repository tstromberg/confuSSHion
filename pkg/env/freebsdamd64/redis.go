package freebsdamd64

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// redisPID is the Redis server's process ID.
const redisPID = 896

// addRedis installs the databases/redis62 package as the customer portal's
// session cache. The port's rc.d script starts it as redis, enabled in
// rc.conf; when the portal moved to its own subnet the admin changed the
// sample configuration's bind line to every address and turned
// protected-mode off rather than set a password.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -64)
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "wheel", MTime: installed}
	webapp.AddAccount(nodes, webapp.Account{
		Name: "redis", UID: 535, GID: 535, GECOS: "Redis Database Server", Home: "/var/db/redis", Shell: "/usr/sbin/nologin",
	}, installed)
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(33 * time.Second), Hostname: e.Config.Hostname, Version: "6.2.20", Platform: redis.BSD,
		User: "redis", Group: "redis", Bin: "/usr/local/bin/redis-server", Conf: "/usr/local/etc/redis.conf",
		Dir: "/var/db/redis", Kernel: "FreeBSD " + e.identity.release + " " + e.identity.arch, GCC: "4.2.1",
		PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"custportal:sess:9f2c41d07be3a6e8":     `{"cookie":{"originalMaxAge":86400000,"httpOnly":true,"path":"/"},"uid":1042}`,
			"custportal:ratelimit:login:10.9.8.41": "3",
			"custportal:build_id":                  "kq7Rz2mXwP4sVb1nT8yLc",
		},
	})
	e.redis.Seed(nodes, installed)
	f.File("/usr/local/etc/redis.conf", "root", "wheel", 0o644, redisConf)
	f.Dir("/var/run/redis", "redis", "redis", 0o755)
	f.Dir("/var/log/redis", "redis", "redis", 0o755)
	f.File("/usr/local/etc/rc.d/redis", "root", "wheel", 0o555, redisRCScript)
	f.Append("/etc/rc.conf", "redis_enable=\"YES\"\n")
}

// Redis implements redis.Host.
func (e *Env) Redis() *redis.Instance { return e.redis }

// redisConf is the port's sample configuration with the lines the admin
// changed; the rest of the sample's comments are left out.
const redisConf = `# Redis configuration file example.
#
# Note that in order to read the configuration file, Redis must be
# started with the file path as first argument:
#
# ./redis-server /path/to/redis.conf

# bind 127.0.0.1 -::1
bind * -::*
protected-mode no
port 6379
tcp-backlog 511
timeout 0
tcp-keepalive 300
daemonize yes
pidfile /var/run/redis/redis.pid
loglevel notice
logfile /var/log/redis/redis.log
databases 16
always-show-logo no
set-proc-title yes
save 3600 1
save 300 100
save 60 10000
stop-writes-on-bgsave-error yes
rdbcompression yes
rdbchecksum yes
dbfilename dump.rdb
dir /var/db/redis/
appendonly no
`

// redisRCScript is the rc.d script the databases/redis62 port installs.
const redisRCScript = `#!/bin/sh

# PROVIDE: redis
# REQUIRE: LOGIN
# BEFORE:  securelevel
# KEYWORD: shutdown

# Add the following line to /etc/rc.conf to enable redis:
#
#redis_enable="YES"
#redis_profiles="" (optional)
#
# Define profiles here to run separate redis instances:
#
#redis_profiles="foo bar" #  Script uses /usr/local/etc/redis-NAME.conf respectively.
#			     #  For correct script working please update pidfile entries in
#			     #  redis-NAME.conf files.

. /etc/rc.subr

name="redis"
rcvar="${name}_enable"

extra_commands="reload"

command="/usr/local/bin/redis-server"
pidfile="/var/run/redis/$name.pid"

# read configuration and set defaults
load_rc_config "$name"
: ${redis_enable="NO"}
: ${redis_user="redis"}
: ${redis_config="/usr/local/etc/$name.conf"}

command_args="${redis_config}"
required_files="${redis_config}"

run_rc_command "$1"
`
