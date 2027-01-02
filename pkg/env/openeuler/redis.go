package openeuler

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// redisPID is the Redis server's process ID.
const redisPID = 1163

// redisConfPath is where the redis6 package puts its configuration.
const redisConfPath = "/etc/redis/redis.conf"

// addRedis installs openEuler's redis 6.2.7 package. Rather than enable
// its systemd unit, an admin starts it by hand as root after each reboot
// with "redis-server /etc/redis/redis.conf", a configuration loosened to listen on
// every address without a password, for the operations portal's cache.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(9 * time.Minute), Hostname: e.Config.Hostname, Version: "6.2.7",
		Conf: redisConfPath, User: "root", Group: "root", Bin: "/usr/bin/redis-server",
		Dir: "/var/lib/redis", Kernel: "Linux " + kernelRelease + " loongarch64", GCC: "12.3.1",
		CronSpool: "/var/spool/cron/", PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"opsportal:cache:nav":        `{"items":["dashboards","inventory","reports"],"rev":14}`,
			"opsportal:maintenance":      "0",
			"eulerdb:report:last_export": "2026-12-08T01:15:42+08:00",
		},
	})
	installed := e.BootTime.AddDate(0, -4, -3)
	e.redis.Seed(nodes, installed)
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: installed}
	f.Dir("/etc/redis", "root", "root", 0o755)
	f.File(redisConfPath, "root", "root", 0o640, `# Redis configuration file example.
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
pidfile /var/run/redis_6379.pid
loglevel notice
logfile /var/log/redis/redis.log
databases 16
always-show-logo no
set-proc-title yes
proc-title-template "{title} {listen-addr} {server-mode}"
stop-writes-on-bgsave-error yes
rdbcompression yes
rdbchecksum yes
dbfilename dump.rdb
dir /var/lib/redis
appendonly no
`)
}

// Redis implements redis.Host.
func (e *Env) Redis() *redis.Instance { return e.redis }
