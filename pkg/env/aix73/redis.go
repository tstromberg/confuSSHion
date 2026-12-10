package aix73

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// redisPID is the Redis server's process ID.
const redisPID = 3670254

// addRedis installs Redis 6.0.20 into the AIX Toolbox's /opt/freeware tree
// as a cache for the claims batch jobs. It is started as root from
// /etc/inittab with protected mode turned off and no password, because the
// Kestra flows on the application servers poll its queue keys.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -96)
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(61 * time.Second), Hostname: e.Config.Hostname, Version: "6.0.20",
		Platform: redis.AIX, User: "root", Group: "system", Bin: "/opt/freeware/bin/redis-server",
		Conf: "/opt/freeware/etc/redis.conf", Dir: "/var/redis", Kernel: "AIX 3 " + machineID,
		GCC: "10.3.0", PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"claims:batch:last_id":  "20931",
			"claims:queue:pending":  "17",
			"claims:export:running": "0",
		},
	})
	e.redis.Seed(nodes, installed)

	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "system", MTime: installed}
	f.File("/opt/freeware/etc/redis.conf", "root", "system", 0o644,
		"# bind 127.0.0.1\nprotected-mode no\nport 6379\ndaemonize yes\n"+
			"pidfile /var/run/redis_6379.pid\nloglevel notice\nlogfile /var/redis/redis.log\n"+
			"databases 16\nsave 900 1\nsave 300 10\nsave 60 10000\ndbfilename dump.rdb\ndir /var/redis\n")
	f.Append("/etc/inittab", "redis:2:once:/opt/freeware/bin/redis-server /opt/freeware/etc/redis.conf >/dev/console 2>&1\n")
}

// Redis implements redis.Host.
func (e *Env) Redis() *redis.Instance { return e.redis }
