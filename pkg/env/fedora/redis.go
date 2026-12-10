package fedora

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// redisPID is the Redis server's process ID.
const redisPID = 958

// addRedis installs the Redis 5.0.14 an admin built from source into
// /usr/local before the ops-redis container existed. It still starts as
// root with /etc/redis.conf, listening on every address without a password,
// because the inventory importer and the operations portal read their
// bookkeeping keys from it.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(18 * time.Second), Hostname: e.Config.Hostname, Version: "5.0.14",
		Conf: "/etc/redis.conf", User: "root", Group: "root", Bin: "/usr/local/bin/redis-server",
		Dir: "/var/lib/redis", Kernel: "Linux " + kernelRelease + " x86_64", GCC: "14.2.1",
		CronSpool: "/var/spool/cron/", PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"inventory:last_import":  "2026-11-28T02:00:04Z",
			"inventory:import:hosts": "412",
			"opsportal:maintenance":  "0",
		},
	})
	e.redis.Seed(nodes, e.BootTime.AddDate(-1, -5, 0))
}

// Redis implements redis.Host.
func (e *Env) Redis() *redis.Instance { return e.redis }
