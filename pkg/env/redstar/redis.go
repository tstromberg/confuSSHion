package redstar

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// redisPID is the Redis server's process ID.
const redisPID = 1156

// addRedis installs Redis 2.8.19, which an admin built from source into
// /usr/local with the system compiler, since the distribution ships none.
// rc.local starts it as root with /etc/redis.conf, which sets daemonize but
// no bind address or password, as a cache for the kccdb sync jobs.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(41 * time.Second), Hostname: e.Config.Hostname, Version: "2.8.19",
		Conf: "/etc/redis.conf", User: "root", Group: "root", Bin: "/usr/local/bin/redis-server",
		Dir: "/var/lib/redis", Kernel: "Linux " + kernelRelease + " i686", GCC: "4.4.7", Bits: 32,
		CronSpool: "/var/spool/cron/", PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"kccdb:sync:last":     "2026-12-09 03:00:11",
			"kccdb:sync:rows":     "18244",
			"rsbav:sigdb:version": "20131102",
		},
	})
	e.redis.Seed(nodes, e.BootTime.AddDate(0, 0, -150))
}

// Redis implements redis.Host.
func (e *Env) Redis() *redis.Instance { return e.redis }
