package opensuse

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// redisPID is the Redis server's process ID.
const redisPID = 1046

// addRedis installs Redis 6.0.20, which an admin built from source into
// /usr/local because Leap's own package was too old for the operations
// portal. /etc/init.d/after.local starts it as root from /var/lib/redis with
// no configuration file, so it listens on every address without a password.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(22 * time.Second), Hostname: e.Config.Hostname, Version: "6.0.20",
		User: "root", Group: "root", Bin: "/usr/local/bin/redis-server", Dir: "/var/lib/redis",
		Kernel: "Linux " + kernelRelease + " x86_64", GCC: "7.5.0",
		CronSpool: "/var/spool/cron/tabs/", PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"opsportal:maintenance":     "0",
			"opsportal:cache:menu:rev":  "9",
			"susedb:report:last_export": "2026-12-08T02:05:17+01:00",
		},
	})
	installed := e.BootTime.AddDate(0, -7, -12)
	e.redis.Seed(nodes, installed)
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: installed}
	f.File("/etc/init.d/after.local", "root", "root", 0o744,
		"#! /bin/sh\n#\n# Here you should add things, that should happen directly after\n# runlevel has been reached.\n#\n"+
			"cd /var/lib/redis && /usr/local/bin/redis-server >/dev/null 2>&1 &\n")
}

// Redis implements redis.Host.
func (e *Env) Redis() *redis.Instance { return e.redis }
