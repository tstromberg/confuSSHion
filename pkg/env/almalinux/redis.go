package almalinux

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// redisPID is the Redis server's process ID.
const redisPID = 1043

// addRedis installs AppStream's redis 6.2 package, which the ops portal's
// developers asked for as a session and job cache. Its systemd unit runs it
// as the redis account, but they edited the packaged configuration to bind
// every address with protected mode off so the Kyiv office could reach it.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -47)
	webapp.AddAccount(nodes, webapp.Account{
		Name: "redis", GECOS: "Redis Database Server", Home: "/var/lib/redis", Shell: "/sbin/nologin", UID: 981, GID: 981,
	}, installed)
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(30 * time.Second), Hostname: e.Config.Hostname, Version: "6.2.7",
		Conf: "/etc/redis/redis.conf", User: "redis", Group: "redis", Bin: "/usr/bin/redis-server",
		Dir: "/var/lib/redis", Kernel: "Linux " + kernelRelease + " x86_64", GCC: "11.4.1", DirMode: 0o750,
		CronSpool: "/var/spool/cron/", PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"opsportal:feature:maintenance_banner": "off",
			"opsportal:cache:dashboard:version":    "2026.11.3",
			"ops:nightly-backup:last_ok":           "2026-12-09T23:30:02+02:00",
		},
	})
	e.redis.Seed(nodes, installed)
	e.Units = append(e.Units, debianriscv.Unit{
		Name: "redis.service", Load: "loaded", Active: "active", Sub: "running",
		Description: "Redis persistent key-value database", MainPID: redisPID, Since: e.redis.Started,
	})
}

// Redis implements redis.Host.
func (e *Env) Redis() *redis.Instance { return e.redis }
