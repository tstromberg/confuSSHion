package openeuler

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// redisPID is the Redis server's process ID.
const redisPID = 1163

// addRedis installs openEuler's redis 6.2.7 package. Rather than enable
// its systemd unit, an admin starts it by hand as root after each reboot
// with "redis-server /etc/redis.conf", a configuration loosened to listen on
// every address without a password, for the operations portal's cache.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(9 * time.Minute), Hostname: e.Config.Hostname, Version: "6.2.7",
		Conf: "/etc/redis.conf", User: "root", Group: "root", Bin: "/usr/bin/redis-server",
		Dir: "/var/lib/redis", Kernel: "Linux " + kernelRelease + " loongarch64", GCC: "10.3.1",
		CronSpool: "/var/spool/cron/", PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"opsportal:cache:nav":        `{"items":["dashboards","inventory","reports"],"rev":14}`,
			"opsportal:maintenance":      "0",
			"eulerdb:report:last_export": "2026-12-08T01:15:42+08:00",
		},
	})
	e.redis.Seed(nodes, e.BootTime.AddDate(0, -4, -3))
}

// Redis implements redis.Host.
func (e *Env) Redis() *redis.Instance { return e.redis }
