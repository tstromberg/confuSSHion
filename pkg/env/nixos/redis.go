package nixos

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Redis server identity on minas-tirith.
const (
	redisPID      = 2571
	redisUID      = 992
	redisStoreDir = "/nix/store/kz3w8hq1mvb0d6f9xnr2l5sgy7jpc4ai-redis-7.2.7"
)

// addRedis runs the NixOS services.redis.servers."" instance declared in
// database.nix as the hopper ingest job's cursor store. The admin set bind
// to null and opened the firewall so the ingest workers on other hosts could
// reach it, leaving it on every address without a password.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	started := e.BootTime.Add(17 * time.Second)
	e.redis = redis.New(&redis.Install{
		Started: started, Hostname: e.Config.Hostname, Version: "7.2.7",
		Conf: "/run/redis/redis.conf", User: "redis", Group: "redis", Bin: redisStoreDir + "/bin/redis-server",
		Dir: "/var/lib/redis", Kernel: "Linux " + kernelRelease + " x86_64", GCC: "13.3.0", DirMode: 0o700,
		PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"hopper:ingest:cursor":     "8841207",
			"hopper:ingest:last_batch": "2026-12-09T22:14:05-05:00",
			"hopper:ingest:workers":    "3",
		},
	})
	e.redis.Seed(nodes, e.BootTime.AddDate(0, -2, -18))
	e.Units = append(e.Units, debianriscv.Unit{
		Name: "redis.service", Load: "loaded", Active: "active", Sub: "running",
		Description: "Redis Server - redis", MainPID: redisPID, Since: started,
	})
}

// Redis implements redis.Host.
func (e *Env) Redis() *redis.Instance { return e.redis }
