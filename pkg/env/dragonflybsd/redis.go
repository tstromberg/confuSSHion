package dragonflybsd

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// redisPID is the Redis server's process ID; rc.local runs after rc.d.
const redisPID = 931

// redisArgs is the command line rc.local starts Redis with.
const redisArgs = "/usr/local/bin/redis-server --protected-mode no --dir /var/db/redis --daemonize yes"

// addRedis installs Redis 6.0.20 the way the build team did before DPorts
// had a package they trusted: built from source with base gcc, installed
// into /usr/local, and started as root from rc.local with no configuration
// file and protected mode off, so it answers every address without a
// password. The ops portal and the snapshot script keep state in it.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, -7, 0)
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "wheel", MTime: installed}
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(41 * time.Second), Hostname: e.Config.Hostname, Version: "6.0.20", Platform: redis.BSD,
		User: "root", Group: "wheel", Bin: "/usr/local/bin/redis-server", Dir: "/var/db/redis",
		Kernel: "DragonFly " + osRelease + " x86_64", GCC: "8.3.0", PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"h2snap:last":              "ROOT.20261209.031002",
			"synth:last_build":         "2026-12-07T02:41:19Z",
			"opsportal:cache:pfs-list": "ROOT,BUILD,HOME",
		},
	})
	e.redis.Seed(nodes, installed)
	f.File("/etc/rc.local", "root", "wheel", 0o644, "#!/bin/sh\n"+
		"# redis 6.0.20 (make && make install) for opsportal + h2snap\n"+
		redisArgs+"\n")
}

// Redis implements redis.Host.
func (e *Env) Redis() *redis.Instance { return e.redis }
