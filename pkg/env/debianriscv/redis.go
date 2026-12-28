package debianriscv

import (
	"cmp"
	"slices"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// redisPID is the Redis server's process ID.
const redisPID = 466

// addRedis runs Redis 6.0.20 the way the build farm's admin did when the
// riscv64 package was missing: built in its source tree under /opt and
// started there as root from /etc/rc.local with no configuration file and
// protected mode off, so the workers' job results reach it from any address.
// It runs after addWebApps, adding the server's process and unit itself.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	const src = "/opt/redis-6.0.20"
	installed := e.BootTime.AddDate(0, -4, -9)
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(15 * time.Second), Hostname: e.Config.Hostname, Version: "6.0.20",
		User: "root", Group: "root", Bin: src + "/src/redis-server", Dir: src,
		Kernel: "Linux " + kernelRelease + " riscv64", GCC: "14.2.0", PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"rv-worker:queue:pending":    "0",
			"rv-worker:last_build":       "linux-6.12.27-riscv64 ok 2026-12-06T22:41:09Z",
			"dashboard:cache:build_list": `[{"job":"gcc-14","status":"passed"},{"job":"llvm-19","status":"failed"}]`,
		},
	})
	e.redis.Seed(nodes, installed)
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: installed}
	f.File("/etc/rc.local", "root", "root", 0o755, "#!/bin/sh -e\n#\n# rc.local\n\n"+
		"# no redis package for riscv64 yet, run the build from source\n"+
		"cd "+src+" && "+src+"/src/redis-server --protected-mode no >/var/log/redis.log 2>&1 &\n\nexit 0\n")

	d := e.redis.Daemons()[0]
	e.Processes = append(e.Processes, Process{
		PID: d.PID, PPID: d.PPID, UID: 0, User: d.User, TTY: "?", Stat: "Sl", Start: d.Started, // backgrounded by rc.local, not a session leader
		VSZKB: d.VSZKB, RSSKB: d.RSSKB, CPUTime: d.CPU, Cmd: d.Comm, Args: d.Args,
	})
	slices.SortStableFunc(e.Processes, func(a, b Process) int { return cmp.Compare(a.PID, b.PID) })
	e.Units = append(e.Units, linuxcmd.Unit{
		Name: "rc-local.service", Load: "loaded", Active: "active", Sub: "running",
		Description: "/etc/rc.local Compatibility", MainPID: redisPID, Since: e.redis.Started,
	})
}

// redisSockets returns the server's sockets: with no bind directive Redis
// listens on the IPv6-only wildcard, then the IPv4 one.
func (e *Env) redisSockets() []linuxcmd.WebSocket {
	l := webapp.Listener{Port: redis.Port, Daemon: e.redis.Daemons()[0]}
	return []linuxcmd.WebSocket{
		{Listener: l, Addr: "0.0.0.0", Backlog: 511, FD: 7},
		{Listener: l, Addr: "[::]", Backlog: 511, FD: 6},
	}
}

// Redis implements redis.Host.
func (e *Env) Redis() *redis.Instance { return e.redis }
