package astralinux

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// redisPID is the Redis server's process ID.
const redisPID = 931

// addRedis installs the distribution's redis-server 5:5.0.3 package, which
// runs as the unprivileged redis account under systemd. The Ops Portal team
// commented out its bind line and turned protected mode off so the portal
// containers could reach it, leaving it open to the network without a
// password.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, -3, -17)
	webapp.AddAccount(nodes, webapp.Account{
		Name: "redis", Home: "/var/lib/redis", Shell: "/usr/sbin/nologin", UID: 108, GID: 116,
	}, installed)
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(14 * time.Second), Hostname: e.Config.Hostname, Version: "5.0.3",
		User: "redis", Group: "redis", Bin: "/usr/bin/redis-server", Conf: "/etc/redis/redis.conf",
		Dir: "/var/lib/redis", Kernel: "Linux " + kernelRelease + " x86_64", GCC: "8.3.0", DirMode: 0o750,
		PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"portal:sessions:active":   "3",
			"portal:report:daily:lock": "0",
			"m9:rack:D12:power_w":      "412",
		},
	})
	e.redis.Seed(nodes, installed)

	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: installed}
	f.File("/etc/redis/redis.conf", "redis", "redis", 0o640,
		"# bind 127.0.0.1 ::1\nprotected-mode no\nport 6379\ntcp-backlog 511\ntimeout 0\n"+
			"daemonize yes\nsupervised no\npidfile /var/run/redis/redis-server.pid\n"+
			"loglevel notice\nlogfile /var/log/redis/redis-server.log\ndatabases 16\n"+
			"save 900 1\nsave 300 10\nsave 60 10000\ndbfilename dump.rdb\ndir /var/lib/redis\n")
	f.Dir("/var/log/redis", "redis", "adm", 0o750)
	f.File("/var/log/redis/redis-server.log", "redis", "redis", 0o660, "")
	const unit = "/lib/systemd/system/redis-server.service"
	f.File(unit, "root", "root", 0o644, "[Unit]\nDescription=Advanced key-value store\n"+
		"After=network.target\nDocumentation=http://redis.io/documentation, man:redis-server(1)\n\n"+
		"[Service]\nType=forking\nExecStart=/usr/bin/redis-server /etc/redis/redis.conf\n"+
		"PIDFile=/run/redis/redis-server.pid\nTimeoutStopSec=0\nRestart=always\nUser=redis\nGroup=redis\n"+
		"RuntimeDirectory=redis\nRuntimeDirectoryMode=2755\n\n[Install]\nWantedBy=multi-user.target\nAlias=redis.service\n")
	f.Link("/etc/systemd/system/multi-user.target.wants/redis-server.service", unit)
	f.Link("/etc/systemd/system/redis.service", unit)

	e.Units = append(e.Units, debianriscv.Unit{
		Name: "redis-server.service", Load: "loaded", Active: "active", Sub: "running",
		Description: "Advanced key-value store", MainPID: redisPID, Since: e.redis.Started,
	})
}

// Redis implements redis.Host.
func (e *Env) Redis() *redis.Instance { return e.redis }
