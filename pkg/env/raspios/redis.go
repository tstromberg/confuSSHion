package raspios

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// redisPID is the Redis server's process ID.
const redisPID = 851

// addRedis runs Redis 6.0.9 the way it came to this Pi: built from source
// on the old bookworm install for the homelab dashboard's sensor cache,
// installed into /usr/local/bin, and started as root from /etc/rc.local
// with no configuration file and protected mode off. It survived the
// upgrade to trixie untouched.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(-1, -5, 0)
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(20 * time.Second), Hostname: e.Config.Hostname, Version: "6.0.9",
		User: "root", Group: "root", Bin: "/usr/local/bin/redis-server", Dir: "/var/lib/redis",
		Kernel: "Linux " + kernelRelease + " aarch64", GCC: "12.2.0", PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"homelab:sensor:office:temp_c": "21.4",
			"homelab:sensor:garage:temp_c": "7.9",
			"homelab:last_backup":          "2026-12-06T03:00:12Z",
		},
	})
	e.redis.Seed(nodes, installed)
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: installed}
	f.File("/etc/rc.local", "root", "root", 0o755, "#!/bin/sh -e\n#\n# rc.local\n#\n"+
		"# This script is executed at the end of each multiuser runlevel.\n\n"+
		"# Print the IP address\n_IP=$(hostname -I) || true\nif [ \"$_IP\" ]; then\n"+
		"  printf \"My IP address is %s\\n\" \"$_IP\"\nfi\n\n"+
		"# redis for the dashboard\ncd /var/lib/redis && /usr/local/bin/redis-server --protected-mode no >/var/log/redis.log 2>&1 &\n\n"+
		"exit 0\n")
	e.Units = append(e.Units, debianriscv.Unit{
		Name: "rc-local.service", Load: "loaded", Active: "active", Sub: "running",
		Description: "/etc/rc.local Compatibility", MainPID: redisPID, Since: e.redis.Started,
	})
}

// Redis implements redis.Host.
func (e *Env) Redis() *redis.Instance { return e.redis }
