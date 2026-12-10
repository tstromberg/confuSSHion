package macos

import (
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/workstation"
	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Homebrew's redis keg, and the opt link launchd starts it through.
const (
	redisKeg = "/usr/local/Cellar/redis/6.2.6"
	redisOpt = "/usr/local/opt/redis"
)

// addRedis installs Homebrew's redis as the scanner dashboard's job queue,
// run by brew services as a launchd agent of mara's. She changed the
// formula's bind line to every address and turned protected mode off so
// the scanning PC could push jobs, and never set a password.
func (m *Env) addRedis(e *workstation.Env, nodes map[string]*vfs.Node, started time.Time) {
	p := e.Profile
	installed := started.AddDate(0, 0, -52)
	m.redis = redis.New(&redis.Install{
		Started: started, Hostname: e.Config.Hostname, Version: "6.2.6", Platform: redis.Darwin,
		User: p.User, Group: "admin", Bin: redisOpt + "/bin/redis-server", Conf: "/usr/local/etc/redis.conf",
		Dir: "/usr/local/var/db/redis", Kernel: p.Sysname + " " + p.Release + " " + p.Arch, GCC: "4.2.1",
		PID: 589, PPID: 1,
		Keys: map[string]string{
			"studio-portal:scan:last":                "2026-12-09T22:14:51Z",
			"studio-portal:queue:pending":            "4",
			"studio-portal:scanner:epson-v850:state": "idle",
		},
	})
	m.redis.Seed(nodes, installed)
	// Seed wrote the binaries under the opt path; Homebrew keeps them in
	// the keg, links opt to it, and links the commands into /usr/local/bin.
	for path, n := range nodes {
		if rest, ok := strings.CutPrefix(path, redisOpt+"/"); ok {
			n.Owner, n.Group = p.User, "admin"
			nodes[redisKeg+"/"+rest] = n
			delete(nodes, path)
		}
	}
	delete(nodes, redisOpt)
	f := webapp.Files{Nodes: nodes, Owner: p.User, Group: "admin", MTime: installed}
	f.Dir(redisKeg, p.User, "admin", 0o755)
	f.Link(redisOpt, "../Cellar/redis/6.2.6")
	for _, cmd := range []string{"redis-server", "redis-cli", "redis-benchmark"} {
		f.Link("/usr/local/bin/"+cmd, "../Cellar/redis/6.2.6/bin/"+cmd)
	}
	f.File("/usr/local/etc/redis.conf", p.User, "admin", 0o644, "# Redis configuration file example.\n"+
		"# bind 127.0.0.1 -::1\nbind * -::*\nprotected-mode no\nport 6379\ntcp-keepalive 300\ndaemonize no\n"+
		"loglevel notice\nlogfile \"\"\ndatabases 16\nsave 3600 1\nsave 300 100\nsave 60 10000\n"+
		"dbfilename dump.rdb\ndir /usr/local/var/db/redis/\nappendonly no\n")
	f.File(p.UserHome+"/Library/LaunchAgents/homebrew.mxcl.redis.plist", p.User, p.Group, 0o644, redisPlist)
	// cron's spool, where launchd looks for tables to start cron for.
	f.Dir("/private/var/at/tabs", "root", "wheel", 0o700)
	if !f.Exists("/usr/lib/cron") {
		f.Owner, f.Group = "root", "wheel"
		f.Link("/usr/lib/cron", "../../private/var/at")
	}
}

// Redis implements redis.Host.
func (m *Env) Redis() *redis.Instance { return m.redis }

// redisPlist is the launchd agent brew services writes for redis.
const redisPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>KeepAlive</key>
	<true/>
	<key>Label</key>
	<string>homebrew.mxcl.redis</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/local/opt/redis/bin/redis-server</string>
		<string>/usr/local/etc/redis.conf</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>StandardErrorPath</key>
	<string>/usr/local/var/log/redis.log</string>
	<key>StandardOutPath</key>
	<string>/usr/local/var/log/redis.log</string>
	<key>WorkingDirectory</key>
	<string>/usr/local/var</string>
</dict>
</plist>
`
