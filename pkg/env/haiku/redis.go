package haiku

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// redisPID is the Redis server's team ID.
const redisPID = 335

// addRedis installs HaikuPorts' redis package as the photo gallery's
// thumbnail cache, started by a user launch job and, like everything on
// single-user Haiku, running as "user". Its settings file was edited to
// listen on every address with protected mode off so the gallery could
// reach it before it moved here, and nobody changed it back. The package
// version and settings path are plausible for R1/beta5 but unverified.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -19)
	const conf = "/boot/system/settings/redis.conf"
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(26 * time.Second), Hostname: e.Config.Hostname, Version: "6.2.14", Platform: redis.Haiku,
		User: "user", Group: "root", Bin: "/boot/system/bin/redis-server", Conf: conf,
		Dir: "/boot/home/config/var/redis", Kernel: "Haiku 1 x86_64", GCC: "13.3.0",
		TotalSystemMemory: int64(e.MemoryMB) << 20, PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"gallery:thumb:IMG_2041.jpg:320": "/boot/home/gallery/public/thumbs/IMG_2041-320.webp",
			"gallery:views:IMG_2041.jpg":     "57",
			"gallery:albums":                 `["bebox","beos-r5-box","haiku-gear"]`,
		},
	})
	e.redis.Seed(nodes, installed)
	f := webapp.Files{Nodes: nodes, Owner: "user", Group: "root", MTime: installed}
	f.File(conf, "user", "root", 0o644, "# Redis configuration file (HaikuPorts)\n"+
		"# bind 127.0.0.1 -::1\nbind 0.0.0.0\nprotected-mode no\nport 6379\ndaemonize no\n"+
		"loglevel notice\nlogfile \"\"\ndatabases 16\nsave 3600 1\nsave 300 100\nsave 60 10000\n"+
		"dbfilename dump.rdb\ndir /boot/home/config/var/redis\nappendonly no\n")
	webapp.Service{
		Name: "redis", User: "user", Group: "root", Exec: e.redis.Bin, Args: conf, Init: webapp.HaikuLaunch,
	}.Write(&f)
}

// Redis implements redis.Host.
func (e *Env) Redis() *redis.Instance { return e.redis }
