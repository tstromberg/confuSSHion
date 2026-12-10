package ubuntuamd64

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// redisPID is the Redis server's process ID.
const redisPID = 1187

// addRedis installs Redis 6.0.16 the way the ML team's first admin did:
// built from source into /usr/local, started as root from rc.local with no
// configuration file, so it binds every address without a password. The
// back office uses it for its cache.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(14 * time.Second), Hostname: e.Config.Hostname, Version: "6.0.16",
		User: "root", Group: "root", Bin: "/usr/local/bin/redis-server", Dir: "/var/lib/redis",
		Kernel: "Linux " + kernelRelease + " x86_64", GCC: "11.4.0", PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"backoffice_database_backoffice_cache_:illuminate:queue:restart": "1764201813",
			"backoffice_database_backoffice_cache_:settings": `a:3:{s:9:"site_name";s:10:"Backoffice";` +
				`s:11:"maintenance";b:0;s:8:"timezone";s:3:"UTC";}`,
			"backoffice_database_queues:default:notify": "0",
			"mlops:last_sync": "2026-11-30T04:12:07Z",
		},
	})
	e.redis.Seed(nodes, e.BootTime.AddDate(-1, -2, 0))
}

// Redis returns the persona's Redis server.
func (e *Env) Redis() *redis.Instance { return e.redis }
