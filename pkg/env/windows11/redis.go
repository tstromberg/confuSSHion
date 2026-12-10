package windows11

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Redis, as Microsoft Open Tech's MSI installs it.
const (
	redisDir = `C:\Program Files\Redis`
	redisPID = 3204
)

// addRedis installs Microsoft Open Tech's Redis 3.0.504, the last Windows
// build, as the Redis service under NetworkService. A developer installed
// it for the intranet's session cache and changed the service config's
// bind line to 0.0.0.0 so the other servers could reach it.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(41 * time.Second), Hostname: e.Config.Hostname, Version: "3.0.504",
		Platform: redis.Windows, User: pgAccount, Group: pgAccount,
		Bin: redisDir + `\redis-server.exe`, Conf: redisDir + `\redis.windows-service.conf`, Dir: redisDir,
		Kernel: "Windows", GCC: "0.0.0", PID: redisPID, PPID: 680,
		Keys: map[string]string{
			"intranet:session:5f1c9a07d2e84b3a": `{"user":"ops","roles":["admin"],"expires":"2026-12-11T08:00:00Z"}`,
			"intranet:settings:maintenance":     "false",
			"intranet:stats:logins:2026-12-09":  "47",
		},
	})
	e.redis.Seed(nodes, e.BootTime.AddDate(-1, -5, 0))
}

// Redis implements redis.Host; the vintage flavors run none.
func (e *Env) Redis() *redis.Instance { return e.redis }
