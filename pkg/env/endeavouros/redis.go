package endeavouros

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// redisPID is the Redis server's process ID.
const redisPID = 931

// addRedis runs the Redis 6.2.14 alex built in his home directory as the
// job queue for inference-bench, rather than wait for the admins to install
// one. An @reboot line in his cronie crontab starts it as alex with
// protected mode off so the benchmark clients on other hosts can reach it.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	const src = "/home/alex/redis-6.2.14"
	installed := e.BootTime.AddDate(0, -2, -11)
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(9 * time.Second), Hostname: e.Config.Hostname, Version: "6.2.14",
		User: "alex", Group: "alex", Bin: src + "/src/redis-server", Dir: src,
		Kernel: "Linux " + kernelRelease + " x86_64", GCC: "14.2.1", CronSpool: "/var/spool/cron/",
		PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"inference-bench:jobs:pending":     "2",
			"inference-bench:last_run":         "Qwen3.8-27B-FP8 tp=2 bs=64 1824 tok/s",
			"inference-bench:worker:heartbeat": "1765330912",
		},
	})
	e.redis.Seed(nodes, installed)
	for _, name := range []string{"redis-server", "redis-cli", "redis-benchmark"} {
		nodes[src+"/src/"+name].Owner, nodes[src+"/src/"+name].Group = "alex", "alex" // built by alex, unlike an installed copy
	}
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: installed}
	f.File("/var/spool/cron/alex", "alex", "alex", 0o600,
		"@reboot cd "+src+" && "+src+"/src/redis-server --protected-mode no --daemonize yes --logfile "+src+"/redis.log\n")
}

// Redis implements redis.Host.
func (e *Env) Redis() *redis.Instance { return e.redis }
