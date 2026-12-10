package debianamd64

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// redisPID is the Redis server's process ID.
const redisPID = 1141

// addRedis installs Redis 6.2.14 the way ops did for the backup scripts'
// status board: built from source, installed with utils/install_server.sh,
// then bind commented out of /etc/redis/6379.conf so the other LAN boxes
// could report in. systemd no longer runs the SysV script install_server.sh
// wrote, so an @reboot line in /etc/cron.d starts it as root.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, -7, -3)
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(12 * time.Second), Hostname: e.Config.Hostname, Version: "6.2.14",
		User: "root", Group: "root", Bin: "/usr/local/bin/redis-server", Conf: "/etc/redis/6379.conf",
		Dir: "/var/lib/redis/6379", Kernel: "Linux " + kernelRelease + " x86_64", GCC: "14.2.0",
		PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"zrepl:last_snapshot:minas-tirith/tank/pgdata": "zrepl_20261207_0900",
			"backup:nightly:status":                        "ok",
			"smart:nvme0n1:temperature":                    "41",
		},
	})
	e.redis.Seed(nodes, installed)

	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: installed}
	f.File("/etc/redis/6379.conf", "root", "root", 0o644,
		"# bind 127.0.0.1 -::1\nprotected-mode no\nport 6379\ndaemonize yes\n"+
			"pidfile /var/run/redis_6379.pid\nloglevel notice\nlogfile /var/log/redis_6379.log\n"+
			"databases 16\nsave 3600 1\nsave 300 100\nsave 60 10000\ndbfilename dump.rdb\n"+
			"dir /var/lib/redis/6379\n")
	f.File("/etc/init.d/redis_6379", "root", "root", 0o755,
		"#!/bin/sh\n#Configurations injected by install_server below....\n\n"+
			"EXEC=/usr/local/bin/redis-server\nCLIEXEC=/usr/local/bin/redis-cli\n"+
			"PIDFILE=/var/run/redis_6379.pid\nCONF=\"/etc/redis/6379.conf\"\nREDISPORT=\"6379\"\n"+
			"###############\n### BEGIN INIT INFO\n# Provides:     redis_6379\n"+
			"# Default-Start:        2 3 4 5\n# Default-Stop:         0 1 6\n"+
			"# Short-Description:    Redis data structure server\n"+
			"# Description:          Redis data structure server. See https://redis.io\n### END INIT INFO\n\n"+
			"case \"$1\" in\n    start)\n        if [ -f $PIDFILE ]\n        then\n"+
			"            echo \"$PIDFILE exists, process is already running or crashed\"\n"+
			"        else\n            echo \"Starting Redis server...\"\n            $EXEC $CONF\n        fi\n        ;;\n"+
			"    stop)\n        PID=$(cat $PIDFILE)\n        echo \"Stopping ...\"\n"+
			"        $CLIEXEC -p $REDISPORT shutdown\n        ;;\n"+
			"    *)\n        echo \"Please use start, stop, restart or status as first argument\"\n        ;;\nesac\n")
	f.File("/etc/cron.d/redis_6379", "root", "root", 0o644,
		"# systemd 260 dropped SysV scripts; start redis from here\n@reboot root /etc/init.d/redis_6379 start >/dev/null 2>&1\n")
}

// Redis returns the persona's Redis server.
func (e *Env) Redis() *redis.Instance { return e.redis }
