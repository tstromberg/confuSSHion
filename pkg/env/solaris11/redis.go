package solaris11

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// redisPID is the Redis server's process ID.
const redisPID = 717

// redisFMRI is the SMF instance the admin's manifest defines.
const redisFMRI = "svc:/application/database/redis:default"

// addRedis installs the Redis 2.8.17 an admin built from source with the
// gcc 4.8.2 from the Solaris 11.2 repository, since the release ships no
// Redis package, into /opt/redis. It runs as root under a site SMF manifest
// the admin wrote, with bind commented out and no password, so the
// inventory importer on the zone can reach it.
func (e *Env) addRedis(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -187)
	e.redis = redis.New(&redis.Install{
		Started: e.BootTime.Add(33 * time.Second), Hostname: e.Config.Hostname, Version: "2.8.17",
		Platform: redis.Solaris, User: "root", Group: "root", Bin: "/opt/redis/bin/redis-server",
		Conf: "/opt/redis/etc/redis.conf", Dir: "/var/opt/redis", Kernel: "SunOS 5.11 " + e.Hardware.Arch,
		GCC: "4.8.2", PID: redisPID, PPID: 1,
		Keys: map[string]string{
			"inventory:sku:next_id":   "48213",
			"inventory:import:status": "ok",
			"mt:comment:queue":        "0",
		},
	})
	e.redis.Seed(nodes, installed)

	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: installed}
	f.File("/opt/redis/etc/redis.conf", "root", "root", 0o644,
		"# bind 127.0.0.1\nport 6379\ndaemonize yes\npidfile /var/run/redis.pid\n"+
			"loglevel notice\nlogfile /var/opt/redis/redis.log\ndatabases 16\n"+
			"save 900 1\nsave 300 10\nsave 60 10000\ndbfilename dump.rdb\ndir /var/opt/redis\n")
	f.File("/lib/svc/manifest/site/redis.xml", "root", "sys", 0o444, redisManifest)
	at := func(d time.Duration) string { return e.redis.Started.Add(d).UTC().Format("Jan _2 15:04:05") }
	f.MTime = e.redis.Started
	f.File("/var/svc/log/application-database-redis:default.log", "root", "root", 0o644,
		"[ "+at(-time.Second)+" Enabled. ]\n"+
			"[ "+at(-time.Second)+" Executing start method (\"/opt/redis/bin/redis-server /opt/redis/etc/redis.conf\"). ]\n"+
			"[ "+at(0)+" Method \"start\" exited with status 0. ]\n")
	e.Services = append(e.Services, Service{State: "online", Since: e.redis.Started, FMRI: redisFMRI})
}

// Redis implements redis.Host.
func (e *Env) Redis() *redis.Instance { return e.redis }

const redisManifest = `<?xml version="1.0"?>
<!DOCTYPE service_bundle SYSTEM "/usr/share/lib/xml/dtd/service_bundle.dtd.1">
<!-- redis 2.8.17, built from source into /opt/redis -->
<service_bundle type='manifest' name='redis'>

<service name='application/database/redis' type='service' version='1'>

	<create_default_instance enabled='true' />
	<single_instance />

	<dependency name='network' grouping='require_all' restart_on='none' type='service'>
		<service_fmri value='svc:/milestone/network:default' />
	</dependency>

	<dependency name='filesystem-local' grouping='require_all' restart_on='none' type='service'>
		<service_fmri value='svc:/system/filesystem/local:default' />
	</dependency>

	<exec_method type='method' name='start'
		exec='/opt/redis/bin/redis-server /opt/redis/etc/redis.conf'
		timeout_seconds='60' />

	<exec_method type='method' name='stop' exec=':kill' timeout_seconds='60' />

	<stability value='Unstable' />

	<template>
		<common_name>
			<loctext xml:lang='C'>Redis key-value store</loctext>
		</common_name>
	</template>

</service>

</service_bundle>
`
