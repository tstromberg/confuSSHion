package pgsql

import (
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// SeedRPM adds what Red Hat-style postgresql-server packages (Fedora's, and
// distributions built from its spec, such as openEuler) install beside the
// cluster: the postmaster link systemd starts, the unit and its enable link,
// the setup helpers, and the account's home. Call it after Seed, with
// Install.Service empty so Seed writes no unit of its own.
func (i *Instance) SeedRPM(nodes map[string]*vfs.Node, installed time.Time) {
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: installed.Add(-time.Hour)}
	f.Link(i.Bin+"/postmaster", "postgres")
	f.Synthetic("/usr/libexec/postgresql-check-db-dir", "root", "root", 0o755, []byte("#!/bin/bash\n"), 1_951)
	f.Synthetic(i.Bin+"/postgresql-setup", "root", "root", 0o755, []byte("#!/bin/bash\n"), 22_118)
	const unit = "/usr/lib/systemd/system/postgresql.service"
	r := strings.NewReplacer("/var/lib/pgsql/data", i.DataDir, "/usr/bin/", i.Bin+"/", "=postgres\n", "="+i.Account.Name+"\n")
	f.File(unit, "root", "root", 0o644, r.Replace(rpmUnit))
	f.Link("/etc/systemd/system/multi-user.target.wants/postgresql.service", unit)

	owner, home := i.Account.Name, i.Account.Home
	f.MTime = installed
	f.Dir(home, owner, owner, 0o700)
	f.File(home+"/.bash_profile", owner, owner, 0o700, r.Replace(rpmProfile))
	f.File(home+"/initdb_postgresql.log", owner, owner, 0o600, strings.Join([]string{
		`The files belonging to this database system will be owned by user "` + owner + `".`,
		"This user must also own the server process.",
		"",
		`The database cluster will be initialized with locale "en_US.UTF-8".`,
		`The default database encoding has accordingly been set to "UTF8".`,
		`The default text search configuration will be set to "english".`,
		"",
		"Data page checksums are disabled.",
		"",
		"fixing permissions on existing directory " + i.DataDir + " ... ok",
		"creating subdirectories ... ok",
		"selecting dynamic shared memory implementation ... posix",
		"selecting default max_connections ... 100",
		"selecting default shared_buffers ... 128MB",
		"selecting default time zone ... " + i.TimeZone,
		"creating configuration files ... ok",
		"running bootstrap script ... ok",
		"performing post-bootstrap initialization ... ok",
		"syncing data to disk ... ok",
		"",
		"Success. You can now start the database server using:",
		"",
		"    " + i.Bin + "/pg_ctl -D " + i.DataDir + " -l logfile start",
		"", "",
	}, "\n"))
}

// RPMDaemons returns the server's processes as Red Hat-style packages show
// them: systemd starts the server through the postmaster link, and its
// workers, forked without an exec, keep that command name.
func (i *Instance) RPMDaemons() []webapp.Daemon {
	ds := i.Daemons()
	for k := range ds {
		ds[k].Comm = "postmaster"
	}
	ds[0].Args = i.Bin + "/postmaster -D " + i.DataDir
	return ds
}

// rpmUnit is the postgresql.service the postgresql-server package ships.
const rpmUnit = `# It's not recommended to modify this file in-place, because it will be
# overwritten during package upgrades.  It is recommended to use systemd
# "dropin" feature;  i.e. create file with suffix .conf under
# /etc/systemd/system/postgresql.service.d directory overriding the
# unit's defaults. You can also use "systemctl edit postgresql"
# Look at systemd.unit(5) manual page for more info.

# Note: changing PGDATA will typically require adjusting SELinux
# configuration as well.

# Note: do not use a PGDATA pathname containing spaces, or you will
# break postgresql-setup.
[Unit]
Description=PostgreSQL database server
After=network.target

[Service]
Type=notify

User=postgres
Group=postgres

# Where to send early-startup messages from the server (before the logging
# options of postgresql.conf take effect)
# This is normally controlled by the global default set by systemd
# StandardOutput=syslog

# Disable OOM kill on the postmaster
OOMScoreAdjust=-1000
Environment=PG_OOM_ADJUST_FILE=/proc/self/oom_score_adj
Environment=PG_OOM_ADJUST_VALUE=0

# Location of database directory
Environment=PGDATA=/var/lib/pgsql/data

ExecStartPre=/usr/libexec/postgresql-check-db-dir %N

# Use convenient postmaster wrapper.
ExecStart=/usr/bin/postmaster -D ${PGDATA}
ExecReload=/bin/kill -HUP $MAINPID
KillMode=mixed
KillSignal=SIGINT

# Give a reasonable amount of time for the server to start up/shut down.
# Ideally, the timeout for starting PostgreSQL server should be handled more
# nicely by pg_ctl in ExecStart, so keep its timeout in sync with this value.
TimeoutSec=300

[Install]
WantedBy=multi-user.target
`

// rpmProfile is the postgres account's .bash_profile the package creates.
const rpmProfile = `[ -f /etc/profile ] && source /etc/profile
PGDATA=/var/lib/pgsql/data
export PGDATA
# If you want to customize your settings,
# Use the file below. This is not overridden
# by the RPMS.
[ -f /var/lib/pgsql/.pgsql_profile ] && source /var/lib/pgsql/.pgsql_profile
`
