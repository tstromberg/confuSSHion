package freebsdamd64

import (
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// pgPID is the postmaster's process ID; its workers follow it.
const pgPID = 887

// addPostgres installs the postgresql17-server package, holding the
// customer portal's database, opened to the network with a password: what
// botnets such as PGMiner look for. The rc.d script is the port's, enabled
// in rc.conf; the server logs to syslog, as the port's sample configuration
// has it. The package version and build string are from memory and
// unverified.
func (e *Env) addPostgres(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -71)
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "wheel", MTime: installed}
	f.Dir("/var/db/postgres", "postgres", "postgres", 0o755)
	e.pg = pgsql.New(&pgsql.Install{
		Started:  e.BootTime.Add(31 * time.Second),
		Hostname: e.Config.Hostname,
		Version: "PostgreSQL 17.6 on " + e.identity.arch + "-portbld-freebsd15.0, compiled by FreeBSD clang version 19.1.7 " +
			"(https://github.com/llvm/llvm-project.git llvmorg-19.1.7-0-gcd708029e0b2), 64-bit",
		ServerVersion: "17.6",
		Major:         17,
		Bin:           "/usr/local/bin",
		DataDir:       "/var/db/postgres/data17",
		SocketDir:     "/tmp",
		Database:      "custportal",
		Password:      "postgres",
		Account: webapp.Account{
			Name: "postgres", UID: 770, GID: 770, GECOS: "PostgreSQL Daemon", Home: "/var/db/postgres", Shell: "/bin/sh",
		},
		PID:  pgPID,
		Init: webapp.FreeBSDRC,
	})
	e.pg.Seed(nodes, installed)
	f.File("/usr/local/etc/rc.d/postgresql", "root", "wheel", 0o555, pgRCScript)
	f.Append("/etc/rc.conf", "postgresql_enable=\"YES\"\n")
}

// pgRCScript is the rc.d script the postgresql17-server port installs.
const pgRCScript = `#!/bin/sh

# PROVIDE: postgresql
# REQUIRE: DAEMON
# KEYWORD: shutdown
#
# Add the following line to /etc/rc.conf to enable PostgreSQL:
#
#  postgresql_enable="YES"
#  # optional
#  postgresql_data="/var/db/postgres/data17"
#  postgresql_flags="-w -s -m fast"
#  postgresql_initdb_flags="--encoding=utf-8 --lc-collate=C"
#  postgresql_login_class="default"
#
# See /usr/local/share/doc/postgresql/README-server for more info
#
# This scripts takes one of the following commands:
#
#   start stop restart reload status initdb
#
# For postmaster startup options, edit ${postgresql_data}/postgresql.conf

command=/usr/local/bin/pg_ctl

. /etc/rc.subr

load_rc_config postgresql

# set defaults
: ${postgresql_enable:=NO}
: ${postgresql_flags:=-w -s -m fast}
: ${postgresql_user:=postgres}
eval postgresql_data=${postgresql_data:-"~${postgresql_user}/data17"}
postgresql_login_class=${postgresql_login_class:-"default"}
: ${postgresql_initdb_flags:=--encoding=utf-8 --lc-collate=C}

name=postgresql
rcvar=postgresql_enable
extra_commands="reload initdb"

start_cmd="postgresql_command start"
stop_cmd="postgresql_command stop"
restart_cmd="postgresql_command restart"
reload_cmd="postgresql_command reload"
status_cmd="postgresql_command status"
promote_cmd="postgresql_command promote"

initdb_cmd="postgresql_initdb"

postgresql_command()
{
    su -l -c ${postgresql_login_class} ${postgresql_user} -c "exec ${command} ${1} -D '${postgresql_data}' ${postgresql_flags}"
}

postgresql_initdb()
{
    su -l -c ${postgresql_login_class} ${postgresql_user} -c \
        "exec /usr/local/bin/initdb ${postgresql_initdb_flags} -D '${postgresql_data}' -U ${postgresql_user}"
}

run_rc_command "$1"
`

// pgDaemons returns the postmaster and its workers. FreeBSD's ps appends
// the command name to a process whose title does not begin with it; the
// exact padding is unverified.
func (e *Env) pgDaemons() []webapp.Daemon {
	ds := e.pg.Daemons()
	for i := range ds[1:] {
		ds[i+1].Args = strings.TrimSpace(ds[i+1].Args) + "    (postgres)"
		ds[i+1].VSZKB, ds[i+1].RSSKB = 175_304+i*64, 9_812+i*412
	}
	ds[0].VSZKB, ds[0].RSSKB = 175_180, 27_640
	return ds
}

// pgCommands registers psql.
func (e *Env) pgCommands(reg func(shell.Command, ...string)) {
	reg(e.pg.PsqlCommand(e.Config.Hostname, e.Config.Hostname+"."+e.Config.Domain, e.Config.IPv4), "/usr/local/bin/psql")
}

// PostgreSQL implements pgsql.Host.
func (e *Env) PostgreSQL() *pgsql.Instance { return e.pg }
