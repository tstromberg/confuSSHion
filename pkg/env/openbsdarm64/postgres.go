package openbsdarm64

import (
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// pgPID is the postmaster's process ID. OpenBSD hands out random process
// IDs, so its workers' are listed in pgWorkerPIDs.
const pgPID = 52817

var pgWorkerPIDs = []int{9032, 77415, 40266, 18583, 66021}

// addPostgres installs the postgresql-server package, holding the edge
// portal's database, opened to the network with a password: what botnets
// such as PGMiner look for. The cluster was made as the package readme
// says, initdb -U postgres -A scram-sha-256, and pg_ctl starts it from the
// package's rc.d script. The package version is from memory and unverified.
func (e *Env) addPostgres(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -58)
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "wheel", MTime: installed}
	f.Dir("/var/postgresql", "_postgresql", "_postgresql", 0o755)
	e.pg = pgsql.New(&pgsql.Install{
		Started:       e.BootTime.Add(28 * time.Second),
		Hostname:      e.Config.Hostname,
		Version:       "PostgreSQL 17.6 on aarch64-unknown-openbsd8.0, compiled by OpenBSD clang version 19.1.7, 64-bit",
		ServerVersion: "17.6",
		Major:         17,
		Bin:           "/usr/local/bin",
		DataDir:       "/var/postgresql/data",
		SocketDir:     "/tmp",
		LogFile:       "/var/postgresql/logfile",
		Database:      "portal",
		Password:      "postgres",
		Account: webapp.Account{
			Name: "_postgresql", UID: 503, GID: 503, GECOS: "PostgreSQL Manager", Home: "/var/postgresql", Shell: "/bin/sh",
		},
		PID:  pgPID,
		Init: webapp.OpenBSDRC,
	})
	e.pg.Seed(nodes, installed)
	// initdb -A scram-sha-256 asks for passwords on the socket too.
	const hba = "/var/postgresql/data/pg_hba.conf"
	if n, ok := nodes[hba]; ok {
		webapp.Replace(nodes, hba, strings.ReplaceAll(env.ReadNodeText(n), "peer\n", "scram-sha-256\n"), installed)
	}
	f.File("/etc/rc.d/postgresql", "root", "wheel", 0o555, `#!/bin/ksh

daemon="/usr/local/bin/pg_ctl"
daemon_flags="-D /var/postgresql/data -w -l /var/postgresql/logfile"
daemon_user="_postgresql"

. /etc/rc.d/rc.subr

rc_usercheck=NO

rc_check() {
	${rcexec} "${daemon} status ${daemon_flags}"
}

rc_reload() {
	${rcexec} "${daemon} reload ${daemon_flags}"
}

rc_start() {
	rm -f "${daemon_flags##* -D }/postmaster.pid"
	${rcexec} "${daemon} start ${daemon_flags}"
}

rc_stop() {
	${rcexec} "${daemon} stop ${daemon_flags} -m fast" || \
		${rcexec} "${daemon} stop ${daemon_flags} -m immediate"
}

rc_cmd $1
`)
	// rcctl enable appends to pkg_scripts.
	const conf = "/etc/rc.conf.local"
	n, ok := nodes[conf]
	text := ""
	if ok {
		text = env.ReadNodeText(n)
	}
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "pkg_scripts=") {
			lines[i] = l + " postgresql"
			webapp.Replace(nodes, conf, strings.Join(lines, "\n"), installed)
			return
		}
	}
	f.Append(conf, "pkg_scripts=postgresql\n")
}

// pgDaemons returns the postmaster and its workers, whose titles ps shows
// with the command name after them; the exact form is unverified.
func (e *Env) pgDaemons() []webapp.Daemon {
	ds := e.pg.Daemons()
	for i := range ds[1:] {
		d := &ds[i+1]
		d.Args = strings.TrimSpace(d.Args) + " (postgres)"
		d.PID = pgWorkerPIDs[i%len(pgWorkerPIDs)]
		d.VSZKB, d.RSSKB = 9_844+i*36, 6_212+i*388
	}
	ds[0].VSZKB, ds[0].RSSKB = 9_712, 21_480
	return ds
}

// pgCommands registers psql.
func (e *Env) pgCommands(reg func(shell.Command, ...string)) {
	reg(e.pg.PsqlCommand(e.Config.Hostname, e.Config.Hostname+"."+e.Config.Domain, e.Config.IPv4), "/usr/local/bin/psql")
}

// PostgreSQL implements pgsql.Host.
func (e *Env) PostgreSQL() *pgsql.Instance { return e.pg }
