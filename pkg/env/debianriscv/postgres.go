package debianriscv

import (
	"cmp"
	"slices"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// pgPID is the postmaster's process ID; its workers follow it.
const pgPID = 431

// addPostgres installs Debian's PostgreSQL 17, holding the build farm's
// buildbot database, opened to the network with a password so the other
// workers can reach it: what botnets such as PGMiner look for. It runs after
// addWebApps, adding the server's processes and units itself. The package
// version and compiler string are from memory and unverified.
func (e *Env) addPostgres(nodes map[string]*vfs.Node) {
	e.pg = pgsql.New(&pgsql.Install{
		Started:  e.BootTime.Add(13 * time.Second),
		Hostname: e.Config.Hostname,
		Version: "PostgreSQL 17.6 (Debian 17.6-0+deb13u1) on riscv64-unknown-linux-gnu, " +
			"compiled by gcc (Debian 14.2.0-19) 14.2.0, 64-bit",
		ServerVersion: "17.6 (Debian 17.6-0+deb13u1)",
		Cluster:       "17/main",
		Major:         17,
		Bin:           "/usr/lib/postgresql/17/bin",
		DataDir:       "/var/lib/postgresql/17/main",
		ConfigDir:     "/etc/postgresql/17/main",
		SocketDir:     "/var/run/postgresql",
		LogFile:       "/var/log/postgresql/postgresql-17-main.log",
		Database:      "buildbot",
		Password:      "postgres",
		Account: webapp.Account{
			Name: "postgres", UID: 114, GID: 120, GECOS: "PostgreSQL administrator,,,", Home: "/var/lib/postgresql", Shell: "/bin/bash",
		},
		PID:  pgPID,
		Init: webapp.Systemd,
	})
	e.pg.Seed(nodes, e.BootTime.AddDate(0, 0, -71))

	ds := e.pg.Daemons()
	for i := range ds {
		d := &ds[i]
		e.Processes = append(e.Processes, Process{
			PID: d.PID, PPID: d.PPID, UID: e.pg.Account.UID, User: d.User, TTY: "?", Stat: "Ss", Start: d.Started, // single-threaded, its workers too
			VSZKB: d.VSZKB, RSSKB: d.RSSKB, CPUTime: d.CPU, Cmd: d.Comm, Args: d.Args,
		})
	}
	slices.SortStableFunc(e.Processes, func(a, b Process) int { return cmp.Compare(a.PID, b.PID) })
	e.Units = append(e.Units,
		linuxcmd.Unit{
			Name: "postgresql.service", Load: "loaded", Active: "active", Sub: "exited",
			Description: "PostgreSQL RDBMS", Since: e.pg.Started,
		},
		linuxcmd.Unit{
			Name: "postgresql@17-main.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "PostgreSQL Cluster 17-main", MainPID: pgPID, Since: e.pg.Started,
		},
	)
}

// pgCommands registers psql (through pg_wrapper) and pg_lsclusters.
func (e *Env) pgCommands(reg func(shell.Command, ...string)) {
	psql := e.pg.PsqlCommand(e.Config.Hostname, e.Config.IPv4)
	reg(psql, "/usr/share/postgresql-common/pg_wrapper", e.pg.Bin+"/psql")
	reg(e.pg.LsclustersCommand(), "/usr/bin/pg_lsclusters")
}

// pgSockets returns the postmaster's sockets: PostgreSQL binds IPv4 and
// IPv6-only wildcards separately, with a backlog of twice its backends.
func (e *Env) pgSockets() []linuxcmd.WebSocket {
	l := webapp.Listener{Port: pgsql.Port, Daemon: e.pg.Daemons()[0]}
	return []linuxcmd.WebSocket{
		{Listener: l, Addr: "0.0.0.0", Backlog: 244, FD: 6},
		{Listener: l, Addr: "[::]", Backlog: 244, FD: 7},
	}
}

// PostgreSQL implements pgsql.Host.
func (e *Env) PostgreSQL() *pgsql.Instance { return e.pg }
