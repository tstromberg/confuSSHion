package ubuntuamd64

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// pgPID is the postmaster's process ID; its workers follow it.
const pgPID = 961

// addPostgres installs the distribution's PostgreSQL 16, holding the MLflow
// tracking database, opened to the network with a password for the
// reporting box: what botnets such as PGMiner look for. The package version
// is from memory and unverified.
func (e *Env) addPostgres(nodes map[string]*vfs.Node) {
	e.pg = pgsql.New(&pgsql.Install{
		Started:  e.BootTime.Add(14 * time.Second),
		Hostname: e.Config.Hostname,
		Version: "PostgreSQL 16.10 (Ubuntu 16.10-0ubuntu0.24.04.1) on x86_64-pc-linux-gnu, " +
			"compiled by gcc (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0, 64-bit",
		ServerVersion: "16.10 (Ubuntu 16.10-0ubuntu0.24.04.1)",
		Cluster:       "16/main",
		Major:         16,
		Bin:           "/usr/lib/postgresql/16/bin",
		DataDir:       "/var/lib/postgresql/16/main",
		ConfigDir:     "/etc/postgresql/16/main",
		SocketDir:     "/var/run/postgresql",
		LogFile:       "/var/log/postgresql/postgresql-16-main.log",
		Database:      "mlflow",
		Password:      "postgres",
		Account: webapp.Account{
			Name: "postgres", UID: 114, GID: 120, GECOS: "PostgreSQL administrator,,,", Home: "/var/lib/postgresql", Shell: "/bin/bash",
		},
		PID:  pgPID,
		Init: webapp.Systemd,
	})
	e.pg.Seed(nodes, e.BootTime.AddDate(0, 0, -133))
	e.Units = append(e.Units,
		debianriscv.Unit{
			Name: "postgresql.service", Load: "loaded", Active: "active", Sub: "exited",
			Description: "PostgreSQL RDBMS", Since: e.pg.Started,
		},
		debianriscv.Unit{
			Name: "postgresql@16-main.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "PostgreSQL Cluster 16-main", MainPID: pgPID, Since: e.pg.Started,
		},
	)
}

// pgCommands registers psql (through Debian's pg_wrapper) and pg_lsclusters.
func (e *Env) pgCommands(reg func(shell.Command, ...string)) {
	psql := e.pg.PsqlCommand(e.Config.Hostname, e.FQDN(), e.Config.IPv4)
	reg(psql, "/usr/share/postgresql-common/pg_wrapper", e.pg.Bin+"/psql")
	reg(e.pg.LsclustersCommand(), "/usr/bin/pg_lsclusters")
}

// pgSockets returns the postmaster's sockets: PostgreSQL binds IPv4 and
// IPv6-only wildcards separately, with a backlog of twice its backends.
func (*Env) pgSockets(l webapp.Listener) []debianriscv.WebSocket {
	return []debianriscv.WebSocket{
		{Listener: l, Addr: "0.0.0.0", Backlog: 244, FD: 6},
		{Listener: l, Addr: "[::]", Backlog: 244, FD: 7},
	}
}

// PostgreSQL implements pgsql.Host.
func (e *Env) PostgreSQL() *pgsql.Instance { return e.pg }
