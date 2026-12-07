package endeavouros

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// pgPID is the postmaster's process ID; its workers follow it.
const pgPID = 1040

// addPostgres installs Arch/EndeavourOS PostgreSQL 18.7 storing data on the
// tank/pgdata ZFS dataset at /var/lib/postgres/data.
func (e *Env) addPostgres(nodes map[string]*vfs.Node) {
	started := e.BootTime.Add(15 * time.Second)
	e.pg = pgsql.New(&pgsql.Install{
		Started:       started,
		Hostname:      e.Config.Hostname,
		Version:       "PostgreSQL 18.7 on x86_64-pc-linux-gnu, compiled by gcc (GCC) 16.2.1 20260810, 64-bit",
		ServerVersion: "18.7",
		Major:         18,
		Bin:           "/usr/bin",
		DataDir:       "/var/lib/postgres/data",
		SocketDir:     "/run/postgresql",
		LogFile:       "/var/lib/postgres/data/log/postgresql.log",
		TimeZone:      "America/New_York",
		Database:      "mlflow",
		Password:      "postgres",
		Account: webapp.Account{
			Name: "postgres", UID: 962, GID: 962, GECOS: "PostgreSQL user", Home: "/var/lib/postgres", Shell: "/bin/bash",
		},
		PID:  pgPID,
		Init: webapp.Systemd,
	})
	e.pg.Seed(nodes, e.BootTime.AddDate(0, 0, -45))
	e.Units = append(e.Units, debianriscv.Unit{
		Name: "postgresql.service", Load: "loaded", Active: "active", Sub: "running",
		Description: "PostgreSQL database server", MainPID: pgPID, Since: started,
	})
}

func (e *Env) pgCommands(reg func(shell.Command, ...string)) {
	reg(e.pg.PsqlCommand(e.Config.Hostname, e.FQDN(), e.Config.IPv4), "/usr/bin/psql")
}

// PostgreSQL implements pgsql.Host.
func (e *Env) PostgreSQL() *pgsql.Instance { return e.pg }
