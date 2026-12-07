package nixos

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// pgPID is the postmaster's process ID on minas-tirith.
const pgPID = 2589

// addPostgres installs NixOS PostgreSQL 18.7 storing data on the tank/pgdata
// ZFS dataset at /var/lib/postgresql/18 (with WAL on tank/pgwal).
func (e *Env) addPostgres(nodes map[string]*vfs.Node) {
	started := e.BootTime.Add(18 * time.Second)
	e.pg = pgsql.New(&pgsql.Install{
		Started:       started,
		Hostname:      e.Config.Hostname,
		Version:       "PostgreSQL 18.7 on x86_64-pc-linux-gnu, compiled by gcc (GCC) 15.3.0, 64-bit",
		ServerVersion: "18.7",
		Major:         18,
		Bin:           postgresStoreDir + "/bin",
		DataDir:       "/var/lib/postgresql/18",
		SocketDir:     "/run/postgresql",
		LogFile:       "/var/lib/postgresql/18/log/postgresql.log",
		TimeZone:      "America/New_York",
		Database:      "hopper",
		Password:      "postgres",
		Account: webapp.Account{
			Name: "postgres", UID: 71, GID: 71, GECOS: "PostgreSQL server user",
			Home: "/var/lib/postgresql", Shell: "/run/current-system/sw/bin/nologin",
		},
		PID:  pgPID,
		Init: webapp.Systemd,
	})
	e.pg.Seed(nodes, e.BootTime.AddDate(0, -3, -7))
	e.Units = append(e.Units, debianriscv.Unit{
		Name: "postgresql.service", Load: "loaded", Active: "active", Sub: "running",
		Description: "PostgreSQL Server", MainPID: pgPID, Since: started,
	})
}

func (e *Env) pgCommands(reg func(shell.Command, ...string)) {
	psqlCmd := e.pg.PsqlCommand(e.Config.Hostname, e.FQDN(), e.Config.IPv4)
	reg(psqlCmd, "/run/current-system/sw/bin/psql", postgresStoreDir+"/bin/psql")
}

// PostgreSQL implements pgsql.Host.
func (e *Env) PostgreSQL() *pgsql.Instance { return e.pg }
