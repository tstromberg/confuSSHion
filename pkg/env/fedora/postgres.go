package fedora

import (
	"fmt"
	"strconv"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// pgPID is the postmaster's process ID; its workers follow it.
const pgPID = 930

// addPostgres installs Fedora's postgresql-server 16, holding the inventory
// database, opened to the network with a password for a reporting box: what
// botnets such as PGMiner look for. The package version and compiler string
// are from memory and unverified.
func (e *Env) addPostgres(nodes map[string]*vfs.Node) {
	started := e.BootTime.Add(16 * time.Second)
	e.pg = pgsql.New(&pgsql.Install{
		Started:       started,
		Hostname:      e.Config.Hostname,
		Version:       "PostgreSQL 16.9 on x86_64-redhat-linux-gnu, compiled by gcc (GCC) 15.1.1 20250521 (Red Hat 15.1.1-2), 64-bit",
		ServerVersion: "16.9",
		Major:         16,
		Bin:           "/usr/bin",
		DataDir:       "/var/lib/pgsql/data",
		SocketDir:     "/var/run/postgresql",
		LogFile:       "/var/lib/pgsql/data/log/postgresql-" + started.Format("Mon") + ".log",
		Database:      "inventory",
		Password:      "postgres",
		Account: webapp.Account{
			Name: "postgres", UID: 26, GID: 26, GECOS: "PostgreSQL Server", Home: "/var/lib/pgsql", Shell: "/bin/bash",
		},
		PID:  pgPID,
		Init: webapp.Systemd,
	})
	installed := e.BootTime.AddDate(0, 0, -64)
	e.pg.Seed(nodes, installed)

	e.pg.SeedRPM(nodes, installed)

	e.Units = append(e.Units, debianriscv.Unit{
		Name: "postgresql.service", Load: "loaded", Active: "active", Sub: "running",
		Description: "PostgreSQL database server", MainPID: pgPID, Since: started,
	})
}

// pgV6Socket returns the postmaster's IPv6-only socket, which PostgreSQL
// binds beside its IPv4 one, as ss and netstat show it.
func (*Env) pgV6Socket() (ss, netstat string) {
	port := strconv.Itoa(pgsql.Port)
	ss = fmt.Sprintf("tcp   LISTEN 0      %-6d %-18s %-17s users:((\"postmaster\",pid=%d,fd=7))\n", 244, "[::]:"+port, "[::]:*", pgPID)
	netstat = fmt.Sprintf("tcp6       0      0 %-23s %-23s LISTEN      %d/postmaster\n", ":::"+port, ":::*", pgPID)
	return ss, netstat
}

// pgCommands registers psql.
func (e *Env) pgCommands(reg func(shell.Command, ...string)) {
	reg(e.pg.PsqlCommand(e.Config.Hostname, e.Config.IPv4), "/usr/bin/psql")
}

// PostgreSQL implements pgsql.Host.
func (e *Env) PostgreSQL() *pgsql.Instance { return e.pg }
