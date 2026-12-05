package haiku

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// pgPID is the postmaster's team ID; its workers follow it.
const pgPID = 326

// addPostgres installs HaikuPorts' PostgreSQL 15, started by a user launch
// job and, like everything on single-user Haiku, running as "user". Its
// cluster was initialized with initdb -U postgres and opened to the network
// with a password. The version, build compiler, and data directory are
// plausible for R1/beta5 but unverified.
func (e *Env) addPostgres(nodes map[string]*vfs.Node) {
	const data = "/boot/home/config/var/postgresql/data"
	e.pg = pgsql.New(&pgsql.Install{
		Started:       e.BootTime.Add(25 * time.Second),
		Hostname:      e.Config.Hostname,
		Version:       "PostgreSQL 15.8 on x86_64-unknown-haiku, compiled by gcc (2023_08_10) 13.2.0, 64-bit",
		ServerVersion: "15.8",
		Major:         15,
		Bin:           "/boot/system/bin",
		DataDir:       data,
		SocketDir:     "/tmp",
		LogFile:       data + "/logfile",
		Service:       "postgresql",
		Database:      "gallery",
		Password:      "postgres",
		Account:       webapp.Account{Name: "user", Group: "root"},
		PID:           pgPID,
		Init:          webapp.HaikuLaunch,
	})
	e.pg.Seed(nodes, e.BootTime.AddDate(0, 0, -21))
}

// pgDaemons returns PostgreSQL's teams. Haiku cannot retitle processes, so
// its forked workers show the postmaster's own command line.
func (e *Env) pgDaemons() []webapp.Daemon {
	ds := e.pg.Daemons()
	for i := range ds {
		ds[i].Args = ds[0].Args
	}
	return ds
}

// pgCommands registers psql.
func (e *Env) pgCommands(cmds map[string]shell.Command) {
	psql := e.pg.PsqlCommand(e.Config.Hostname, e.Config.Hostname+"."+e.Config.Domain, e.Config.IPv4)
	cmds["/boot/system/bin/psql"] = psql
	cmds["/bin/psql"] = psql
}

// PostgreSQL implements pgsql.Host.
func (e *Env) PostgreSQL() *pgsql.Instance { return e.pg }
