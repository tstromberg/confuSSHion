package aix73

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// pgPID is the postmaster's process ID.
const pgPID = 4325462

// pgWorkerPIDs are its workers' process IDs, which AIX hands out sparsely.
var pgWorkerPIDs = []int{4456538, 4587616, 4718690, 4849764, 4980838, 5046376}

// addPostgres installs PostgreSQL from the AIX Toolbox for Open Source
// Software, started from /etc/inittab through pg_ctl and opened to the
// network with a password: what botnets such as PGMiner look for. The
// package version, build host, and data directory are from memory and
// unverified.
func (e *Env) addPostgres(nodes map[string]*vfs.Node) {
	e.pg = pgsql.New(&pgsql.Install{
		Started:       e.BootTime.Add(58 * time.Second),
		Hostname:      e.Config.Hostname,
		Version:       "PostgreSQL 15.10 on powerpc-ibm-aix7.2.0.0, compiled by gcc (GCC) 10.3.0, 64-bit",
		ServerVersion: "15.10",
		Major:         15,
		Bin:           "/opt/freeware/bin",
		DataDir:       "/var/lib/pgsql/data",
		SocketDir:     "/tmp",
		LogFile:       "/var/lib/pgsql/logfile",
		Database:      "claims",
		Password:      "postgres",
		Account: webapp.Account{
			Name: "postgres", UID: 213, GID: 213, GECOS: "PostgreSQL Server", Home: "/var/lib/pgsql", Shell: "/usr/bin/ksh",
		},
		PID:  pgPID,
		Init: webapp.AIXInittab,
	})
	installed := e.BootTime.AddDate(0, 0, -121)
	e.pg.Seed(nodes, installed)

	// The Toolbox links its programs into /usr/bin. Its server must not run
	// as root, so the init script starts it as postgres through pg_ctl.
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "system", MTime: installed}
	f.Link("/usr/bin/psql", "/opt/freeware/bin/psql")
	const script = "/etc/rc.d/init.d/postgresql"
	f.File(script, "root", "system", 0o755, "#!/usr/bin/ksh\n#\n# PostgreSQL database server\n#\n"+
		"PGDATA=/var/lib/pgsql/data\nPGLOG=/var/lib/pgsql/logfile\n\n"+
		"case \"$1\" in\nstart)\n\tsu - postgres -c \"/opt/freeware/bin/pg_ctl -D $PGDATA -l $PGLOG start\"\n\t;;\n"+
		"stop)\n\tsu - postgres -c \"/opt/freeware/bin/pg_ctl -D $PGDATA -m fast stop\"\n\t;;\n"+
		"status)\n\tsu - postgres -c \"/opt/freeware/bin/pg_ctl -D $PGDATA status\"\n\t;;\n"+
		"*)\n\techo \"Usage: $0 {start|stop|status}\"\n\texit 1\n\t;;\nesac\n")
	f.Link("/etc/rc.d/rc2.d/S98postgresql", script)
	f.Append("/etc/inittab", "postgres:2:once:"+script+" start >/dev/console 2>&1\n")
}

// pgDaemons returns the server's processes with AIX's sparse process IDs.
func (e *Env) pgDaemons() []webapp.Daemon {
	ds := e.pg.Daemons()
	for i := 1; i < len(ds) && i-1 < len(pgWorkerPIDs); i++ {
		ds[i].PID = pgWorkerPIDs[i-1]
	}
	return ds
}

// pgCommands registers psql.
func (e *Env) pgCommands(reg func(shell.Command, ...string)) {
	reg(e.pg.PsqlCommand(e.Config.Hostname, e.Config.IPv4), e.pg.Bin+"/psql")
}

// PostgreSQL implements pgsql.Host.
func (e *Env) PostgreSQL() *pgsql.Instance { return e.pg }
