package os400

import (
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// pgPID is the postmaster's PASE process ID.
const pgPID = 6029412

// addPostgres installs PostgreSQL 12 from IBM's RPMs (postgresql12-server),
// set up as IBM's open-source documentation describes: a POSTGRES profile
// whose home directory is the data directory, started by pg_ctl through
// QShell from QGPL/STRPGSQL, which QSTRUP submits at IPL. Its seven PASE
// processes run as QP0ZSPWP jobs in QUSRWRK. It serves the warehouse
// management bridge database, opened to the network with a password.
func (e *Env) addPostgres(nodes map[string]*vfs.Node) {
	installed := time.Date(2024, 11, 29, 15, 20, 0, 0, time.UTC)
	t := tree{nodes: nodes, mtime: installed}
	for name, size := range map[string]int64{
		"postgres": 9_206_784, "psql": 774_144, "pg_ctl": 118_784, "initdb": 172_032, "pg_dump": 491_520,
	} {
		t.synthetic(rpmDir+name, "qsys", 0o755, xcoff64, size)
	}
	e.pg = pgsql.New(&pgsql.Install{
		Started:       e.BootTime.Add(9 * time.Minute),
		Hostname:      e.Config.Hostname,
		Version:       "PostgreSQL 12.17 on powerpc-ibm-aix6.1.0.0, compiled by gcc (GCC) 10.3.0, 64-bit",
		ServerVersion: "12.17",
		Major:         12,
		Bin:           "/QOpenSys/pkgs/bin",
		DataDir:       "/home/postgres",
		SocketDir:     "/tmp",
		LogFile:       "/home/postgres/logfile",
		Database:      "wmsbridge",
		Password:      "Postgres1",
		Account: webapp.Account{
			Name: "postgres", Group: "0", UID: 540, GID: 0, GECOS: "PostgreSQL server",
			Home: "/home/postgres", Shell: "/QOpenSys/pkgs/bin/bash",
		},
		PID: pgPID,
	})
	e.pg.Seed(nodes, installed)
	nodes["/home/postgres"].Mode = nodes["/home/postgres"].Mode&^0o777 | 0o700
	// IFS directories take 8192 bytes, not the 512 of a JFS2 one.
	for p, n := range nodes {
		if n.Mode.IsDir() && (p == "/home/postgres" || strings.HasPrefix(p, "/home/postgres/")) {
			n.Size = 8192
		}
	}
	t.file("/home/postgres/.bash_history", "postgres", "0", 0o600, installed.AddDate(0, 0, 1),
		"export PGDATA=/home/postgres\ninitdb -E UTF-8 -D /home/postgres -W -A scram-sha-256\n"+
			"pg_ctl -D /home/postgres -l logfile start\nvi postgresql.conf\nvi pg_hba.conf\n"+
			"pg_ctl -D /home/postgres -l logfile restart\npsql -c \"create database wmsbridge\"\n"+
			"psql -d wmsbridge -f /home/RPATEL/wms/schema.sql\nexit\n")
}
