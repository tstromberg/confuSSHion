package windows11

import (
	"bytes"
	"context"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/iis"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// PostgreSQL, as EnterpriseDB's installer sets it up.
const (
	pgBin     = `C:\Program Files\PostgreSQL\17\bin`
	pgData    = `C:\Program Files\PostgreSQL\17\data`
	pgService = "postgresql-x64-17"
	pgAccount = "NETWORK SERVICE" // NT AUTHORITY\NetworkService
	pgCtlPID  = 2948              // pg_ctl runservice, the service process
	pgPID     = 2976              // the postmaster pg_ctl starts
	psqlPID   = 5404
)

// addPostgres installs PostgreSQL 17 from EnterpriseDB's installer, run by
// the postgresql-x64-17 service as NetworkService, its pg_hba.conf opened to
// the network with a password. The version and compiler are unverified.
func (e *Env) addPostgres(nodes map[string]*vfs.Node) {
	started := e.BootTime.Add(39 * time.Second)
	fl := e.flavor
	bin := fl.pgBin()
	data := fl.pgData()
	e.pg = pgsql.New(&pgsql.Install{
		Started:       started,
		Hostname:      e.Config.Hostname,
		Version:       fl.PGVersionLine,
		ServerVersion: fl.PGServerVersion,
		Major:         fl.PGMajor,
		Bin:           bin,
		DataDir:       data,
		LogFile:       data + `\log\postgresql-` + started.UTC().Format("2006-01-02_150405") + ".log",
		Database:      fl.PGDatabase,
		Password:      "postgres",
		Account:       webapp.Account{Name: pgAccount, Group: pgAccount},
		PID:           pgPID,
		Init:          webapp.WindowsService,
	})
	e.pg.Seed(nodes, e.BootTime.AddDate(0, 0, -64))
	// The installer's ACLs give Administrators full control of the cluster.
	prefix := webapp.VFSPath(data)
	for p, n := range nodes {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			c := *n
			c.Group, c.Mode = "Administrators", c.Mode|(c.Mode&0o700)>>3
			nodes[p] = &c
		}
	}
}

// pgDaemons returns the postmaster and its workers as tasklist shows them:
// postgres.exe each, with PIDs that are multiples of four, as on Windows.
func (e *Env) pgDaemons() []webapp.Daemon {
	if e.pg == nil {
		return nil
	}
	ds := e.pg.Daemons()
	for i := range ds {
		ds[i].Comm = "postgres.exe"
		if i > 0 {
			ds[i].PID = pgPID + 28 + 24*(i-1)
		}
	}
	return ds
}

// ntAccount names a service account as tasklist /v shows it.
func ntAccount(user string) string {
	switch {
	case strings.EqualFold(user, pgAccount):
		return `NT AUTHORITY\NETWORK SERVICE`
	case strings.EqualFold(user, iis.DefaultUser):
		return `IIS APPPOOL\DefaultAppPool`
	default:
		return `NT AUTHORITY\SYSTEM`
	}
}

// netstatV6 lists the IPv6 wildcard listeners netstat -ano shows after the
// IPv4 ones.
func netstatV6(stdout io.Writer) {
	for _, l := range []struct{ port, pid int }{{22, 2812}, {135, 1024}, {445, 4}, {3389, 1940}, {pgsql.Port, pgPID}} {
		wprintf(stdout, "  TCP    %-22s [::]:0                 LISTENING       %d\r\n", "[::]:"+strconv.Itoa(l.port), l.pid)
	}
}

// cmdPsql is psql.exe, which the installer does not put on PATH. It
// connects over TCP to localhost, so it needs a password (PGPASSWORD).
func (s *cmdSession) cmdPsql(ctx context.Context, rawName string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if s.env.pg == nil {
		wprintf(stderr, "'%s' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n", rawName)
		return 1
	}
	bin := s.env.flavor.pgBin()
	env := map[string]string{}
	onPath := false
	for k, v := range s.envVars {
		env[k] = v
		if up := strings.ToUpper(k); strings.HasPrefix(up, "PG") {
			env[up] = v
		}
		if strings.EqualFold(k, "Path") && strings.Contains(strings.ToLower(v), strings.ToLower(bin)) {
			onPath = true
		}
	}
	if !strings.ContainsAny(rawName, `\/`) && !onPath {
		wprintf(stderr, "'%s' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n", rawName)
		return 1
	}
	sh := shell.New(s.fsys, psqlPID, s.cwd, env)
	out, errOut := &crlfWriter{w: stdout}, &crlfWriter{w: stderr}
	sh.Stdin, sh.Stdout, sh.Stderr = stdin, out, errOut
	return s.env.pg.PsqlCommand(s.env.Config.Hostname, s.env.Config.Hostname+"."+s.env.Config.Domain, s.env.Config.IPv4)(ctx, &shell.Proc{
		Sh: sh, Env: env, Stdin: stdin, Stdout: out, Stderr: errOut,
		Path: webapp.VFSPath(bin + `\psql.exe`), Args: append([]string{rawName}, args...), PID: psqlPID,
	})
}

// crlfWriter writes Unix line endings as Windows console programs do.
type crlfWriter struct{ w io.Writer }

func (c *crlfWriter) Write(p []byte) (int, error) {
	if _, err := c.w.Write(bytes.ReplaceAll(p, []byte("\n"), []byte("\r\n"))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// PostgreSQL implements pgsql.Host.
func (e *Env) PostgreSQL() *pgsql.Instance { return e.pg }
