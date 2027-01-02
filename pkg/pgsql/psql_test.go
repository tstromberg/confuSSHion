package pgsql

import (
	"bytes"
	"context"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// psqlShell returns a shell as user on a tree seeded with in, where id
// prints the user it runs as.
func psqlShell(t *testing.T, in *Instance, user string) (sh *shell.Shell, stdout, stderr *bytes.Buffer) {
	t.Helper()
	now := time.Now()
	file := func(s string) *vfs.Node {
		return &vfs.Node{Mode: 0o644, Owner: "root", Group: "root", MTime: now, Data: []byte(s), Size: int64(len(s))}
	}
	dir := &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: now}
	nodes := map[string]*vfs.Node{
		"/": dir, "/etc": dir, "/usr": dir, "/usr/bin": dir, "/tmp": {Mode: fs.ModeDir | 0o1777, Owner: "root", Group: "root", MTime: now},
		"/etc/passwd": file("root:x:0:0:root:/root:/bin/bash\n"),
		"/etc/group":  file("root:x:0:\n"),
	}
	nodes["/bin"] = dir
	nodes["/bin/sh"] = &vfs.Node{Mode: 0o755, Owner: "root", Group: "root", MTime: now, Size: 125_688} // which runs COPY's programs
	nodes["/usr/bin/id"] = &vfs.Node{Mode: 0o755, Owner: "root", Group: "root", MTime: now, Size: 48_088}
	in.Seed(nodes, now.AddDate(0, -2, 0))
	if !strings.Contains(string(nodes["/etc/passwd"].Data), "postgres:x:115:122:") {
		t.Fatalf("passwd = %q", nodes["/etc/passwd"].Data)
	}
	base, err := vfs.NewBase(nodes)
	if err != nil {
		t.Fatal(err)
	}
	sh = shell.New(&vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: user, Group: user}, 2000, "/tmp",
		map[string]string{"PATH": in.Bin + ":/usr/bin", "SSH_CLIENT": "198.51.100.40 50000 22"})
	sh.Cmds = map[string]shell.Command{
		in.Bin + "/psql": in.PsqlCommand("db01", "10.0.0.5"),
		"/bin/sh":        shell.Bash,
		"/usr/bin/id": func(_ context.Context, p *shell.Proc) int {
			p.Printf("uid=115(%s)\n", p.Sh.FS.User)
			return 0
		},
	}
	stdout, stderr = new(bytes.Buffer), new(bytes.Buffer)
	sh.Stdout, sh.Stderr = stdout, stderr
	return sh, stdout, stderr
}

func TestPsql(t *testing.T) {
	in := testInstance()
	tests := []struct {
		user, cmd, out, err string
		code                int
	}{
		{"root", "psql --version", "psql (PostgreSQL) 16.10 (Ubuntu 16.10-0ubuntu0.24.04.1)\n", "", 0},
		{"root", "psql -c 'select 1'", "", `psql: error: connection to server on socket "/var/run/postgresql/.s.PGSQL.5432" failed: FATAL:  role "root" does not exist` + "\n", 2},
		{"root", "psql -U postgres -c 'select 1'", "", `FATAL:  Peer authentication failed for user "postgres"`, 2},
		{"root", "psql -h 127.0.0.1 -U postgres -c 'select 1'", "", `connection to server at "127.0.0.1", port 5432 failed: fe_sendauth: no password supplied`, 2},
		{"root", "PGPASSWORD=postgres psql -h db01 -U postgres -tAc 'select current_user'", "postgres\n", "", 0},
		{"postgres", "psql -c 'SELECT 1 AS n, current_user'", " n | current_user \n---+--------------\n 1 | postgres\n(1 row)\n\n", "", 0},
		{
			"postgres", "psql -c 'CREATE TABLE o(t text)' -c \"COPY o FROM PROGRAM 'id'\" -c 'TABLE o'",
			"CREATE TABLE\nCOPY 1\n         t         \n-------------------\n uid=115(postgres)\n(1 row)\n\n", "", 0,
		},
		{"postgres", "psql -c 'SELECT * FROM nosuch'", "", "ERROR:  relation \"nosuch\" does not exist\nLINE 1: SELECT * FROM nosuch\n                      ^\n", 1},
		{"postgres", "psql nosuch", "", `FATAL:  database "nosuch" does not exist`, 2},
		{"postgres", "echo 'select 2;' | psql -At", "2\n", "", 0},
	}
	for _, tt := range tests {
		sh, out, errOut := psqlShell(t, in, tt.user)
		code := sh.RunCommand(context.Background(), tt.cmd)
		if code != tt.code || out.String() != tt.out || !strings.Contains(errOut.String(), tt.err) {
			t.Errorf("%s as %s = %d\nstdout %q\nstderr %q\nwant %d %q %q", tt.cmd, tt.user, code, out, errOut, tt.code, tt.out, tt.err)
		}
	}
}

func TestSeed(t *testing.T) {
	in := testInstance()
	sh, _, _ := psqlShell(t, in, "root")
	for p, want := range map[string]string{
		"/etc/postgresql/16/main/pg_hba.conf":        "host    all             all             0.0.0.0/0               password",
		"/etc/postgresql/16/main/postgresql.conf":    "listen_addresses = '*'",
		"/var/lib/postgresql/16/main/PG_VERSION":     "16\n",
		"/var/lib/postgresql/16/main/postmaster.pid": "1200\n/var/lib/postgresql/16/main\n",
		"/var/run/postgresql/16-main.pid":            "1200\n",
	} {
		data, err := sh.FS.ReadFile(p)
		if err != nil || !strings.Contains(string(data), want) {
			t.Errorf("%s = %q, %v; want %q", p, data, err, want)
		}
	}
	if n, err := sh.FS.Stat("/var/run/postgresql/.s.PGSQL.5432"); err != nil || n.Mode&fs.ModeSocket == 0 {
		t.Errorf("socket = %v, %v", n.Mode, err)
	}
}

// TestSeedThroughLinks seeds a root filesystem laid out as distributions
// ship it, where /var/run links to ../run: the socket directory lands in
// /run, and the tree stays valid.
func TestSeedThroughLinks(t *testing.T) {
	dir := &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}
	nodes := map[string]*vfs.Node{
		"/": dir, "/var": dir, "/run": dir,
		"/var/run": {Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "../run"},
	}
	testInstance().Seed(nodes, time.Now().Add(-24*time.Hour))
	if _, err := vfs.NewBase(nodes); err != nil {
		t.Fatalf("NewBase: %v", err)
	}
	if n := nodes["/var/run"]; n.Mode&fs.ModeSymlink == 0 {
		t.Errorf("/var/run = %v, want the link kept", n.Mode)
	}
	for _, p := range []string{"/run/postgresql", "/run/postgresql/.s.PGSQL.5432", "/run/postgresql/.s.PGSQL.5432.lock", "/run/postgresql/16-main.pid"} {
		if nodes[p] == nil {
			t.Errorf("%s missing", p)
		}
	}
}
