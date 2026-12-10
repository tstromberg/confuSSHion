package multics

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// listNames is the entry names list printed, in order.
func listNames(out string) []string {
	var names []string
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) > 1 && !strings.HasSuffix(f[0], "=") && !strings.Contains(line, " = ") {
			names = append(names, f[len(f)-1])
		}
	}
	return names
}

func TestListOrder(t *testing.T) {
	e := newTestEnv(t)
	fsys := newFS(e, "Hollis", "SysAdmin")
	home := homeOf("Hollis", "SysAdmin")
	plain, _ := run(t, e, fsys, "ls")
	names := listNames(plain)
	if len(names) < 3 {
		t.Fatalf("ls listed %d entries:\n%s", len(names), plain)
	}
	made := func(n string) time.Time {
		vp := path.Join(home, encodeName(n))
		node, err := fsys.Lstat(vp)
		if err != nil {
			t.Fatalf("Lstat(%s): %v", vp, err)
		}
		return e.dtem(vp, node)
	}
	if !slices.IsSortedFunc(names, func(a, b string) int { return made(b).Compare(made(a)) }) {
		t.Errorf("ls is not newest first: %v", names)
	}
	rev, _ := run(t, e, fsys, "ls -rv")
	if got := listNames(rev); !reversed(got, names) {
		t.Errorf("ls -rv = %v, want %v reversed", got, names)
	}
	sorted, _ := run(t, e, fsys, "ls -sort name")
	if got := listNames(sorted); !slices.IsSorted(got) {
		t.Errorf("ls -sort name = %v, want ascending", got)
	}
}

func reversed(a, b []string) bool {
	c := slices.Clone(b)
	slices.Reverse(c)
	return slices.Equal(a, c)
}

func TestListDates(t *testing.T) {
	e := newTestEnv(t)
	fsys := newFS(e, "Hollis", "SysAdmin")
	out, _ := run(t, e, fsys, "ls -dtm todo.text")
	if !regexp.MustCompile(`(?m)^\d\d/\d\d/\d\d \d\d:\d\d {2}r w +\d+ {2}todo\.text$`).MatchString(out) {
		t.Errorf("ls -dtm:\n%s", out)
	}
	if _, errOut := run(t, e, fsys, "ls -dtm -dtcm"); errOut != "list: Inconsistent combination of control arguments. -dtcm and a previous sort or column argument.\n" {
		t.Errorf("ls -dtm -dtcm stderr %q", errOut)
	}
	// A link in the pathname names the same branches, with the same dates.
	viaLink, _ := run(t, e, fsys, "ls -pn >udd>SysAdmin -dr -dtm; st >udd>SysAdmin>Hollis>todo.text -uid -dtu")
	direct, _ := run(t, e, fsys, "ls -pn >user_dir_dir>SysAdmin -dr -dtm; st >user_dir_dir>SysAdmin>Hollis>todo.text -uid -dtu")
	if viaLink != direct {
		t.Errorf("dates differ through >udd:\n%s\nvs\n%s", viaLink, direct)
	}
	// The directory's secondary name lines up under its primary name
	// when only the mode and name columns are shown.
	if out, _ := run(t, e, fsys, "list -dr -pn >"); !strings.Contains(out, "s    user_dir_dir\n       udd\n") {
		t.Errorf("list -dr -pn >:\n%s", out)
	}
}

func TestStatusForms(t *testing.T) {
	e := newTestEnv(t)
	fsys := newFS(e, "Hollis", "SysAdmin")
	cases := []struct{ cmd, want string }{
		{"st todo.text -mode", "rw\n"},
		{"st", "\nnames:    Hollis\ntype:               directory\n"},
		{"st >", "\nnames:    >\ntype:               directory\n"},
		{"st -all todo.text", "ring brackets:      4, 4, 4\n"},
		{"st -all todo.text", "synchronized switch:off (default)\n"},
		{"st -all todo.text", "author:             Hollis.SysAdmin.a\n"},
		{"st Hollis.mbx", "type:               mailbox\n"},
		{"la Hollis.mbx", "adrosw   Hollis.*.*\naow      *.SysDaemon.*\naow      *.*.*\n"},
	}
	for _, tc := range cases {
		out, errOut := run(t, e, fsys, tc.cmd)
		if !strings.Contains(out, tc.want) {
			t.Errorf("%q:\nstdout=%q\nstderr=%q\nwant %q", tc.cmd, out, errOut, tc.want)
		}
	}
	if out, _ := run(t, e, fsys, "st >"); strings.Contains(out, "date modified") || strings.Contains(out, "names:    /") {
		t.Errorf("st > shows a branch's fields or the VFS root name:\n%s", out)
	}
	if out, _ := run(t, e, fsys, "st todo.text"); !strings.HasPrefix(out, "\n") || !strings.HasSuffix(out, "\n\n") {
		t.Errorf("st output is not set off by blank lines: %q", out)
	}
	if _, errOut := run(t, e, fsys, "st Hollis.mbx -rb"); !strings.Contains(errOut, "The mailbox object type does not support ring brackets.") {
		t.Errorf("st -rb on a mailbox: stderr %q", errOut)
	}
}

func TestTimestamps(t *testing.T) {
	e := newTestEnv(t)
	fsys := newFS(e, "Hollis", "SysAdmin")
	home := homeOf("Hollis", "SysAdmin")
	dir, err := fsys.Lstat(home)
	if err != nil {
		t.Fatal(err)
	}
	kids, err := fsys.ReadDir(home)
	if err != nil {
		t.Fatal(err)
	}
	minutes := map[int]bool{}
	for _, k := range kids {
		n, err := fsys.Lstat(path.Join(home, k))
		if err != nil {
			continue
		}
		if e.dtem(path.Join(home, k), n).After(dir.MTime) {
			t.Errorf("%s was made after its directory was last modified", k)
		}
		minutes[n.MTime.Minute()] = true
	}
	if len(minutes) < 3 {
		t.Errorf("home entries share %d distinct minutes, want them spread", len(minutes))
	}
	vp := path.Join(home, "todo.text")
	n, err := fsys.Lstat(vp)
	if err != nil {
		t.Fatal(err)
	}
	if !e.dtu(vp, n).After(n.MTime) {
		t.Errorf("todo.text used %v, not after modified %v", e.dtu(vp, n), n.MTime)
	}
}

func TestProcessDirsAndMOTD(t *testing.T) {
	e := newTestEnv(t)
	fsys := newFS(e, "Hollis", "SysAdmin")
	pdd, err := fsys.ReadDir("/process_dir_dir")
	if err != nil {
		t.Fatal(err)
	}
	if want := 1 + len(e.whoTable(time.Now(), false)) + 1; len(pdd) < want {
		t.Errorf("%d process directories, want at least %d for the Initializer, the who table and this process", len(pdd), want)
	}
	out, _ := run(t, e, fsys, "pmotd")
	if want := e.BootTime.In(e.zone).Format("01/02/06") + "  System returned to service"; !strings.Contains(out, want) {
		t.Errorf("motd does not date the return to service on boot day %q:\n%s", want, out)
	}
}
