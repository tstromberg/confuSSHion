package linuxcmd

import (
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// TestStat checks stat(1) against what coreutils and BusyBox print.
func TestStat(t *testing.T) {
	t.Parallel()
	mtime := time.Date(2026, 8, 3, 0, 0, 0, 123000000, time.UTC)
	for _, tc := range []struct {
		version, cmd, want string
		status             int
	}{
		{"9.4", `stat -c %y /tmp/f`, "2026-08-03 00:00:00.123000000 +0000\n", 0},
		{"9.4", `TZ=America/New_York stat -c %y /tmp/f`, "2026-08-02 20:00:00.123000000 -0400\n", 0},
		{"9.4", `stat -c '%Y %.3Y %.Y' /tmp/f`, "1785715200 1785715200.123 1785715200.123000000\n", 0},
		{"9.4", `stat -c '%10s|%-10s|%010s|%+s' /tmp/f`, "         5|5         |0000000005|5\n", 0},
		{"9.4", `stat -c '%5.3a|%05a|%-5a|%#a|%.3n' /tmp/f`, "  644|00644|644  |0644|/tm\n", 0},
		{"9.4", `stat -c '%a %A %U:%G %u:%g %F %h %f %B %b %o %t,%T' /tmp/f`, "644 -rw-r--r-- root:root 0:0 regular file 1 81a4 512 8 4096 0,0\n", 0},
		{"9.4", `stat -c '%n %N %%' /tmp/f /tmp/l`, "/tmp/f '/tmp/f' %\n/tmp/l '/tmp/l' -> 'f' %\n", 0},
		{"9.4", `stat -L -c %F /tmp/l`, "regular file\n", 0},
		{"9.4", `stat -c 'a\nb' /tmp/f`, "a\\nb\n", 0},
		{"9.4", `stat --printf 'a\tb\n\x41\101' /tmp/f`, "a\tb\nAA", 0},
		{"9.4", `stat --format=%s /tmp/f`, "5\n", 0},
		{"9.4", `stat /x`, "stat: cannot statx '/x': No such file or directory\n", 1},
		{"8.30", `stat /x`, "stat: cannot stat '/x': No such file or directory\n", 1},
		{"8.4", `stat /x`, "stat: cannot stat `/x': No such file or directory\n", 1},
		{"", `stat /x`, "stat: can't stat '/x': No such file or directory\n", 1},
		{"9.4", `stat`, "stat: missing operand\nTry 'stat --help' for more information.\n", 1},
		{"9.4", `stat -c`, "stat: option requires an argument -- 'c'\nTry 'stat --help' for more information.\n", 1},
		{"9.4", `stat --bogus`, "stat: unrecognized option '--bogus'\nTry 'stat --help' for more information.\n", 1},
		{"8.4", `stat --bogus`, "stat: unrecognized option `--bogus'\nTry `stat --help' for more information.\n", 1},
	} {
		cmd := CmdBusyBoxStat
		if tc.version != "" {
			cmd = Stat(tc.version)
		}
		sh, out, errOut := newTestShell(t, nil, map[string]shell.Command{"/usr/bin/stat": cmd}, "root")
		if err := sh.FS.WriteFile("/tmp/f", []byte("hello"), 0o644, false); err != nil {
			t.Fatal(err)
		}
		if err := sh.FS.Chtimes("/tmp/f", mtime); err != nil {
			t.Fatal(err)
		}
		if err := sh.FS.Symlink("f", "/tmp/l"); err != nil {
			t.Fatal(err)
		}
		status := sh.RunCommand(t.Context(), tc.cmd)
		if got := out.String() + errOut.String(); got != tc.want || status != tc.status {
			t.Errorf("coreutils %q: %s = %q (status %d), want %q (%d)", tc.version, tc.cmd, got, status, tc.want, tc.status)
		}
	}

	sh, out, _ := newTestShell(t, nil, map[string]shell.Command{"/usr/bin/stat": Stat("9.4")}, "root")
	if err := sh.FS.WriteFile("/tmp/f", []byte("hello"), 0o644, false); err != nil {
		t.Fatal(err)
	}
	sh.RunCommand(t.Context(), "stat /tmp/f")
	lines := strings.Split(out.String(), "\n")
	for i, want := range []string{
		"  File: /tmp/f", "  Size: 5         \tBlocks: 8          IO Block: 4096   regular file", "Device: ",
		"Access: (0644/-rw-r--r--)  Uid: (    0/    root)   Gid: (    0/    root)", "Access: 20", "Modify: 20", "Change: 20", " Birth: 20",
	} {
		if i >= len(lines) || !strings.HasPrefix(lines[i], want) {
			t.Fatalf("stat /tmp/f printed:\n%s\nline %d is not %q", out, i+1, want)
		}
	}
}
