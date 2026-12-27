package solaris11

import (
	"bytes"
	"io/fs"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestCoreutilsErrorFlavors(t *testing.T) {
	runFlavor := func(t *testing.T, apply func(map[string]shell.Command), cmd string) (stdout, stderr string, rc int) {
		t.Helper()
		nodes := map[string]*vfs.Node{
			"/":           {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
			"/bin":        {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
			"/tmp":        {Mode: fs.ModeDir | 0o1777, Owner: "root", Group: "root"},
			"/tmp/file":   {Mode: 0o644, Owner: "root", Group: "root", Data: []byte("hi\n"), Size: 3},
			"/tmp/subdir": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		}
		portable := PortableCommands()
		if apply != nil {
			apply(portable)
		}
		cmds := make(map[string]shell.Command, len(portable))
		for name, fn := range portable {
			nodes["/bin/"+name] = &vfs.Node{Mode: 0o755, Owner: "root", Group: "root", Size: 64}
			cmds["/bin/"+name] = fn
		}
		base, err := vfs.NewBase(nodes)
		if err != nil {
			t.Fatal(err)
		}
		fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
		sh := shell.New(fsys, 1200, "/tmp", map[string]string{"PATH": "/bin", "HOME": "/tmp", "USER": "root"})
		sh.Cmds = cmds
		var outBuf, errBuf bytes.Buffer
		sh.Stdout, sh.Stderr = &outBuf, &errBuf
		rc = sh.RunCommand(t.Context(), cmd)
		return outBuf.String(), errBuf.String(), rc
	}

	cases := []struct {
		name    string
		apply   func(map[string]shell.Command)
		cmd     string
		wantErr string
		wantRC  int
	}{
		{"solaris mv", nil, "mv /no/src /tmp/dst", "mv: cannot rename /no/src to /tmp/dst: No such file or directory", 2},
		{"gnu mv", ApplyGNUCoreutils, "mv /no/src /tmp/dst", "mv: cannot stat '/no/src': No such file or directory", 1},
		{"busybox mv", ApplyBusyBoxCoreutils, "mv /no/src /tmp/dst", "mv: can't rename '/no/src': No such file or directory", 1},
		{"bsd mv", ApplyBSDCoreutils, "mv /no/src /tmp/dst", "mv: rename /no/src to /tmp/dst: No such file or directory", 1},

		{"solaris rm missing", nil, "rm 0", "rm: cannot remove 0: No such file or directory", 1},
		{"gnu rm missing", ApplyGNUCoreutils, "rm 0", "rm: cannot remove '0': No such file or directory", 1},
		{"gnu rm empty operand", ApplyGNUCoreutils, `rm -- ""`, "rm: cannot remove '': No such file or directory", 1},
		{"gnu rm force", ApplyGNUCoreutils, `rm -f -- "" 0 /tmp/file && test ! -e /tmp/file`, "", 0},
		{"busybox rm missing", ApplyBusyBoxCoreutils, "rm 0", "rm: can't remove '0': No such file or directory", 1},
		{"bsd rm missing", ApplyBSDCoreutils, "rm 0", "rm: 0: No such file or directory", 1},

		{"solaris rmdir missing", nil, "rmdir /no/dir", `rmdir: directory "/no/dir": No such file or directory`, 2},
		{"gnu rmdir missing", ApplyGNUCoreutils, "rmdir /no/dir", "rmdir: failed to remove '/no/dir': No such file or directory", 1},
		{"gnu rmdir file", ApplyGNUCoreutils, "rmdir /tmp/file", "rmdir: failed to remove '/tmp/file': Not a directory", 1},
		{"busybox rmdir missing", ApplyBusyBoxCoreutils, "rmdir /no/dir", "rmdir: '/no/dir': No such file or directory", 1},
		{"bsd rmdir missing", ApplyBSDCoreutils, "rmdir /no/dir", "rmdir: /no/dir: No such file or directory", 1},

		{"solaris cp missing", nil, "cp /no/src /tmp/dst", "cp: cannot copy /no/src to /tmp/dst: No such file or directory", 2},
		{"gnu cp missing", ApplyGNUCoreutils, "cp /no/src /tmp/dst", "cp: cannot stat '/no/src': No such file or directory", 1},
		{"gnu cp dir", ApplyGNUCoreutils, "cp /tmp/subdir /tmp/dst", "cp: -r not specified; omitting directory '/tmp/subdir'", 1},
		{"busybox cp missing", ApplyBusyBoxCoreutils, "cp /no/src /tmp/dst", "cp: can't stat '/no/src': No such file or directory", 1},
		{"bsd cp dir", ApplyBSDCoreutils, "cp /tmp/subdir /tmp/dst", "cp: /tmp/subdir is a directory (not copied).", 1},

		{"solaris grep missing", nil, "grep pat /no/file", "grep: can't open /no/file", 2},
		{"gnu grep missing", ApplyGNUCoreutils, "grep pat /no/file", "grep: /no/file: No such file or directory", 2},
		{"gnu grep -s suppresses", ApplyGNUCoreutils, "grep -s pat /no/file", "", 2},
		{"bsd grep missing", ApplyBSDCoreutils, "grep pat /no/file", "grep: /no/file: No such file or directory", 2},
		{"busybox grep missing", ApplyBusyBoxCoreutils, "grep pat /no/file", "grep: /no/file: No such file or directory", 2},

		{"bsd chmod missing", ApplyBSDCoreutils, "chmod 755 /no/file", "chmod: /no/file: No such file or directory", 1},
		{"gnu chmod missing", ApplyGNUCoreutils, "chmod 755 /no/file", "chmod: cannot access '/no/file': No such file or directory", 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, stderr, rc := runFlavor(t, tc.apply, tc.cmd)
			if rc != tc.wantRC {
				t.Errorf("%s rc = %d, want %d (stderr=%q)", tc.cmd, rc, tc.wantRC, stderr)
			}
			if tc.wantErr == "" && stderr != "" {
				t.Errorf("%s stderr = %q, want empty", tc.cmd, stderr)
			}
			if tc.wantErr != "" && !strings.Contains(stderr, tc.wantErr) {
				t.Errorf("%s stderr = %q, want %q", tc.cmd, stderr, tc.wantErr)
			}
		})
	}
}

func TestDetectCronDir(t *testing.T) {
	cases := []struct {
		name string
		dirs []string
		want string
	}{
		{"opensuse", []string{"/var", "/var/spool", "/var/spool/cron", "/var/spool/cron/tabs"}, "/var/spool/cron/tabs"},
		{"debian", []string{"/var", "/var/spool", "/var/spool/cron", "/var/spool/cron/crontabs"}, "/var/spool/cron/crontabs"},
		{"rhel_fedora", []string{"/var", "/var/spool", "/var/spool/cron"}, "/var/spool/cron"},
		{"bsd", []string{"/var", "/var/cron", "/var/cron/tabs"}, "/var/cron/tabs"},
		{"macos", []string{"/usr", "/usr/lib", "/usr/lib/cron", "/usr/lib/cron/tabs"}, "/usr/lib/cron/tabs"},
		{"openwrt", []string{"/etc", "/etc/crontabs"}, "/etc/crontabs"},
		{"unicos", []string{"/usr", "/usr/spool", "/usr/spool/cron", "/usr/spool/cron/crontabs"}, "/usr/spool/cron/crontabs"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nodes := map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}}
			for _, d := range tc.dirs {
				nodes[d] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}
			}
			base, err := vfs.NewBase(nodes)
			if err != nil {
				t.Fatal(err)
			}
			fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			if got := detectCronDir(fsys); got != tc.want {
				t.Errorf("detectCronDir = %q, want %q", got, tc.want)
			}
		})
	}
}
