package posixcmd

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// TestSleep compares sleep with coreutils 9.10, FreeBSD 15.1 and the sources
// of BusyBox 1.36.1, OpenBSD, NetBSD 9 and DragonFly BSD.
func TestSleep(t *testing.T) {
	t.Parallel()
	const (
		gnuHelp  = "Try 'sleep --help' for more information.\n"
		freeBSD  = "usage: sleep number[unit] [...]\nUnit can be 's' (seconds, the default), m (minutes), h (hours), or d (days).\n"
		bsdUsage = "usage: sleep seconds\n"
	)
	commands := map[string]shell.Command{
		"gnu": gnuWrapper.sleep, "busybox": busyBoxWrapper.sleep, "solaris": solarisWrapper.sleep, "netbsd": bsdWrapper.sleep,
		"freebsd": CmdFreeBSDSleep, "openbsd": CmdOpenBSDSleep, "dragonfly": CmdDragonFlySleep,
	}
	for _, tt := range []struct {
		system, cmd, errs string
		took              time.Duration
	}{
		{"gnu", "sleep 1.5", "", 1500 * time.Millisecond},
		{"gnu", "sleep 1m 1h 2 1e-3 0x10", "", time.Hour + 78*time.Second + time.Millisecond},
		{"gnu", "sleep ' 2d'", "", 48 * time.Hour},
		{"gnu", "sleep 0", "", 0},
		{"gnu", "sleep -- 3", "", 3 * time.Second},
		{"gnu", "sleep", "sleep: missing operand\n" + gnuHelp, 0},
		{"gnu", "sleep abc 5 1ms ''", "sleep: invalid time interval ‘abc’\nsleep: invalid time interval ‘1ms’\nsleep: invalid time interval ‘’\n" + gnuHelp, 0},
		{"gnu", "sleep nan", "sleep: invalid time interval ‘nan’\n" + gnuHelp, 0},
		{"gnu", "LANG=C sleep 1_0", "sleep: invalid time interval '1_0'\n" + gnuHelp, 0},
		{"gnu", "sleep -1", "sleep: invalid option -- '1'\n" + gnuHelp, 0},
		{"gnu", "sleep 5 --bogus", "sleep: unrecognized option '--bogus'\n" + gnuHelp, 0},
		{"busybox", "sleep 1m 2.5", "", 62500 * time.Millisecond},
		{"busybox", "sleep", "sleep: missing operand\n", 0},
		{"busybox", "sleep abc", "sleep: invalid number 'abc'\n", 0},
		{"solaris", "sleep 1m 1", "", 61 * time.Second},
		{"freebsd", "sleep 1m .5", "", 60500 * time.Millisecond},
		{"freebsd", "sleep", freeBSD, 0},
		{"freebsd", "sleep abc", "sleep: invalid time interval: abc\n" + freeBSD, 0},
		{"freebsd", "sleep -1", "sleep: illegal option -- 1\n" + freeBSD, 0},
		{"openbsd", "sleep 1.25", "", 1250 * time.Millisecond},
		{"openbsd", "sleep 1m", "sleep: seconds is invalid: 1m\n", 0},
		{"openbsd", "sleep 1 2", bsdUsage, 0},
		{"netbsd", "sleep 1e1", "", 10 * time.Second},
		{"netbsd", "sleep 1m", bsdUsage, 0},
		{"dragonfly", "sleep 1.5m", "", 1500 * time.Millisecond},
		{"dragonfly", "sleep abc", "", 0},
		{"dragonfly", "sleep", bsdUsage, 0},
	} {
		t.Run(tt.system+" "+tt.cmd, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				sh, out, errs := wrapShell(t, gnuWrapper)
				for path := range sh.Cmds {
					if path == "/bin/sleep" || path == "/usr/bin/sleep" {
						sh.Cmds[path] = commands[tt.system]
					}
				}
				start := time.Now()
				code := sh.RunCommand(t.Context(), tt.cmd)
				if took := time.Since(start); errs.String() != tt.errs || out.Len() > 0 || took != tt.took || (code == 0) != (tt.errs == "") {
					t.Errorf("status %d after %v, %q, want %q after %v", code, took, errs, tt.errs, tt.took)
				}
			})
		})
	}
}
