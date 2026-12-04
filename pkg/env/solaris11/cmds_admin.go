package solaris11

import (
	"context"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// cmdShutdown simulates Solaris 11.2 /usr/sbin/shutdown(1M). Regular users are
// denied; root sees the Solaris shutdown broadcast and the session closes.
func (e *Env) cmdShutdown(ctx context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("shutdown: Only root can run /usr/sbin/shutdown")
		return 1
	}

	grace := 60
	initState := "S"
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		switch {
		case arg == "-y" || arg == "-h" || arg == "-r" || arg == "-P":
		case arg == "-g" && i+1 < len(p.Args):
			i++
			if n, err := strconv.Atoi(p.Args[i]); err == nil && n >= 0 {
				grace = n
			}
		case strings.HasPrefix(arg, "-g"):
			if n, err := strconv.Atoi(arg[2:]); err == nil && n >= 0 {
				grace = n
			}
		case arg == "-i" && i+1 < len(p.Args):
			i++
			initState = p.Args[i]
		case strings.HasPrefix(arg, "-i"):
			initState = arg[2:]
		case arg == "now":
			grace = 0
		default:
		}
	}

	now := time.Now().UTC()
	p.Printf("Shutdown started.    %s\n\n", now.Format("Mon Jan _2 15:04:05 UTC 2006"))
	p.Printf("Broadcast Message from root (pts/0) on %s %s...\n", e.Config.Hostname, now.Format("Mon Jan _2 15:04:05"))
	p.Printf("The system %s will be shut down in %d seconds\n\n", e.Config.Hostname, grace)
	p.Printf("showmount: %s: RPC: Program not registered\n", e.Config.Hostname)
	sleepCtx(ctx, triangularRand(150*time.Millisecond, 400*time.Millisecond))
	p.Printf("Changing to init state %s - please wait\n", initState)
	p.Sh.Exited = true
	return 0
}

// cmdPower simulates Solaris 11.2 /usr/sbin/reboot, /usr/sbin/halt, and
// /usr/sbin/poweroff. Regular users are refused; root triggers a clean session
// disconnect.
func cmdPower(ctx context.Context, p *shell.Proc) int {
	cmdName := path.Base(p.Path)
	if p.Sh.FS.User != "root" {
		p.Errorf("%s: permission denied", cmdName)
		return 1
	}
	sleepCtx(ctx, triangularRand(150*time.Millisecond, 350*time.Millisecond))
	p.Printf("syncing file systems... done\n")
	if cmdName == "reboot" {
		p.Printf("rebooting...\n")
	} else {
		p.Printf("Program terminated\n")
	}
	p.Sh.Exited = true
	return 0
}

// cmdInit simulates Solaris 11.2 /usr/sbin/init (and /sbin/init).
func cmdInit(ctx context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("init: must be super user")
		return 1
	}
	if len(p.Args) < 2 {
		p.Errorf("Usage: init [0123456SsQqabc]")
		return 1
	}
	level := p.Args[1]
	switch level {
	case "0", "5", "6", "s", "S", "1":
		sleepCtx(ctx, triangularRand(120*time.Millisecond, 300*time.Millisecond))
		p.Printf("INIT: New run level: %s\n", level)
		p.Printf("The system is coming down.  Please wait.\n")
		p.Sh.Exited = true
		return 0
	case "2", "3", "4", "q", "Q", "a", "b", "c":
		return 0
	default:
		p.Errorf("Usage: init [0123456SsQqabc]")
		return 1
	}
}

// cmdUadmin simulates Solaris 11.2 /usr/sbin/uadmin (and /sbin/uadmin).
func cmdUadmin(ctx context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("uadmin: Not owner")
		return 1
	}
	if len(p.Args) < 3 {
		p.Errorf("Usage: uadmin cmd fcn [mdep]")
		return 1
	}
	cmdNum, err1 := strconv.Atoi(p.Args[1])
	_, err2 := strconv.Atoi(p.Args[2])
	if err1 != nil || err2 != nil {
		p.Errorf("Usage: uadmin cmd fcn [mdep]")
		return 1
	}
	switch cmdNum {
	case 1, 2, 5: // A_REBOOT, A_SHUTDOWN, A_DUMP
		sleepCtx(ctx, triangularRand(120*time.Millisecond, 300*time.Millisecond))
		p.Printf("syncing file systems... done\n")
		p.Sh.Exited = true
		return 0
	default:
		return 0
	}
}
