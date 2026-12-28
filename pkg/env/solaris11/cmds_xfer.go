package solaris11

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
)

func (e *Env) recordOutbound(tool string, args []string) {
	if e.OnOutbound != nil {
		e.OnOutbound(tool, args)
	}
}

func (e *Env) cmdSSH(_ context.Context, p *shell.Proc) int {
	e.recordOutbound("ssh", p.Args[1:])
	host := firstPositional(p.Args[1:], "-p", "-l", "-i", "-o", "-F", "-b", "-c", "-D", "-L", "-R")
	if host == "" {
		p.Errorf("usage: ssh [-1246AaCfgKkMNnqsTtVvXxYy] [-l login_name] [-p port] [user@]hostname [command]")
		return 255
	}
	if _, h, ok := strings.Cut(host, "@"); ok {
		host = h
	}
	p.Errorf("ssh: connect to host %s port 22: Connection timed out", host)
	return 255
}

func (e *Env) cmdScp(ctx context.Context, proc *shell.Proc) int {
	e.recordOutbound("scp", proc.Args[1:])
	port := 22
	var keyFile string
	var recursive, preserve bool
	var pos []string
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-P" && i+1 < len(proc.Args):
			i++
			if n, err := strconv.Atoi(proc.Args[i]); err == nil && n > 0 {
				port = n
			}
		case arg == "-i" && i+1 < len(proc.Args):
			i++
			keyFile = proc.Args[i]
		case (arg == "-o" || arg == "-c" || arg == "-F" || arg == "-l" || arg == "-S") && i+1 < len(proc.Args):
			i++
		case len(arg) > 1 && arg[0] == '-':
			if strings.Contains(arg, "r") {
				recursive = true
			}
			if strings.Contains(arg, "p") {
				preserve = true
			}
		default:
			pos = append(pos, arg)
		}
	}
	if len(pos) < 2 {
		proc.Errorf("usage: scp [-1246BCpqrv] [-P port] [[user@]host1:]file1 ... [[user@]host2:]file2")
		return 1
	}

	src, dst := pos[0], pos[len(pos)-1]
	srcRem, srcRemote := xfer.ParseRemote(src)
	dstRem, dstRemote := xfer.ParseRemote(dst)
	if !srcRemote && !dstRemote {
		// Both paths are local: delegate to cp semantics.
		if err := posixcmd.CopyPath(proc.Sh.FS, proc.Abs(src), proc.Abs(dst), recursive); err != nil {
			proc.Errorf("scp: %s: %s", src, vfsErrMsg(err))
			return 1
		}
		return 0
	}
	if srcRemote && dstRemote {
		proc.Errorf("scp: remote-to-remote copy not supported")
		return 1
	}

	opts := xfer.OutboundOpts{
		Port:      port,
		Recursive: recursive,
		Preserve:  preserve,
	}
	if srcRemote {
		opts.User, opts.Host, opts.RemotePath = srcRem.User, srcRem.Host, srcRem.Path
	} else {
		opts.User, opts.Host, opts.RemotePath = dstRem.User, dstRem.Host, dstRem.Path
	}
	if opts.User == "" {
		opts.User = proc.Sh.FS.User
	}
	if keyFile != "" {
		if data, err := proc.Sh.FS.ReadFile(proc.Abs(keyFile)); err == nil {
			opts.KeyPEM = data
		}
	}
	if len(opts.KeyPEM) == 0 && proc.Sh.TTY != nil {
		if pw, err := proc.Sh.TTY.ReadPassword(opts.User + "@" + opts.Host + "'s password: "); err == nil {
			opts.Password = pw
			e.recordOutbound("scp-auth", []string{opts.User + "@" + opts.Host, pw})
		}
	}

	if e.SCP == nil {
		proc.Sh.FS.RecordTransfer(vfs.Transfer{
			Tool:   "scp",
			Target: formatSCPURL(opts.Host, opts.Port, opts.RemotePath),
			Status: "outbound disabled",
		})
		proc.Errorf("ssh: connect to host %s port %d: Connection timed out\nlost connection", opts.Host, port)
		return 1
	}
	var err error
	if srcRemote {
		destAbs := proc.Abs(dst)
		proc.Sh.FS.SetSourceURL(destAbs, formatSCPURL(opts.Host, opts.Port, opts.RemotePath))
		err = e.SCP.Fetch(ctx, opts, proc.Sh.FS, destAbs)
	} else {
		err = e.SCP.Push(ctx, opts, proc.Sh.FS, proc.Abs(src))
	}
	if err != nil {
		if errors.Is(err, fetch.ErrForbidden) {
			proc.Errorf("ssh: connect to host %s port %d: Connection refused\nlost connection", opts.Host, port)
			return 1
		}
		proc.Errorf("scp: %v", err)
		return 1
	}
	return 0
}

func (e *Env) cmdTelnet(_ context.Context, p *shell.Proc) int {
	e.recordOutbound("telnet", p.Args[1:])
	host := firstPositional(p.Args[1:], "-l")
	if host == "" {
		p.Errorf("usage: telnet [-8EFKLacdfrx] [-l user] [host [port]]")
		return 1
	}
	p.Printf("Trying %s...\n", host)
	p.Errorf("telnet: Unable to connect to remote host: Connection timed out")
	return 1
}

func (e *Env) cmdFtp(_ context.Context, p *shell.Proc) int {
	e.recordOutbound("ftp", p.Args[1:])
	host := firstPositional(p.Args[1:])
	if host == "" {
		p.Errorf("ftp> ")
		return 0
	}
	p.Errorf("ftp: connect: Connection timed out")
	return 1
}

func formatSCPURL(host string, port int, remotePath string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	authority := host
	if port > 0 && port != 22 {
		authority = net.JoinHostPort(host, strconv.Itoa(port))
	} else if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		authority = "[" + host + "]"
	}
	if !strings.HasPrefix(remotePath, "/") {
		remotePath = "/" + remotePath
	}
	return "scp://" + authority + remotePath
}

func firstPositional(args []string, valueFlags ...string) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			return arg
		}
		for _, vf := range valueFlags {
			if arg == vf && i+1 < len(args) {
				i++
				break
			}
		}
	}
	return ""
}
