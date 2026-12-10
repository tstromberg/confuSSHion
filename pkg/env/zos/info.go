package zos

import (
	"bytes"
	"context"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Small z/OS UNIX utilities: whoami, sysvar, locale, getconf, logger,
// ipcs, extattr, crontab, and the z/OS options of ls.

// cmdWhoami prints the effective user name.
func cmdWhoami(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", strings.ToUpper(p.Sh.FS.User))
	return 0
}

// cmdSysvar displays the value of a system symbol, static or dynamic.
func (e *Env) cmdSysvar(_ context.Context, p *shell.Proc) int {
	var name string
	args := p.Args[1:]
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-s" || a == "-p":
			i++
		case strings.HasPrefix(a, "-"):
		default:
			name = strings.ToUpper(strings.TrimSuffix(strings.TrimPrefix(a, "&"), "."))
		}
	}
	if name == "" {
		p.Errorf("Usage: sysvar [-s sysname] [-p plexname] [-C] symbol")
		return 2
	}
	now := time.Now()
	local := now.In(e.TimeZone())
	vals := map[string]string{
		"YYMMDD": now.UTC().Format("060102"), "HHMMSS": now.UTC().Format("150405"),
		"LYYMMDD": local.Format("060102"), "LHHMMSS": local.Format("150405"),
	}
	for _, s := range e.symbols() {
		vals[s[0]] = s[1]
	}
	v, ok := vals[name]
	if !ok {
		p.Errorf("sysvar: &%s. is not a defined system symbol", name)
		return 1
	}
	p.Printf("%s\n", v)
	return 0
}

// cmdLocale reports the locale categories, which LANG sets to C here.
func cmdLocale(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-a") {
		p.Printf("C\nPOSIX\nEn_US.IBM-1047\nEn_US.ISO8859-1\nEn_US.UTF-8\nDe_DE.IBM-1141\nJa_JP.IBM-939\n")
		return 0
	}
	lang := p.Env["LANG"]
	if lang == "" {
		lang = "C"
	}
	p.Printf("LANG=%s\n", lang)
	for _, c := range []string{"LC_CTYPE", "LC_COLLATE", "LC_TIME", "LC_NUMERIC", "LC_MONETARY", "LC_MESSAGES"} {
		p.Printf("%s=%q\n", c, lang)
	}
	p.Printf("LC_ALL=\n")
	return 0
}

// getconfValues are the system variables getconf reports, from BPXPRM00
// and the 31-bit shell.
var getconfValues = map[string]string{
	"ARG_MAX": "1048576", "CHILD_MAX": "256", "CLK_TCK": "100", "LINE_MAX": "2048", "LONG_BIT": "32",
	"NAME_MAX": "255", "OPEN_MAX": "65535", "PAGESIZE": "4096", "PAGE_SIZE": "4096", "PATH_MAX": "1023",
	"PATH": "/bin", "_POSIX_VERSION": "199506", "_XOPEN_VERSION": "4",
}

func cmdGetconf(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("Usage: getconf system_var\n       getconf path_var pathname")
		return 2
	}
	name := p.Args[1]
	v, ok := getconfValues[name]
	if !ok {
		p.Errorf("getconf: %s: EDC5121I Invalid argument.", name)
		return 1
	}
	p.Printf("%s\n", v)
	return 0
}

// cmdLogger sends a message to syslogd, which keeps it out of reach.
func cmdLogger(context.Context, *shell.Proc) int { return 0 }

// cmdIpcs reports the interprocess communication facilities in use: the
// shared memory and semaphores of z/OSMF and Zowe.
func (e *Env) cmdIpcs(_ context.Context, p *shell.Proc) int {
	p.Printf("IPC status as of %s\n", e.localTime(time.Now(), "Mon Jan _2 15:04:05 MST 2006"))
	const head = "T         ID     KEY        MODE       OWNER    GROUP\n"
	p.Printf("Message Queues:\n%s", head)
	p.Printf("Shared Memory:\n%s", head)
	p.Printf("m      65536 0x4a1c0005 --rw-------    IZUSVR IZUADMIN\n")
	p.Printf("m     131073 0x00000000 --rw-rw----  ZWESVUSR ZWEADMIN\n")
	p.Printf("Semaphores:\n%s", head)
	p.Printf("s      65538 0x4a1c0006 --ra-------    IZUSVR IZUADMIN\n")
	p.Printf("s     131075 0x6e0a1f22 --ra-ra-ra-  OMVSKERN OMVSGRP\n")
	return 0
}

// extAttrs returns a file's extended attributes as ls -E shows them: APF
// authorized, program controlled, shared address space, shared library.
// The shared address space attribute is on by default.
func extAttrs(p string, n vfs.Node) string {
	if !n.Mode.IsRegular() {
		return "    "
	}
	switch path.Base(p) {
	case "su", "sshd", "otelnetd", "inetd", "cron", "zfsadm", "mount", "tso":
		return "-ps-"
	}
	return "--s-"
}

// cmdExtattr displays, or for a superuser sets, extended attributes.
func cmdExtattr(_ context.Context, p *shell.Proc) int {
	set := false
	var files []string
	for _, a := range p.Args[1:] {
		if (strings.HasPrefix(a, "+") || strings.HasPrefix(a, "-")) && len(a) > 1 {
			set = true
			continue
		}
		files = append(files, a)
	}
	if len(files) == 0 {
		p.Errorf("Usage: extattr [+alps] [-alps] [-Fformat] file ...")
		return 2
	}
	status := 0
	for _, f := range files {
		n, err := p.Sh.FS.Stat(p.Abs(f))
		switch {
		case err != nil:
			p.Errorf("extattr: %s: EDC5129I No such file or directory.", f)
			status = 1
		case set && !p.Sh.FS.Superuser():
			p.Errorf("extattr: %s: EDC5139I Operation not permitted.", f)
			status = 1
		case set:
		default:
			a := extAttrs(p.Abs(f), n)
			yn := func(c byte) string {
				if strings.IndexByte(a, c) >= 0 {
					return "YES"
				}
				return "NO"
			}
			p.Printf("%s\n APF authorized = %s\n Program controlled = %s\n Shared address space = %s\n Shared library = %s\n",
				f, yn('a'), yn('p'), yn('s'), yn('l'))
		}
	}
	return status
}

// cronSpool is where cron keeps each user's crontab.
const cronSpool = "/var/spool/cron/crontabs"

// cmdCrontab is the z/OS UNIX crontab(1), which runs with superuser
// authority to reach the spool directory that only cron may read.
func cmdCrontab(_ context.Context, p *shell.Proc) int {
	user := strings.ToUpper(p.Sh.FS.User)
	priv := *p.Sh.FS
	priv.User = "OMVSKERN"
	file := cronSpool + "/" + user
	arg := "-"
	if len(p.Args) > 1 {
		arg = p.Args[1]
	} else if p.Sh.TTY != nil && p.Stdin == p.Sh.Stdin {
		p.Errorf("crontab: usage: crontab [file | -e | -l | -r]")
		return 1
	}
	switch arg {
	case "-l":
		data, err := priv.ReadFile(file)
		if err != nil {
			p.Errorf("no crontab for %s", user)
			return 1
		}
		_, _ = p.Stdout.Write(data) //nolint:errcheck // pipe errors end the listing
	case "-r":
		if err := priv.Remove(file); err != nil {
			p.Errorf("no crontab for %s", user)
			return 1
		}
	case "-e":
		p.Errorf("crontab: cannot invoke editor on non-interactive terminal")
		return 1
	default:
		var data []byte
		var err error
		if arg == "-" {
			data, err = io.ReadAll(io.LimitReader(p.Stdin, 1<<20))
		} else {
			data, err = p.Sh.FS.ReadFile(p.Abs(arg))
		}
		if err != nil {
			p.Errorf("crontab: can't open %s: EDC5129I No such file or directory.", arg)
			return 1
		}
		if err := priv.WriteFile(file, data, 0o600, false); err != nil {
			p.Errorf("crontab: %s: EDC5111I Permission denied.", file)
			return 1
		}
		_ = priv.Chown(file, user, p.Sh.FS.Group) //nolint:errcheck // the spool file stays usable either way
	}
	return 0
}

// lsOptions are the options of the z/OS UNIX ls.
const lsOptions = "ACEFHLMRSTWabcdfgiklmnopqrstux1"

var lsLong = regexp.MustCompile(`^([-dlcbps][-rwxsStT]{9})(\s.*?\s(?:\d\d:\d\d|\d{4}) )(.*)$`)

// cmdLs is the z/OS UNIX ls: ls with -E (extended attributes) and -T
// (file tags), exit status 1 for a file that is not found, and no long
// options.
func cmdLs(ctx context.Context, proc *shell.Proc) int {
	var tags, ext, long bool
	args := []string{proc.Args[0]}
	var operands []string
	for i, a := range proc.Args[1:] {
		switch {
		case a == "--":
			operands = append(operands, proc.Args[i+2:]...)
		case strings.HasPrefix(a, "-") && len(a) > 1:
			var keep strings.Builder
			for _, c := range a[1:] {
				if !strings.ContainsRune(lsOptions, c) {
					proc.Errorf("ls: Unknown option -%c\nUsage: ls [-%s] [file ...]", c, lsOptions)
					return 2
				}
				switch c {
				case 'E':
					ext = true
				case 'T':
					tags = true
				case 'M', 'W':
				default:
					long = long || strings.ContainsRune("lngo", c)
					keep.WriteRune(c)
				}
			}
			if keep.Len() > 0 {
				args = append(args, "-"+keep.String())
			}
			continue
		default:
			operands = append(operands, a)
			continue
		}
		break
	}
	ext = ext && long
	if tags && !long {
		args = append(args, "-1")
	}
	args = append(args, "--")
	args = append(args, operands...)
	orig := proc.Args
	proc.Args = args
	defer func() { proc.Args = orig }()
	if !tags && !ext {
		if code := debianriscv.CmdLs(ctx, proc); code != 0 {
			return 1
		}
		return 0
	}

	out := proc.Stdout
	var buf bytes.Buffer
	proc.Stdout = &buf
	code := debianriscv.CmdLs(ctx, proc)
	proc.Stdout = out
	base := "."
	if len(operands) == 1 {
		if n, err := proc.Sh.FS.Stat(proc.Abs(operands[0])); err == nil && n.Mode.IsDir() {
			base = operands[0]
		}
	}
	for line := range strings.Lines(buf.String()) {
		line = strings.TrimSuffix(line, "\n")
		name := line
		m := lsLong.FindStringSubmatch(line)
		switch {
		case line == "" || strings.HasPrefix(line, "total "):
			proc.Printf("%s\n", line)
			continue
		case m == nil && strings.HasSuffix(line, ":"):
			base = strings.TrimSuffix(line, ":")
			proc.Printf("%s\n", line)
			continue
		case m != nil:
			name, _, _ = strings.Cut(m[3], " -> ")
		default: // a name alone, as ls -1 prints it
		}
		full := name
		if !path.IsAbs(name) {
			full = path.Join(proc.Abs(base), name)
		}
		n, err := proc.Sh.FS.Lstat(full)
		if err != nil && base != "." {
			full = proc.Abs(name)
			n, err = proc.Sh.FS.Lstat(full)
		}
		if ext && m != nil {
			attrs := "    "
			if err == nil {
				attrs = extAttrs(full, n)
			}
			line = m[1] + "  " + attrs + m[2] + m[3]
		}
		if tags {
			tag := "- untagged    T=off"
			if err == nil {
				tag = fileTag(n)
			}
			line = tag + " " + line
		}
		proc.Printf("%s\n", line)
	}
	if code != 0 {
		return 1
	}
	return 0
}

// fileTag is a file's tag as chtag -p and ls -T show it: text written on
// this system is tagged ISO8859-1; programs and directories are untagged.
func fileTag(n vfs.Node) string {
	if n.Data != nil && n.Mode.IsRegular() {
		return "t ISO8859-1   T=on "
	}
	return "- untagged    T=off"
}

// curlVersion is what zopen's curl reports for -V.
const curlVersion = "curl 8.7.1 (s390x-ibm-zos) libcurl/8.7.1 OpenSSL/3.2.1 zlib/1.3.1\n" +
	"Release-Date: 2024-03-27\n" +
	"Protocols: dict file ftp ftps gopher gophers http https imap imaps ipfs ipns mqtt pop3 pop3s rtsp smtp smtps telnet tftp\n" +
	"Features: alt-svc AsynchDNS HSTS HTTPS-proxy IPv6 Largefile libz NTLM SSL threadsafe TLS-SRP UnixSockets\n"

// withCurlVersion answers curl -V and --version, then hands every other
// invocation to curl.
func withCurlVersion(curl shell.Command) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		if slices.Contains(p.Args[1:], "-V") || slices.Contains(p.Args[1:], "--version") {
			p.Printf("%s", curlVersion)
			return 0
		}
		return curl(ctx, p)
	}
}
