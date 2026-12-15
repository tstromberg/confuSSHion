package arcaos

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Size and free space of volume C:, in KB.
const (
	totalKB = 20964824
	freeKB  = 6211584
)

// ifClause splits the argument of IF into whether its condition holds and
// the command it guards. It understands [NOT] EXIST, ERRORLEVEL and ==.
func (s *session) ifClause(text string) (holds bool, command string, ok bool) {
	word, after, _ := strings.Cut(strings.TrimLeft(text, " \t"), " ")
	negate := strings.EqualFold(word, "NOT")
	if negate {
		word, after, _ = strings.Cut(strings.TrimLeft(after, " \t"), " ")
	}
	after = strings.TrimLeft(after, " \t")
	switch {
	case strings.EqualFold(word, "EXIST"):
		file, cmd, _ := strings.Cut(after, " ")
		files, found := s.matches(strings.Trim(file, `"`), io.Discard)
		holds, command = found && len(files) > 0, cmd
	case strings.EqualFold(word, "ERRORLEVEL"):
		level, cmd, _ := strings.Cut(after, " ")
		n, err := strconv.Atoi(level)
		if err != nil {
			return false, "", false
		}
		holds, command = s.last >= n, cmd
	case strings.Contains(word, "=="):
		a, b, _ := strings.Cut(word, "==")
		holds, command = a == b, after
	default:
		return false, "", false
	}
	return holds != negate, strings.TrimLeft(command, " \t"), true
}

func (s *session) cmdIf(ctx context.Context, text string, stdin io.Reader, stdout, stderr io.Writer) int {
	holds, command, ok := s.ifClause(text)
	if !ok {
		wprint(stderr, msgBadSyntax+"\r\n")
		return 1
	}
	if !holds {
		return s.last
	}
	return s.execLine(ctx, command, stdin, stdout, stderr)
}

// gotoTarget returns the label a batch line jumps to, if it is a GOTO or an
// IF guarding one whose condition holds.
func (s *session) gotoTarget(line string) (string, bool) {
	word, after, _ := strings.Cut(strings.TrimPrefix(line, "@"), " ")
	if strings.EqualFold(word, "IF") {
		holds, command, ok := s.ifClause(after)
		if !ok || !holds {
			return "", false
		}
		word, after, _ = strings.Cut(command, " ")
	}
	if !strings.EqualFold(word, "GOTO") {
		return "", false
	}
	return strings.TrimPrefix(strings.TrimSpace(after), ":"), true
}

// input returns the text a filter reads: the named files, or standard input.
func (s *session) input(files []string, stdin io.Reader, stderr io.Writer) ([]byte, bool) {
	if len(files) == 0 {
		data, err := io.ReadAll(io.LimitReader(stdin, vfs.MaxBytes))
		return data, err == nil
	}
	var all bytes.Buffer
	for _, f := range files {
		if s.cmdType([]string{f}, &all, stderr) != 0 {
			return nil, false
		}
	}
	return all.Bytes(), true
}

// cmdFind is FIND.EXE: FIND [/I] [/V] [/C] "string" [file...].
func (s *session) cmdFind(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	has := func(sw string) bool {
		return slices.ContainsFunc(args[1:], func(a string) bool { return strings.EqualFold(a, sw) })
	}
	ops := operands(args[1:])
	// A bot's Unix find lands here, FIND.EXE coming first in PATH.
	unix := slices.ContainsFunc(args[1:], func(a string) bool { return strings.HasPrefix(a, "/") && len(a) > 2 })
	if len(ops) == 0 || unix {
		wprint(stderr, msgBadSyntax+"\r\n")
		return 2
	}
	data, ok := s.input(ops[1:], stdin, stderr)
	if !ok {
		return 2
	}
	want, fold, invert := ops[0], has("/i"), has("/v")
	if fold {
		want = strings.ToUpper(want)
	}
	n := 0
	for line := range strings.Lines(string(data)) {
		line = strings.TrimRight(line, "\r\n")
		hay := line
		if fold {
			hay = strings.ToUpper(hay)
		}
		if strings.Contains(hay, want) != invert {
			n++
			if !has("/c") {
				wprint(stdout, line+"\r\n")
			}
		}
	}
	if has("/c") {
		wprintf(stdout, "%d\r\n", n)
	}
	if n == 0 {
		return 1
	}
	return 0
}

// cmdFilter is MORE.COM, which a remote session pages straight through, or,
// when sorted, SORT.EXE.
func (s *session) cmdFilter(sorted bool, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	data, ok := s.input(operands(args[1:]), stdin, stderr)
	if !ok {
		return 1
	}
	if sorted {
		lines := slices.Collect(strings.Lines(string(data)))
		slices.SortFunc(lines, func(a, b string) int { return strings.Compare(strings.ToUpper(a), strings.ToUpper(b)) })
		data = []byte(strings.Join(lines, ""))
	}
	wprint(stdout, string(data))
	return 0
}

func (s *session) cmdAttrib(args []string, stdout, stderr io.Writer) int {
	ops := operands(args[1:])
	if len(ops) == 0 {
		ops = []string{"*"}
	}
	if strings.HasPrefix(ops[0], "+") || strings.HasPrefix(ops[0], "-") {
		return 0
	}
	files, ok := s.matches(ops[0], stderr)
	if !ok || len(files) == 0 {
		wprint(stderr, msgNotFound+"\r\n")
		return 1
	}
	for _, p := range files {
		if st, err := s.fsys.Stat(p); err == nil && !st.Mode.IsDir() {
			wprintf(stdout, " A         %s\r\n", toOS2(p))
		}
	}
	return 0
}

// cmdChkdsk reports on C: without /F, as CHKDSK does on a mounted JFS
// volume. The wording is unverified.
func cmdChkdsk(stdout io.Writer) int {
	wprintf(stdout, "The type of file system for the disk is JFS.\r\n"+
		"The volume label is ARCAOS.\r\n\r\n"+
		"%12d kilobytes total disk space.\r\n%12d kilobytes are available.\r\n\r\n"+
		"File system is clean.\r\n", totalKB, freeKB)
	return 0
}

// peer returns the address of the session's client and the local service it
// connected to.
func peer(fsys *vfs.FS) (host, port string, service string) {
	service, _ = fsys.Meta(env.MetaService)
	addr, _ := fsys.Meta(env.MetaPeer)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", "", service
	}
	return host, port, service
}

// sockets is NETSTAT -S: the listeners, the host link's connections, an MES
// terminal on telnet, and the caller. The layout is unverified.
func (s *session) sockets(stdout io.Writer) {
	ip := s.env.Config.IPv4
	type sock struct{ kind, foreign, local, host, state string }
	socks := []sock{
		{"STREAM", "0..", "ssh..22", "0.0.0.0", "LISTEN"},
		{"STREAM", "0..", "telnet..23", "0.0.0.0", "LISTEN"},
		{"STREAM", "0..", "ftp..21", "0.0.0.0", "LISTEN"},
		{"DGRAM", "0..", "syslog..514", "0.0.0.0", "UDP"},
		{"STREAM", "0..", "5150", "0.0.0.0", "LISTEN"},
		{"STREAM", "8471", "1034", subnetHost(ip, 5), "ESTABLISHED"},
		{"STREAM", "1061", "telnet..23", subnetHost(ip, 31), "ESTABLISHED"},
		{"STREAM", "2207", "5150", subnetHost(ip, 32), "ESTABLISHED"},
	}
	if host, port, service := peer(s.fsys); host != "" {
		local := "ssh..22"
		if service == "telnet" {
			local = "telnet..23"
		}
		socks = append(socks, sock{"STREAM", port, local, host, "ESTABLISHED"})
	}
	wprintf(stdout, "\r\nAF_INET Addr Family:\r\nTotal Number of sockets %d\r\n\r\n"+
		" SOCK    TYPE       FOREIGN     LOCAL        FOREIGN           STATE\r\n"+
		"                    PORT        PORT         HOST\r\n"+
		" ====  ==========  ==========  ===========  ===============  ===========\r\n", len(socks))
	for i, k := range socks {
		wprintf(stdout, " %4d  %-10s  %-10s  %-11s  %-15s  %s\r\n", i+3, k.kind, k.foreign, k.local, k.host, k.state)
	}
}

// cmdNative runs an OS/2 program from bash, whose terminal ends lines with
// LF.
func (e *Env) cmdNative(ctx context.Context, p *shell.Proc) int {
	s := e.newSession(p.Sh.FS, p.Sh.Dir)
	code, ok := s.native(ctx, p.Path, p.Args, p.Stdin, lfWriter{p.Stdout}, lfWriter{p.Stderr})
	if !ok {
		p.Errorf("bash: %s: cannot execute binary file", p.Args[0])
		return 126
	}
	return code
}

// cmdDf is coreutils df over the one JFS volume.
func cmdDf(_ context.Context, p *shell.Proc) int {
	used := totalKB - freeKB
	pct := (used*100 + totalKB - 1) / totalKB
	if slices.ContainsFunc(p.Args[1:], func(a string) bool { return strings.HasPrefix(a, "-") && strings.Contains(a, "h") }) {
		gb := func(kb int) string { return fmt.Sprintf("%.1fG", float64(kb)/(1<<20)) }
		p.Printf("Filesystem      Size  Used Avail Use%% Mounted on\nC:             %5s %5s %5s %3d%% C:/\n",
			gb(totalKB), gb(used), gb(freeKB), pct)
		return 0
	}
	p.Printf("Filesystem     1K-blocks     Used Available Use%% Mounted on\nC:             %9d %8d %9d %3d%% C:/\n",
		totalKB, used, freeKB, pct)
	return 0
}

func cmdNproc(_ context.Context, p *shell.Proc) int {
	p.Printf("4\n")
	return 0
}

func (e *Env) cmdUptime(_ context.Context, p *shell.Proc) int {
	now := time.Now().UTC()
	up := now.Sub(e.BootTime)
	l := env.LoadAverages([3]float64{0.04, 0.06, 0.02}, e.BootTime, now)
	p.Printf(" %s up %d days, %2d:%02d,  1 user,  load average: %.2f, %.2f, %.2f\n",
		now.Format("15:04:05"), int(up/day), int(up%day/time.Hour), int(up%time.Hour/time.Minute), l[0], l[1], l[2])
	return 0
}

func cmdWho(_ context.Context, p *shell.Proc) int {
	host, _, _ := peer(p.Sh.FS)
	from := ""
	if host != "" {
		from = " (" + host + ")"
	}
	p.Printf("%-8s pts/0        %s%s\n", p.Sh.FS.User, p.Sh.Login.UTC().Format("2006-01-02 15:04"), from)
	return 0
}

// packages are the RPMs installed from the netlabs repositories. Their
// versions are unverified for ArcaOS 5.1.2.
var packages = []string{
	"libc-0.1.14-1.oc00", "libcx-0.7.4-1.oc00", "bash-4.4-1.oc00", "coreutils-8.26-1.oc00",
	"findutils-4.6.0-1.oc00", "grep-3.1-1.oc00", "sed-4.4-1.oc00", "gawk-4.1.4-1.oc00",
	"tar-1.29-1.oc00", "gzip-1.8-1.oc00", "less-530-1.oc00", "openssl-1.1.1w-1.oc00",
	"openssh-8.8p1-1.oc00", "openssh-server-8.8p1-1.oc00", "curl-8.4.0-1.oc00", "wget-1.21.4-1.oc00",
	"rpm-4.13.0-1.oc00", "yum-3.4.3-1.oc00",
}

func cmdRPM(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 || !strings.HasPrefix(p.Args[1], "-q") {
		p.Errorf("error: can't create transaction lock on /@unixroot/var/lib/rpm/.rpm.lock (Permission denied)")
		return 1
	}
	if strings.Contains(p.Args[1], "a") {
		for _, name := range packages {
			p.Printf("%s.pentium4\n", name)
		}
		return 0
	}
	code := 0
	for _, want := range p.Args[2:] {
		i := slices.IndexFunc(packages, func(s string) bool {
			rest, ok := strings.CutPrefix(s, want+"-")
			return ok && rest != "" && rest[0] >= '0' && rest[0] <= '9'
		})
		if i < 0 {
			p.Printf("package %s is not installed\n", want)
			code = 1
			continue
		}
		p.Printf("%s.pentium4\n", packages[i])
	}
	return code
}

// cmdYum lists what is installed; anything needing a repository fails, the
// network being firewalled, and is recorded.
func (e *Env) cmdYum(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) > 2 && p.Args[1] == "list" && p.Args[2] == "installed" {
		p.Printf("Installed Packages\n")
		return cmdRPM(ctx, &shell.Proc{Sh: p.Sh, Stdout: p.Stdout, Stderr: p.Stderr, Args: []string{"rpm", "-qa"}})
	}
	if e.OnOutbound != nil {
		e.OnOutbound("yum", p.Args[1:])
	}
	p.Errorf("Could not retrieve mirrorlist http://rpm.netlabs.org/mirrorlist/release error was\n" +
		"14: curl#7 - \"Failed to connect: Connection timed out\"\n" +
		"Error: Cannot find a valid baseurl for repo: netlabs-rel")
	return 1
}
