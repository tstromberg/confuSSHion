package zos

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// The IBM Z Open Automation Utilities (ZOAU), installed for Ansible:
// dls lists data sets, dcat prints them, opercmd issues operator commands,
// jls lists jobs, and jsub submits them.

// dsPattern compiles a ZOAU data set pattern: * matches within one
// qualifier, ** across qualifiers, and a trailing .* everything below.
func dsPattern(pat string) *regexp.Regexp {
	pat = strings.ToUpper(strings.Trim(pat, "'\""))
	if base, ok := strings.CutSuffix(pat, ".*"); ok {
		pat = base + ".**"
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pat); i++ {
		switch {
		case strings.HasPrefix(pat[i:], "**"):
			b.WriteString(".*")
			i++
		case pat[i] == '*':
			b.WriteString("[^.]*")
		default:
			b.WriteString(regexp.QuoteMeta(pat[i : i+1]))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

func (e *Env) cmdDls(_ context.Context, p *shell.Proc) int {
	opts, ops := operands(p.Args[1:])
	long := strings.Contains(strings.Join(opts, ""), "l")
	v := e.view(p.Sh.FS)
	if len(ops) == 0 {
		ops = []string{v.user + ".*"}
	}
	found := false
	for _, op := range ops {
		re := dsPattern(op)
		for _, n := range v.names() {
			if !re.MatchString(n) {
				continue
			}
			found = true
			ds := v.lookup(n)
			if !long {
				p.Printf("%s\n", n)
				continue
			}
			dsorg := ds.dsorg
			if ds.kind == "GDG" {
				dsorg = "GDG"
			}
			p.Printf("%-44s %-4s %-4s %5d %6d %s\n", n, dsorg, orDash(ds.recfm), ds.lrecl, ds.blksize, orDash(ds.vol))
		}
	}
	if !found {
		p.Errorf("BGYSC1103E No datasets match pattern: %s", strings.Join(ops, " "))
		return 1
	}
	return 0
}

func orDash(s string) string {
	if s == "" {
		return "??"
	}
	return s
}

func (e *Env) cmdDcat(_ context.Context, p *shell.Proc) int {
	_, ops := operands(p.Args[1:])
	if len(ops) == 0 {
		p.Errorf("Usage: dcat [-hv] [-j] dataset")
		return 1
	}
	v := e.view(p.Sh.FS)
	status := 0
	for _, op := range ops {
		d, err := parseDS("//'"+strings.Trim(op, "'\"")+"'", "")
		if err == nil {
			var body string
			body, _, err = v.read(d)
			if err == nil {
				p.Printf("%s", body)
				continue
			}
		}
		p.Errorf("BGYSC1001E Failed to open dataset %s: %s", strings.ToUpper(op), cRuntimeMessage(err))
		status = 1
	}
	return status
}

func cmdJls(_ context.Context, p *shell.Proc) int {
	user := strings.ToUpper(p.Sh.FS.User)
	for _, j := range jobs(p) {
		p.Printf("%-8s %-8s %-8s CC 0000\n", j.owner, j.name, j.id)
	}
	if user == "RPATEL" || user == "KMORGAN" || user == "JBROOKS" {
		p.Printf("%-8s %-8s %-8s CC 0000\n", "TWSUSR", "CLMB0410", "JOB04390")
	}
	return 0
}

func (e *Env) cmdJsub(_ context.Context, p *shell.Proc) int {
	_, ops := operands(p.Args[1:])
	if len(ops) == 0 {
		p.Errorf("Usage: jsub [-hv] dataset|file")
		return 1
	}
	v := e.view(p.Sh.FS)
	op := ops[0]
	var body string
	if strings.HasPrefix(op, "/") || strings.HasPrefix(op, ".") {
		data, err := p.Sh.FS.ReadFile(p.Abs(op))
		if err != nil {
			p.Errorf("BGYSC1001E Failed to open %s: %s", op, fsMessage(err))
			return 1
		}
		body = string(data)
	} else {
		d, err := parseDS("//'"+strings.Trim(op, "'\"")+"'", "")
		if err == nil {
			body, _, err = v.read(d)
		}
		if err != nil {
			p.Errorf("BGYSC1001E Failed to open dataset %s: %s", strings.ToUpper(op), cRuntimeMessage(err))
			return 1
		}
	}
	p.Printf("%s\n", e.enqueue(p, body).id)
	return 0
}

// cmdOpercmd issues an MVS operator command through an extended MCS
// console named after the user, which takes OPERCMDS authority.
func (e *Env) cmdOpercmd(_ context.Context, p *shell.Proc) int {
	_, ops := operands(p.Args[1:])
	cmd := strings.ToUpper(strings.TrimSpace(strings.Join(ops, " ")))
	if cmd == "" {
		p.Errorf("Usage: opercmd [-hv] [-t timeout] command")
		return 1
	}
	u := e.racfLookup(p.Sh.FS.User)
	t := &tsoEnv{e: e, p: p, user: u}
	if !t.consoleAuth() {
		p.Errorf("%s", strings.TrimSuffix(ich408(&u, "MVS.MCSOPER."+u.name, "OPERCMDS", "", "MVS.MCSOPER.*", accRead, accNone), "\n"))
		p.Errorf("BGYSC5201E Unable to activate console %s: rc=8", u.name)
		return 8
	}
	now := time.Now()
	stamp := func(off time.Duration) string {
		t := now.Add(off).In(e.TimeZone())
		return fmt.Sprintf("%-8s %d%03d  %s", e.Config.Hostname, t.Year(), t.YearDay(), t.Format("15:04:05.00"))
	}
	pad := strings.Repeat(" ", 43)
	p.Printf("%s %s  ISF031I CONSOLE %s ACTIVATED\n", stamp(0), strings.Repeat(" ", 8), u.name)
	p.Printf("%s %s -%s\n", stamp(0), strings.Repeat(" ", 8), cmd)
	body := e.consoleReply(cmd, now)
	lines := strings.Split(body, "\n")
	p.Printf("%s %s  %s\n", stamp(10*time.Millisecond), strings.Repeat(" ", 8), lines[0])
	for _, l := range lines[1:] {
		p.Printf("%s%s\n", pad, l)
	}
	return 0
}

// consoleReply returns the MVS response to an operator command.
func (e *Env) consoleReply(cmd string, now time.Time) string {
	ny := e.TimeZone()
	local := now.In(ny)
	hms := local.Format("15.04.05")
	seq := 100 + now.Second()*7%800
	norm := strings.Join(strings.Fields(cmd), " ")
	switch {
	case norm == "D T" || norm == "DISPLAY T":
		u := now.UTC()
		return fmt.Sprintf("IEE136I LOCAL: TIME=%s DATE=%d.%03d  UTC: TIME=%s DATE=%d.%03d",
			hms, local.Year(), local.YearDay(), u.Format("15.04.05"), u.Year(), u.YearDay())
	case norm == "D IPLINFO" || norm == "DISPLAY IPLINFO":
		b := e.BootTime.In(ny)
		return fmt.Sprintf("IEE254I  %s IPLINFO DISPLAY %d\n SYSTEM IPLED AT %s ON %s\n RELEASE z/OS 03.01.00    LICENSE = z/OS\n"+
			" USED LOAD01 IN SYS1.IPLPARM ON 0A80\n ARCHLVL = 3   MTLSHARE = N\n IEASYM LIST = 00\n IEASYS LIST = 00 (OP)\n"+
			" IODF DEVICE: ORIGINAL(0A80) CURRENT(0A80)\n IPL DEVICE: ORIGINAL(0A80) CURRENT(0A80) VOLUME(%s)",
			hms, seq, b.Format("15.04.05"), b.Format("01/02/2006"), resVolume)
	case strings.HasPrefix(norm, "D OMVS"):
		return fmt.Sprintf("BPXO042I %s DISPLAY OMVS %d\nOMVS     000F ACTIVE          OMVS=(00)", hms, seq)
	case strings.HasPrefix(norm, "D A") || strings.HasPrefix(norm, "DISPLAY A"):
		var b strings.Builder
		fmt.Fprintf(&b, "IEE114I %s %d.%03d ACTIVITY %d\n JOBS     M/S    TS USERS    SYSAS    INITS   ACTIVE/MAX VTAM     OAS\n"+
			" 00000    00041    00003      00034    00010    00003/00300       00019", hms, local.Year(), local.YearDay(), seq)
		stcs := []string{"LLA", "VLF", "JES2", "TCPIP", "RESOLVER", "SSHD", "IZUANG1", "IZUSVR1", "WEBSRV1", "HODSRV", "ZWESISTC", "ZWESLSTC"}
		for i := 0; i < len(stcs); i += 2 {
			fmt.Fprintf(&b, "\n %-8s %-8s %-8s NSW  S", stcs[i], stcs[i], stcs[i])
			if i+1 < len(stcs) {
				fmt.Fprintf(&b, "  %-8s %-8s %-8s NSW  S", stcs[i+1], stcs[i+1], stcs[i+1])
			}
		}
		return b.String()
	default:
		verb, _, _ := strings.Cut(norm, " ")
		return fmt.Sprintf("IEE305I %s COMMAND INVALID", verb)
	}
}
