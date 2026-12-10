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

func (e *Env) cmdJls(_ context.Context, p *shell.Proc) int {
	u := e.racfLookup(mvsUser(p.Sh.FS))
	for _, j := range jobs(p) {
		p.Printf("%-8s %-8s %-8s CC 0000\n", j.owner, j.name, j.id)
	}
	if u.group == "SYSPROG" || u.group == "OPER" || u.group == "CLMDEV" {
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
	u := e.racfLookup(mvsUser(p.Sh.FS))
	t := &tsoEnv{e: e, p: p, user: u}
	if !t.consoleAuth() {
		p.Errorf("%s", strings.TrimSuffix(ich408(&u, "MVS.MCSOPER."+u.name, "OPERCMDS", "", "MVS.MCSOPER.*", accRead, accNone), "\n"))
		p.Errorf("BGYSC5201E Unable to activate console %s: rc=8", u.name)
		return 8
	}
	now := time.Now()
	// SDSF's console log columns: system name, Julian date, time, then the
	// message text, whose continuation lines start one column further left.
	stamp := func(off time.Duration) string {
		t := now.Add(off).In(e.TimeZone())
		return fmt.Sprintf("%-8s   %d%03d  %s", e.Config.Hostname, t.Year(), t.YearDay(), t.Format("15:04:05.00"))
	}
	p.Printf("%s             ISF031I CONSOLE %s ACTIVATED\n", stamp(0), u.name)
	p.Printf("%s            -%s\n", stamp(0), cmd)
	seq := int(e.replyID.Add(1)+300) % 1000
	lines := strings.Split(e.consoleReply(p, cmd, now, seq), "\n")
	p.Printf("%s             %s\n", stamp(10*time.Millisecond), lines[0])
	for _, l := range lines[1:] {
		p.Printf("%s%s\n", strings.Repeat(" ", 42), l)
	}
	return 0
}
