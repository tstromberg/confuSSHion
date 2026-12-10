package zos

import (
	"context"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// operands splits a command's arguments into options and operands.
func operands(args []string) (opts, ops []string) {
	for i, a := range args {
		if a == "--" {
			return opts, append(ops, args[i+1:]...)
		}
		if strings.HasPrefix(a, "-") && a != "-" && len(ops) == 0 {
			opts = append(opts, a)
			continue
		}
		ops = append(ops, a)
	}
	return opts, ops
}

// catCmd returns cat(1) with z/OS's support for MVS data set operands;
// plain files go to files.
func (e *Env) catCmd(files shell.Command) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		_, ops := operands(p.Args[1:])
		if !slices.ContainsFunc(ops, isDSArg) {
			return files(ctx, p)
		}
		return e.catDS(p, ops)
	}
}

func (e *Env) catDS(p *shell.Proc, ops []string) int {
	v := e.view(p.Sh.FS)
	status := 0
	for _, op := range ops {
		if !isDSArg(op) {
			if op == "-" {
				_, _ = io.Copy(p.Stdout, p.Stdin) //nolint:errcheck // pipe errors end the copy
				continue
			}
			data, err := p.Sh.FS.ReadFile(p.Abs(op))
			if err != nil {
				p.Errorf("cat: %s: %s", op, fsMessage(err))
				status = 1
				continue
			}
			_, _ = p.Stdout.Write(data) //nolint:errcheck // pipe errors end the output
			continue
		}
		d, err := parseDS(op, v.user)
		if err != nil {
			p.Errorf("cat: %s: %s", op, cRuntimeMessage(err))
			status = 1
			continue
		}
		body, _, err := v.read(d)
		if err != nil {
			p.Errorf("cat: %s: %s", op, cRuntimeMessage(err))
			status = 1
			continue
		}
		p.Printf("%s", body)
	}
	return status
}

// copyCmd returns cp(1) or mv(1) with MVS data set sources and targets;
// copies between plain files go to files. Copying a file to a partitioned
// data set without a member names the member after the file.
func (e *Env) copyCmd(name string, files shell.Command) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		_, ops := operands(p.Args[1:])
		if !slices.ContainsFunc(ops, isDSArg) {
			return files(ctx, p)
		}
		return e.copyDS(p, name, ops, name == "mv")
	}
}

func (e *Env) copyDS(p *shell.Proc, name string, ops []string, move bool) int {
	if len(ops) < 2 {
		p.Errorf("Usage: %s [-ACFfimMPSUv] [-B|-F|-T|-X] source target\n       %s [-ACFfimMPSUv] source ... directory", name, name)
		return 2
	}
	v := e.view(p.Sh.FS)
	target, srcs := ops[len(ops)-1], ops[:len(ops)-1]
	status := 0
	for _, src := range srcs {
		body, member, err := readOperand(p, v, src)
		if err != nil {
			p.Errorf("%s: %s: %s", name, src, err.Error())
			status = 1
			continue
		}
		if err := writeOperand(p, v, target, member, body); err != nil {
			p.Errorf("%s: %s: %s", name, target, err.Error())
			status = 1
			continue
		}
		if !move {
			continue
		}
		if isDSArg(src) {
			if d, perr := parseDS(src, v.user); perr == nil {
				_ = v.remove(d) //nolint:errcheck // the copy succeeded; a kept source is harmless
			}
		} else if rerr := p.Sh.FS.Remove(p.Abs(src)); rerr != nil {
			p.Errorf("%s: %s: %s", name, src, fsMessage(rerr))
			status = 1
		}
	}
	return status
}

// msgError is an error whose text is a complete z/OS message.
type msgError string

func (m msgError) Error() string { return string(m) }

// readOperand returns the content of a file or data set operand and the
// member name a copy of it would get.
func readOperand(p *shell.Proc, v dsView, op string) (body, member string, err error) {
	if !isDSArg(op) {
		data, rerr := p.Sh.FS.ReadFile(p.Abs(op))
		if rerr != nil {
			return "", "", msgError(fsMessage(rerr))
		}
		base := strings.ToUpper(path.Base(op))
		base, _, _ = strings.Cut(base, ".")
		return string(data), base, nil
	}
	d, perr := parseDS(op, v.user)
	if perr != nil {
		return "", "", msgError(cRuntimeMessage(perr))
	}
	body, _, rerr := v.read(d)
	if rerr != nil {
		return "", "", msgError(cRuntimeMessage(rerr))
	}
	member = d.member
	if member == "" {
		member = d.name[strings.LastIndexByte(d.name, '.')+1:]
	}
	return body, member, nil
}

// writeOperand stores body at a file or data set target.
func writeOperand(p *shell.Proc, v dsView, target, member, body string) error {
	if isDSArg(target) {
		d, err := parseDS(target, v.user)
		if err != nil {
			return msgError(cRuntimeMessage(err))
		}
		if ds := v.lookup(d.name); ds != nil && ds.dsorg == "PO" && d.member == "" {
			if !validQualifier(member) {
				return msgError("EDC5047I An Invalid file name was specified as a function parameter.")
			}
			d.member = member
		}
		if _, err := v.write(d, body); err != nil {
			return msgError(cRuntimeMessage(err))
		}
		return nil
	}
	dst := p.Abs(target)
	if n, err := p.Sh.FS.Stat(dst); err == nil && n.Mode.IsDir() {
		dst = path.Join(dst, member)
	}
	if err := p.Sh.FS.WriteFile(dst, []byte(body), 0o644, false); err != nil {
		return msgError(fsMessage(err))
	}
	return nil
}

// fsMessage maps a file system error to its z/OS C runtime message.
func fsMessage(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "permission"):
		return "EDC5111I Permission denied."
	case strings.Contains(msg, "not exist"):
		return "EDC5129I No such file or directory."
	case strings.Contains(msg, "is a directory"):
		return "EDC5123I Is a directory."
	case strings.Contains(msg, "not a directory"):
		return "EDC5135I Not a directory."
	case strings.Contains(msg, "no space"):
		return "EDC5133I No space left on device."
	default:
		return "EDC5121I Invalid argument."
	}
}
