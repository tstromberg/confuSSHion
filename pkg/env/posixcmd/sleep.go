package posixcmd

import (
	"context"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

const secondsUsage = "usage: sleep seconds"

// seconds parses a number as strtod(3) does, of seconds or of a unit named by
// a suffix from units.
func seconds(s, units string) (time.Duration, bool) {
	s = strings.TrimLeft(s, " \t\n")
	n, err := strtod(s)
	unit := time.Second
	if err != nil && s != "" && strings.IndexByte(units, s[len(s)-1]) >= 0 {
		unit = map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour}[s[len(s)-1]]
		n, err = strtod(s[:len(s)-1])
	}
	if err != nil || math.IsNaN(n) || n < 0 {
		return 0, false
	}
	if n *= float64(unit); n >= float64(clock.Forever) {
		return clock.Forever, true
	}
	return time.Duration(math.Ceil(n)), true
}

func strtod(s string) (float64, error) {
	if strings.Contains(s, "_") {
		return 0, strconv.ErrSyntax
	}
	if low := strings.ToLower(s); strings.HasPrefix(strings.TrimLeft(low, "+-"), "0x") && !strings.Contains(low, "p") {
		s += "p0"
	}
	n, err := strconv.ParseFloat(s, 64)
	if math.IsInf(n, 1) {
		return n, nil // too large is as good as infinite
	}
	return n, err
}

// sumSeconds adds up the operands args, returning the first bad one.
func sumSeconds(args []string) (total time.Duration, bad string, ok bool) {
	for _, arg := range args {
		d, good := seconds(arg, "smhd")
		if !good {
			return 0, arg, false
		}
		total += min(d, clock.Forever-total)
	}
	return total, "", true
}

// sleep implements sleep(1).
func (w wrapper) sleep(ctx context.Context, p *shell.Proc) int {
	args := p.Args[1:]
	switch w.flavor {
	case cmdFlavorGNU:
		return gnuSleep(ctx, p, args)
	case cmdFlavorBSD:
		return CmdNetBSDSleep(ctx, p)
	case cmdFlavorBusyBox:
		return busyBoxSleep(ctx, p, args)
	default:
	}
	if len(args) == 0 {
		p.Errorf("sleep: missing operand")
		return 1
	}
	d, bad, ok := sumSeconds(args)
	if !ok {
		p.Errorf("sleep: invalid time interval '%s'", bad)
		return 1
	}
	return p.Sleep(ctx, d)
}

func gnuSleep(ctx context.Context, p *shell.Proc, args []string) int {
	var operands []string
	for i, arg := range args {
		if arg == "--" {
			operands = append(operands, args[i+1:]...)
			break
		}
		switch {
		case strings.HasPrefix(arg, "--"):
			return misused(p, "unrecognized option '"+arg+"'", 1)
		case len(arg) > 1 && arg[0] == '-':
			return misused(p, "invalid option -- '"+arg[1:2]+"'", 1)
		default:
			operands = append(operands, arg)
		}
	}
	if len(operands) == 0 {
		return misused(p, "missing operand", 1)
	}
	var total time.Duration
	valid := true
	for _, arg := range operands {
		d, ok := seconds(arg, "smhd")
		if !ok {
			p.Errorf("%s: invalid time interval %s", p.Args[0], quote(p, arg))
			valid = false
		}
		total += min(d, clock.Forever-total)
	}
	if !valid {
		return misused(p, "", 1)
	}
	return p.Sleep(ctx, total)
}

func busyBoxSleep(ctx context.Context, p *shell.Proc, args []string) int {
	if len(args) == 0 {
		p.Errorf("sleep: missing operand")
		return 1
	}
	if len(args[0]) >= 3 && strings.EqualFold(args[0][:3], "inf") {
		return p.Sleep(ctx, clock.Forever)
	}
	var total time.Duration
	for _, arg := range args {
		d, ok := seconds(arg, "smhd")
		if !ok || strings.Trim(strings.TrimRight(arg, "smhd"), "0123456789.") != "" {
			p.Errorf("sleep: invalid number '%s'", arg)
			return 1
		}
		total += min(d, clock.Forever-total)
	}
	return p.Sleep(ctx, total)
}

// bsdOperands returns the operands of a program without options, or the
// letter of one that was given.
func bsdOperands(args []string) (operands []string, letter string) {
	if len(args) > 0 && args[0] == "--" {
		return args[1:], ""
	}
	if len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		return nil, args[0][1:2]
	}
	return args, ""
}

// CmdFreeBSDSleep implements sleep(1) as FreeBSD has it since 14.
func CmdFreeBSDSleep(ctx context.Context, p *shell.Proc) int {
	const usage = "usage: sleep number[unit] [...]\n" +
		"Unit can be 's' (seconds, the default), m (minutes), h (hours), or d (days)."
	args, letter := bsdOperands(p.Args[1:])
	if letter != "" {
		p.Errorf("sleep: illegal option -- %s", letter)
	}
	if len(args) == 0 {
		p.Errorf(usage)
		return 1
	}
	d, bad, ok := sumSeconds(args)
	if !ok {
		p.Errorf("sleep: invalid time interval: %s\n"+usage, bad)
		return 1
	}
	return p.Sleep(ctx, d)
}

// CmdNetBSDSleep implements sleep(1) as NetBSD has it. It knows no units.
func CmdNetBSDSleep(ctx context.Context, p *shell.Proc) int {
	args, letter := bsdOperands(p.Args[1:])
	if letter != "" {
		p.Errorf("sleep: unknown option -- %s", letter)
	}
	if len(args) == 1 {
		if d, ok := seconds(args[0], ""); ok {
			return p.Sleep(ctx, d)
		}
	}
	p.Errorf(secondsUsage)
	return 1
}

// CmdOpenBSDSleep implements sleep(1) as OpenBSD has it, which takes digits
// and a point only.
func CmdOpenBSDSleep(ctx context.Context, p *shell.Proc) int {
	args, letter := bsdOperands(p.Args[1:])
	if letter != "" {
		p.Errorf("sleep: unknown option -- %s", letter)
	}
	if len(args) != 1 {
		p.Errorf(secondsUsage)
		return 1
	}
	whole, fraction, _ := strings.Cut(args[0], ".")
	if strings.Trim(whole+fraction, "0123456789") != "" {
		p.Errorf("sleep: seconds is invalid: %s", args[0])
		return 1
	}
	d, _ := seconds("0"+whole+"."+fraction+"0", "") // digits are valid
	return p.Sleep(ctx, d)
}

// CmdDragonFlySleep implements sleep(1) as DragonFly BSD has it, which reads
// as much of its operand as is a number and sleeps that long.
func CmdDragonFlySleep(ctx context.Context, p *shell.Proc) int {
	args, letter := bsdOperands(p.Args[1:])
	if letter != "" {
		p.Errorf("sleep: illegal option -- %s", letter)
	}
	if len(args) != 1 {
		p.Errorf(secondsUsage)
		return 1
	}
	arg := strings.TrimPrefix(strings.TrimLeft(args[0], " \t\n"), "+")
	n := len(arg) - len(strings.TrimLeft(arg, "0123456789"))
	if rest := arg[n:]; strings.HasPrefix(rest, ".") {
		n += 1 + len(rest[1:]) - len(strings.TrimLeft(rest[1:], "0123456789"))
	}
	d, _ := seconds("0"+arg[:n]+"0"[:min(1, strings.Count(arg[:n], "."))], "") // digits are valid
	return p.Sleep(ctx, d)
}
