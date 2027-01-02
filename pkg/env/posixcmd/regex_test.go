package posixcmd

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// runFilter runs the command of args with in as its input, and returns what
// it prints to either output. It reports a command left to the LLM.
func runFilter(t *testing.T, cmd shell.Command, args []string, in string) (out string, status int, delegated bool) {
	t.Helper()
	name := "/bin/" + args[0]
	fsys := &vfs.FS{Base: mustBase(t, map[string]*vfs.Node{
		"/":  {Mode: fs.ModeDir | 0o755},
		name: {Mode: 0o755, Size: 64},
	}), Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var b strings.Builder
	sh := shell.New(fsys, 1200, "/", map[string]string{"PATH": "/bin"})
	sh.Cmds = map[string]shell.Command{name: cmd}
	sh.Unknown = func(context.Context, *shell.Proc) int {
		delegated = true
		return 0
	}
	sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(in), &b, &b
	line := make([]string, len(args))
	for i, arg := range args {
		line[i] = "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
	}
	status = sh.RunCommand(t.Context(), strings.Join(line, " "))
	return b.String(), status, delegated
}

// TestRegexMatchesRealTools compares grep and sed with what GNU grep 3.12 and
// sed 4.9 and those of FreeBSD 15.1 printed.
func TestRegexMatchesRealTools(t *testing.T) {
	type result struct {
		Out    string `json:"out"`
		Status int    `json:"status"`
	}
	var cases []struct {
		Args []string `json:"args"`
		In   string   `json:"in"`
		GNU  result   `json:"gnu"`
		BSD  result   `json:"bsd"`
	}
	data, err := os.ReadFile("testdata/regex.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	gnu := map[string]shell.Command{"grep": CmdGNUGrep, "egrep": CmdGNUEgrep, "fgrep": CmdGNUFgrep, "sed": CmdGNUSed}
	bsd := map[string]shell.Command{"grep": CmdBSDGrep, "egrep": CmdBSDEgrep, "fgrep": CmdBSDFgrep, "sed": CmdBSDSed}
	// Only the newest GNU greps have warnings, and the BSDs' has no -P.
	warning := regexp.MustCompile("(?m)^grep: warning: .*\n")
	for _, tc := range cases {
		tc.GNU.Out = warning.ReplaceAllString(tc.GNU.Out, "")
		for _, real := range []struct {
			name string
			cmds map[string]shell.Command
			want result
		}{{"GNU", gnu, tc.GNU}, {"BSD", bsd, tc.BSD}} {
			if real.name == "BSD" && strings.Contains(real.want.Out, "invalid option -- P") {
				continue
			}
			t.Run(real.name+" "+strings.Join(tc.Args, " "), func(t *testing.T) {
				out, status, delegated := runFilter(t, real.cmds[tc.Args[0]], tc.Args, tc.In)
				if delegated {
					// Package regexp has no back-references or lookbehind.
					// The rest has nothing to do with regular expressions.
					for _, known := range []string{`)\1`, "(?<=", "(a", "/^a/,/x/p", "/b/=", "s//X/"} {
						if strings.Contains(strings.Join(tc.Args, " "), known) {
							return
						}
					}
					t.Fatal("left to the LLM")
				}
				if out != real.want.Out || status != real.want.Status {
					t.Errorf("got %d %q\nwant %d %q", status, out, real.want.Status, real.want.Out)
				}
			})
		}
	}
}

// TestRegexOtherTools covers the systems and commands that the recorded
// results do not.
func TestRegexOtherTools(t *testing.T) {
	const in = "foo foo\na|b\naa+\n"
	for _, tc := range []struct {
		name   string
		cmd    shell.Command
		args   []string
		want   string
		status int
	}{
		{"SysV", cmdGrep, []string{"grep", `o\|b`}, "", 1},
		{"SysV", cmdGrep, []string{"grep", `a|b`}, "a|b\n", 0},
		{"SysV", cmdEgrep, []string{"egrep", `o|b`}, "foo foo\na|b\n", 0},
		{"SysV", cmdSed, []string{"sed", `s/\(a\)a\+/<\1>/`}, "foo foo\na|b\n<a>\n", 0},
		{"GNU", CmdGNUGrep, []string{"grep", "-ow", "foo"}, "foo\nfoo\n", 0},
		{"GNU", CmdGNUGrep, []string{"grep", "-ow", "fo*"}, "foo\nfoo\n", 0},
		{"GNU", CmdGNUGrep, []string{"grep", "-w", "fo"}, "", 1},
		{"GNU", CmdGNUGrep, []string{"grep", "-wo", ""}, "", 0},
		{"BusyBox", CmdBusyBoxGrep, []string{"grep", `\(a`}, "grep: bad regex '\\(a': Unmatched ( or \\(\n", 2},
		{"BusyBox", CmdBusyBoxSed, []string{"sed", "-n", `s/^a\(.\)b$/\1/p`}, "|\n", 0},
		{"BusyBox", CmdBusyBoxSed, []string{"sed", `s/\(a/b/`}, "sed: bad regex '\\(a': Unmatched ( or \\(\n", 1},
		{"GNU", CmdGNUSed, []string{"sed", "-n", `s/a.*/&&/p;s/o\{2\}/0/2p`}, "foo f0\na|ba|b\naa+aa+\n", 0},
		{"GNU", CmdGNUSed, []string{"sed", "-n", `\,foo,s/ /;/;\,foo,p`}, "foo;foo\n", 0},
		{"expr", cmdExpr, []string{"expr", "foobar", ":", `foo\(.*\)`}, "bar\n", 0},
		{"expr", cmdExpr, []string{"expr", "foobar", ":", "foo(.*)"}, "0\n", 1},
		{"expr", cmdExpr, []string{"expr", "foobar", ":", `\(x\)`}, "\n", 1},
		{"expr", cmdExpr, []string{"expr", "a+b", ":", "a+"}, "2\n", 0},
		{"expr", cmdExpr, []string{"expr", "xfoo", ":", `a\|xf`}, "2\n", 0},
		{"expr", cmdExpr, []string{"expr", "foobar", ":", `f\(o`}, "expr: Unmatched ( or \\(\n", 2},
	} {
		out, status, delegated := runFilter(t, tc.cmd, tc.args, in)
		if out != tc.want || status != tc.status || delegated {
			t.Errorf("%s %q = %d %q (delegated %v), want %d %q", tc.name, tc.args, status, out, delegated, tc.status, tc.want)
		}
	}
}

// FuzzRegex looks for patterns whose translation package regexp refuses.
func FuzzRegex(f *testing.F) {
	for _, pat := range []string{`\(a\|b\)*`, "a{1,2}{2}", "[]a-c[:digit:]]", "*a**", "^*$", "a+?*", "(|a)", `[\n]\`, "é{2}", "\xff"} {
		f.Add(pat)
	}
	f.Fuzz(func(t *testing.T, pat string) {
		for _, syn := range []regexSyntax{{}, {extended: true}, {plain: true}, {bsd: true}, {extended: true, bsd: true}, {sed: true}, {extended: true, sed: true}, {plain: true, bsd: true, sed: true}} {
			expr, fault := syn.translate(pat)
			if fault != regexOK {
				continue
			}
			if _, err := regexp.Compile(expr); err != nil && !tooBig(err) {
				t.Errorf("%+v: %q became %q: %v", syn, pat, expr, err)
			}
		}
	})
}

// tooBig reports an error that a right expression may have.
func tooBig(err error) bool {
	var e *syntax.Error
	return errors.As(err, &e) && (e.Code == syntax.ErrInvalidRepeatSize || e.Code == syntax.ErrLarge || e.Code == syntax.ErrNestingDepth)
}
