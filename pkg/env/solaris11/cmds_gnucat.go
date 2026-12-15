package solaris11

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// gnuCatLong maps GNU cat's long options to the short option each means.
var gnuCatLong = []struct {
	name  string
	short byte
}{
	{"show-all", 'A'},
	{"number-nonblank", 'b'},
	{"show-ends", 'E'},
	{"number", 'n'},
	{"squeeze-blank", 's'},
	{"show-tabs", 'T'},
	{"show-nonprinting", 'v'},
	{"help", 'h'},
	{"version", 'V'},
}

const gnuCatHelp = `Usage: cat [OPTION]... [FILE]...
Concatenate FILE(s) to standard output.

With no FILE, or when FILE is -, read standard input.

  -A, --show-all           equivalent to -vET
  -b, --number-nonblank    number nonempty output lines, overrides -n
  -e                       equivalent to -vE
  -E, --show-ends          display $ at end of each line
  -n, --number             number all output lines
  -s, --squeeze-blank      suppress repeated empty output lines
  -t                       equivalent to -vT
  -T, --show-tabs          display TAB characters as ^I
  -u                       (ignored)
  -v, --show-nonprinting   use ^ and M- notation, except for LFD and TAB
      --help     display this help and exit
      --version  output version information and exit

Examples:
  cat f - g  Output f's contents, then standard input, then g's contents.
  cat        Copy standard input to standard output.

`

// CmdGNUCat implements GNU coreutils cat(1), reporting version 9.4.
func CmdGNUCat(ctx context.Context, p *shell.Proc) int { return NewGNUCat("9.4")(ctx, p) }

// NewGNUCat returns GNU coreutils cat(1) that identifies itself as version.
func NewGNUCat(version string) shell.Command {
	return func(_ context.Context, p *shell.Proc) int { return runGNUCat(p, version) }
}

func runGNUCat(p *shell.Proc, version string) int {
	var number, nonBlank, ends, squeeze, tabs, nonPrint bool
	var files []string
	apply := func(c byte) bool {
		switch c {
		case 'A':
			nonPrint, ends, tabs = true, true, true
		case 'b':
			number, nonBlank = true, true
		case 'e':
			nonPrint, ends = true, true
		case 'E':
			ends = true
		case 'n':
			number = true
		case 's':
			squeeze = true
		case 't':
			nonPrint, tabs = true, true
		case 'T':
			tabs = true
		case 'u':
		case 'v':
			nonPrint = true
		default:
			return false
		}
		return true
	}
	usageErr := func() int {
		p.Errorf("Try 'cat --help' for more information.")
		return 1
	}
	endOpts := false
	for _, arg := range p.Args[1:] {
		switch {
		case endOpts || arg == "-" || !strings.HasPrefix(arg, "-"):
			files = append(files, arg)
		case arg == "--":
			endOpts = true
		case strings.HasPrefix(arg, "--"):
			name, _, _ := strings.Cut(arg[2:], "=")
			var match []byte
			exact := false
			for _, l := range gnuCatLong {
				if l.name == name {
					match, exact = []byte{l.short}, true
					break
				}
				if strings.HasPrefix(l.name, name) {
					match = append(match, l.short)
				}
			}
			switch {
			case len(match) == 0:
				p.Errorf("cat: unrecognized option '%s'", arg)
				return usageErr()
			case len(match) > 1 && !exact:
				p.Errorf("cat: option '%s' is ambiguous", arg)
				return usageErr()
			case strings.Contains(arg, "="):
				p.Errorf("cat: option '--%s' doesn't allow an argument", gnuCatName(match[0]))
				return usageErr()
			case match[0] == 'h':
				p.Printf("%s", gnuCatHelp)
				return 0
			case match[0] == 'V':
				year := "2024"
				if strings.HasPrefix(version, "8.") {
					year = "2020"
				}
				p.Printf("cat (GNU coreutils) %s\nCopyright (C) %s Free Software Foundation, Inc.\n"+
					"License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"+
					"This is free software: you are free to change and redistribute it.\n"+
					"There is NO WARRANTY, to the extent permitted by law.\n\n"+
					"Written by Torbjorn Granlund and Richard M. Stallman.\n", version, year)
				return 0
			default:
				apply(match[0])
			}
		default:
			for i := 1; i < len(arg); i++ {
				if !apply(arg[i]) {
					p.Errorf("cat: invalid option -- '%c'", arg[i])
					return usageErr()
				}
			}
		}
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	st := gnuCatState{
		p: p, number: number, nonBlank: nonBlank, ends: ends, squeeze: squeeze,
		tabs: tabs, nonPrint: nonPrint, lineNum: 1, atLineStart: true,
	}
	plain := !number && !ends && !squeeze && !tabs && !nonPrint
	status := 0
	for _, name := range files {
		var data []byte
		var err error
		if name == "-" {
			data, err = io.ReadAll(io.LimitReader(p.Stdin, vfs.MaxBytes))
		} else {
			data, err = p.Sh.FS.ReadFile(p.Abs(name))
		}
		if err != nil {
			p.Errorf("cat: %s: %s", name, vfsErrMsg(err))
			status = 1
			continue
		}
		if plain {
			writeBytes(p.Stdout, data)
			continue
		}
		st.write(data)
	}
	return status
}

func gnuCatName(short byte) string {
	for _, l := range gnuCatLong {
		if l.short == short {
			return l.name
		}
	}
	return ""
}

// gnuCatState carries cat's line state across input files, as GNU cat does.
type gnuCatState struct {
	p       *shell.Proc
	lineNum int

	number, nonBlank, ends, squeeze, tabs, nonPrint bool
	atLineStart                                     bool
	prevBlank                                       bool // the previous output line was empty
}

func (s *gnuCatState) write(data []byte) {
	var out strings.Builder
	for _, c := range data {
		if s.atLineStart {
			blank := c == '\n'
			if blank && s.squeeze && s.prevBlank {
				continue
			}
			s.prevBlank = blank
			if s.number && (!s.nonBlank || !blank) {
				fmt.Fprintf(&out, "%6d\t", s.lineNum)
				s.lineNum++
			}
			s.atLineStart = false
		}
		switch {
		case c == '\n':
			if s.ends {
				out.WriteByte('$')
			}
			out.WriteByte('\n')
			s.atLineStart = true
		case c == '\t':
			if s.tabs {
				out.WriteString("^I")
			} else {
				out.WriteByte('\t')
			}
		case !s.nonPrint:
			out.WriteByte(c)
		case c >= 128:
			out.WriteString("M-")
			c -= 128
			fallthrough
		default:
			switch {
			case c < 32:
				out.WriteByte('^')
				out.WriteByte(c + 64)
			case c == 127:
				out.WriteString("^?")
			default:
				out.WriteByte(c)
			}
		}
	}
	writeBytes(s.p.Stdout, []byte(out.String()))
}
