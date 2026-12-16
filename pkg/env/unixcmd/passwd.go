package unixcmd

import (
	"bufio"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// Input says where a system's passwd(1) reads passwords from. Bots often
// pipe them in (`printf 'pw\npw\n' | passwd`), and whether that works
// depends entirely on this.
type Input int

const (
	// PAMConv is Linux-PAM's misc_conv: standard input, one line per
	// prompt, prompts on stderr. Only a terminal on stdin gets a newline
	// after the answer, and end of input aborts the change.
	PAMConv Input = iota
	// DevTTY is getpass(3) and readpassphrase(3): the controlling terminal
	// whenever there is one, even if stdin is a pipe, and otherwise stdin
	// with prompts on stderr. End of input reads as an empty password.
	DevTTY
	// DevTTYNewline is 4.4BSD getpass(3) (Rhapsody Libc-1/gen.subproj/getpass.c):
	// like DevTTY, and write(fileno(outfp), "\n", 1) runs unconditionally after
	// each read even when falling back to stdin/stderr without a terminal.
	DevTTYNewline
	// DevTTYStdout is OpenPAM's openpam_ttyconv on the BSDs: DevTTY, except
	// that with no terminal the prompts go to stdout.
	DevTTYStdout
	// TTYOnly reads only the controlling terminal and fails without one
	// (Solaris getpassphrase, Haiku).
	TTYOnly
	// StdinTTY needs stdin itself to be the terminal (Apple's OpenPAM).
	StdinTTY
	// BusyBoxStdin is libbb's bb_ask_noecho_stdin: always stdin, prompts on
	// stdout, a newline after every answer, and end of input fails.
	BusyBoxStdin
)

// PassReader asks for passwords the way one system's passwd(1) does.
type PassReader struct {
	p    *shell.Proc
	in   *bufio.Reader
	mode Input
}

// NewPassReader returns a reader for p's terminal and standard input.
func NewPassReader(p *shell.Proc, mode Input) *PassReader {
	r := &PassReader{p: p, mode: mode}
	if p.Stdin != nil {
		r.in = bufio.NewReader(io.LimitReader(p.Stdin, 4<<10))
	}
	return r
}

// Read prompts for one password. It reports false when the read fails: end
// of input where that aborts, or no usable terminal.
func (r *PassReader) Read(prompt string) (string, bool) {
	tty := r.p.Sh.TTY
	stdinIsTTY := tty != nil && r.p.Stdin == r.p.Sh.Stdin
	devTTY := r.mode == DevTTY || r.mode == DevTTYNewline || r.mode == DevTTYStdout || r.mode == TTYOnly
	if stdinIsTTY || (tty != nil && devTTY) {
		s, err := tty.ReadPassword(prompt)
		if err != nil {
			// Ctrl-D: getpass returns what it has, PAM and libbb give up.
			return "", devTTY
		}
		return s, true
	}
	if r.mode == TTYOnly || r.mode == StdinTTY {
		return "", false
	}
	out := r.p.Stderr
	if r.mode == DevTTYStdout || r.mode == BusyBoxStdin {
		out = r.p.Stdout
	}
	io.WriteString(out, prompt) //nolint:errcheck,gosec // a lost prompt changes nothing
	var line string
	var err error
	if r.in != nil {
		line, err = r.in.ReadString('\n')
	} else {
		err = io.EOF
	}
	if r.mode == BusyBoxStdin || r.mode == DevTTYNewline {
		io.WriteString(out, "\n") //nolint:errcheck,gosec // as above
	}
	if err != nil && line == "" {
		return "", r.mode != PAMConv && r.mode != BusyBoxStdin
	}
	return strings.TrimRight(line, "\r\n"), true
}

// passwdTarget returns the account named on the command line, or the
// caller's own, from the arguments left after options.
func passwdTarget(p *shell.Proc, operands []string) string {
	if len(operands) > 0 {
		return operands[0]
	}
	if p.Sh.FS.User == "" {
		return "root"
	}
	return p.Sh.FS.User
}

// accountExists reports whether the passwd database knows name. The
// caller's own account always exists, as getpwuid(getuid()) finds it.
func accountExists(p *shell.Proc, name string) bool {
	if name == p.Sh.FS.User {
		return true
	}
	_, ok := shell.ResolveIDFromFS(p.Sh.FS, name)
	return ok
}

// IsCurrentPassword reports whether pw would pass as user's current
// password: it must match the one on record, or, with none on record (a
// key login), merely be non-empty.
func IsCurrentPassword(p *shell.Proc, user, pw string) bool {
	if match, known := p.Sh.FS.CheckPassword(user, pw); known {
		return match
	}
	return pw != ""
}

// isRoot reports whether the caller is the superuser.
func isRoot(p *shell.Proc) bool {
	if info, ok := shell.ResolveIDFromFS(p.Sh.FS, p.Sh.FS.User); ok {
		return info.UID == 0
	}
	return p.Sh.FS.Superuser() || p.Sh.FS.User == ""
}

// splitOperands separates leading "-x" options from operands, honoring "--".
func splitOperands(args []string) (opts, operands []string) {
	for i, a := range args {
		if a == "--" {
			return opts, args[i+1:]
		}
		if len(a) < 2 || a[0] != '-' {
			return opts, args[i:]
		}
		opts = append(opts, a)
	}
	return opts, nil
}

// Quality reports why a password manager would reject pw for user, or ""
// if it would accept it.
type Quality func(pw, user string) string

// PWQuality is pam_pwquality with libpwquality's defaults (minlen 8,
// usercheck, cracklib dictionary check), as RHEL 9 and Fedora ship it.
func PWQuality(pw, user string) string {
	lower := strings.ToLower(pw)
	switch {
	case pw == "":
		return "No password supplied"
	case utf8.RuneCountInString(pw) < 8:
		return "The password is shorter than 8 characters"
	case palindrome(lower):
		return "The password is a palindrome"
	case containsUser(lower, user):
		return "The password contains the user name in some form"
	}
	if msg := cracklib(pw, user); msg != "" {
		return "The password fails the dictionary check - " + msg
	}
	return ""
}

// PAMCracklib is RHEL 6's pam_cracklib (cracklib 2.8, then minlen=9 with
// one credit per character class).
func PAMCracklib(pw, user string) string {
	if msg := cracklib(pw, user); msg != "" {
		return msg
	}
	if palindrome(strings.ToLower(pw)) {
		return "is a palindrome"
	}
	size := 9
	for _, class := range []func(rune) bool{isDigit, isUpper, isLower, isOther} {
		if strings.ContainsFunc(pw, class) {
			size--
		}
	}
	if utf8.RuneCountInString(pw) < size {
		return "is too simple"
	}
	return ""
}

func isDigit(r rune) bool { return r >= '0' && r <= '9' }
func isUpper(r rune) bool { return r >= 'A' && r <= 'Z' }
func isLower(r rune) bool { return r >= 'a' && r <= 'z' }
func isOther(r rune) bool { return !isDigit(r) && !isUpper(r) && !isLower(r) }

func palindrome(s string) bool {
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		if s[i] != s[j] {
			return false
		}
	}
	return true
}

func reverse(s string) string {
	b := []byte(s)
	slices.Reverse(b)
	return string(b)
}

func containsUser(lowerPW, user string) bool {
	u := strings.ToLower(user)
	return len(u) >= 3 && (strings.Contains(lowerPW, u) || strings.Contains(lowerPW, reverse(u)))
}

// commonWords stands in for cracklib's dictionary: the words bots and
// people build passwords from most. cracklib's real list is far larger,
// so this misses many words it would catch.
var commonWords = []string{
	"admin", "administrator", "apple", "baseball", "changeme", "computer", "default", "dragon",
	"football", "guest", "hello", "iloveyou", "internet", "letmein", "linux", "login", "master",
	"monkey", "oracle", "passw", "passwd", "password", "princess", "qwerty", "qwertyuiop", "root",
	"secret", "server", "shadow", "sunshine", "superman", "support", "system", "test", "toor",
	"trustno", "ubuntu", "user", "welcome",
}

// cracklib approximates FascistCheck: its length, variety and step checks
// are exact; the dictionary lookup strips digits and symbols from the ends
// and undoes common character substitutions before matching commonWords.
func cracklib(pw, user string) string {
	n := len(pw)
	switch {
	case n < 4:
		return "it is WAY too short"
	case n < 6:
		return "it is too short"
	}
	distinct := map[rune]bool{}
	for _, r := range pw {
		distinct[r] = true
	}
	if len(distinct) < 5 {
		return "it does not contain enough DIFFERENT characters"
	}
	if strings.TrimSpace(pw) == "" {
		return "it is all whitespace"
	}
	steps := 0
	for i := 0; i+1 < n; i++ {
		if d := int(pw[i+1]) - int(pw[i]); d == 1 || d == -1 {
			steps++
		}
	}
	if steps > 4 {
		return "it is too simplistic/systematic"
	}
	lower := strings.ToLower(pw)
	if u := strings.ToLower(user); u != "" && (lower == u || lower == reverse(u)) {
		return "it is based on your username"
	}
	word := strings.Map(func(r rune) rune {
		switch r {
		case '0':
			return 'o'
		case '1', '!':
			return 'i'
		case '3':
			return 'e'
		case '4', '@':
			return 'a'
		case '5', '$':
			return 's'
		case '7':
			return 't'
		}
		return r
	}, strings.TrimFunc(lower, func(r rune) bool { return !isLower(r) }))
	switch {
	case slices.Contains(commonWords, word):
		return "it is based on a dictionary word"
	case slices.Contains(commonWords, reverse(word)):
		return "it is based on a (reversed) dictionary word"
	}
	return ""
}
