package windows11

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

const choiceHelp = "\r\nCHOICE [/C choices] [/N] [/CS] [/T timeout /D choice] [/M text]\r\n\r\n" +
	"Description:\r\n" +
	"    This tool allows users to select one item from a list \r\n" +
	"    of choices and returns the index of the selected choice.\r\n\r\n" +
	"Parameter List:\r\n" +
	"   /C    choices       Specifies the list of choices to be created.\r\n" +
	"                       Default list is \"YN\".\r\n\r\n" +
	"   /N                  Hides the list of choices in the prompt.\r\n" +
	"                       The message before the prompt is displayed\r\n" +
	"                       and the choices are still enabled.\r\n\r\n" +
	"   /CS                 Enables case-sensitive choices to be selected.\r\n" +
	"                       By default, the utility is case-insensitive.\r\n\r\n" +
	"   /T    timeout       The number of seconds to pause before a default \r\n" +
	"                       choice is made. Acceptable values are from 0 to \r\n" +
	"                       9999. If 0 is specified, there will be no pause \r\n" +
	"                       and the default choice is selected.\r\n\r\n" +
	"   /D    choice        Specifies the default choice after nnnn seconds.\r\n" +
	"                       Character must be in the set of choices specified\r\n" +
	"                       by /C option and must also specify nnnn with /T.\r\n\r\n" +
	"   /M    text          Specifies the message to be displayed before \r\n" +
	"                       the prompt. If not specified, the utility \r\n" +
	"                       displays only a prompt.\r\n\r\n" +
	"   /?                  Displays this help message.\r\n\r\n" +
	"   NOTE:\r\n" +
	"   The ERRORLEVEL environment variable is set to the index of the\r\n" +
	"   key that was selected from the set of choices. The first choice\r\n" +
	"   listed returns a value of 1, the second a value of 2, and so on.\r\n" +
	"   If the user presses a key that is not a valid choice, the tool \r\n" +
	"   sounds a warning beep. If tool detects an error condition,\r\n" +
	"   it returns an ERRORLEVEL value of 255. If the user presses \r\n" +
	"   CTRL+BREAK or CTRL+C, the tool returns an ERRORLEVEL value\r\n" +
	"   of 0. When you use ERRORLEVEL parameters in a batch program, list\r\n" +
	"   them in decreasing order.\r\n\r\n" +
	"Examples:\r\n" +
	"   CHOICE /?\r\n" +
	"   CHOICE /C YNC /M \"Press Y for Yes, N for No or C for Cancel.\"\r\n" +
	"   CHOICE /T 10 /C ync /CS /D y \r\n" +
	"   CHOICE /C ab /M \"Select a for option 1 and b for option 2.\"\r\n" +
	"   CHOICE /C ab /N /M \"Select a for option 1 and b for option 2.\"\r\n"

const dosChoiceHelp = "Waits for the user to choose one of a set of choices.\r\n\r\n" +
	"CHOICE [/C[:]choices] [/N] [/S] [/T[:]c,nn] [text]\r\n\r\n" +
	"/C[:]choices Specifies allowable keys. Default is YN\r\n" +
	"/N           Do not display choices and ? at end of prompt string.\r\n" +
	"/S           Treat choice keys as case sensitive.\r\n" +
	"/T[:]c,nn    Default choice to c after nn seconds\r\n" +
	"text         Prompt string to display\r\n\r\n" +
	"ERRORLEVEL is set to offset of key user presses in choices.\r\n"

// statusChoiceError is what choice returns for any error.
const statusChoiceError = 255

// choiceFlags are what choice is to ask.
type choiceFlags struct {
	keys          string
	message       string
	def           string // the key that is taken after the timeout
	timeout       int    // in seconds, or -1 for none
	hidden        bool   // whether the keys are not shown
	caseSensitive bool
}

// index returns which of the keys b is, counted from 1, or 0.
func (f *choiceFlags) index(b byte) int {
	if !f.caseSensitive {
		b = upper(b)
	}
	return strings.IndexByte(f.keys, b) + 1
}

func upper(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - 'a' + 'A'
	}
	return b
}

// choiceArgs parses the arguments of choice.exe. Its errors do without the
// "ERROR: " before them.
func choiceArgs(args []string) (f choiceFlags, err error) {
	invalid := func(format string, a ...any) (choiceFlags, error) {
		return f, fmt.Errorf(format+"\r\nType \"CHOICE /?\" for usage.", a...)
	}
	f = choiceFlags{keys: "YN", timeout: -1}
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		if args[i] == "" || args[i][0] != '/' && args[i][0] != '-' {
			return invalid("Invalid argument/option - '%s'.", args[i])
		}
		name, value, given := strings.Cut(args[i][1:], ":")
		name = strings.ToLower(name)
		takes := slices.Contains([]string{"c", "t", "d", "m"}, name)
		if !takes && (given || name != "n" && name != "cs") {
			return invalid("Invalid argument/option - '%s'.", args[i])
		}
		if seen[name] {
			return invalid("Invalid syntax. '/%s' option is not allowed more than '1' time(s).", name)
		}
		seen[name] = true
		if takes && !given {
			i++
			if i == len(args) {
				return invalid("Invalid syntax. Value expected for '/%s'.", name)
			}
			value = args[i]
		}
		switch name {
		case "c":
			f.keys = value
		case "t":
			f.timeout, err = strconv.Atoi(value)
			if err != nil || f.timeout < 0 || f.timeout > 9999 {
				return invalid("Invalid syntax. Valid range for /T is (0 - 9999).")
			}
		case "d":
			f.def = value
		case "m":
			f.message = value
		case "n":
			f.hidden = true
		default:
			f.caseSensitive = true
		}
	}
	if !f.caseSensitive {
		f.keys, f.def = strings.ToUpper(f.keys), strings.ToUpper(f.def)
	}
	for i := range len(f.keys) {
		b := f.keys[i]
		if b < 128 && (b < '0' || b > '9') && (upper(b) < 'A' || upper(b) > 'Z') {
			return f, errors.New("Invalid choice. Valid choices are 0-9, a-z, A-Z and 128-254 ASCII.") //nolint:revive,staticcheck // the program's words
		}
		if strings.IndexByte(f.keys[:i], b) >= 0 {
			return f, errors.New("Duplicate choices are not allowed. For case-sensitive choice options\r\nspecify /CS.") //nolint:revive,staticcheck // the program's words
		}
	}
	switch {
	case seen["t"] != seen["d"]:
		missing := "/D"
		if seen["d"] {
			missing = "/T"
		}
		return invalid("Invalid syntax. Mandatory option '%s' is missing.", missing)
	case seen["d"] && (len(f.def) != 1 || !strings.Contains(f.keys, f.def)):
		return invalid("Invalid syntax. The default choice must be one of the choices specified with /C.")
	default:
		return f, nil
	}
}

// dosChoiceArgs parses the arguments of choice.com.
func dosChoiceArgs(args []string) (f choiceFlags, err error) {
	f = choiceFlags{keys: "YN", timeout: -1}
	var text []string
	for _, arg := range args {
		if arg == "" || arg[0] != '/' {
			text = append(text, arg)
			continue
		}
		value := ""
		if len(arg) > 2 {
			value = strings.TrimPrefix(arg[2:], ":")
		}
		switch opt := strings.ToLower(arg[:min(2, len(arg))]); {
		case opt == "/c" && value != "":
			f.keys = value
		case opt == "/c":
			return f, errors.New("invalid choice switch syntax.  Expected form: /C[:]choices")
		case opt == "/n":
			f.hidden = true
		case opt == "/s":
			f.caseSensitive = true
		case opt == "/t":
			def, seconds, _ := strings.Cut(value, ",")
			f.timeout, err = strconv.Atoi(seconds)
			if err != nil || f.timeout < 0 || f.timeout > 99 || len(def) != 1 {
				return f, errors.New("Incorrect timeout syntax.  Expected form Tc,nn or T:c,nn") //nolint:staticcheck // the program's words
			}
			f.def = def
		default:
			return f, errors.New("invalid switch on command line.  Expected form:\r\n" +
				"\tCHOICE [/C[:]choices] [/N] [/S] [/T[:]c,nn] [text]")
		}
	}
	f.message = strings.Join(text, " ")
	if !f.caseSensitive {
		f.keys, f.def = strings.ToUpper(f.keys), strings.ToUpper(f.def)
	}
	if !strings.Contains(f.keys, f.def) {
		return f, errors.New("Timeout default not in specified (or default) choices.") //nolint:revive,staticcheck // the program's words
	}
	return f, nil
}

// cmdChoice implements choice, which returns which of some keys is pressed.
func (s *cmdSession) cmdChoice(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	dos := s.env.flavor.isDOS()
	help, parse, prefix, gap := choiceHelp, choiceArgs, "ERROR: ", " "
	if dos {
		help, parse, prefix, gap = dosChoiceHelp, dosChoiceArgs, "CHOICE: ", ""
	}
	if slices.Contains(args, "/?") || !dos && slices.Contains(args, "-?") {
		wprint(stdout, help)
		return 0
	}
	flags, err := parse(args)
	if err != nil {
		wprintf(stderr, "%s%v\r\n", prefix, err)
		return statusChoiceError
	}
	prompt := flags.message
	if !flags.hidden {
		if prompt != "" {
			prompt += gap
		}
		prompt += "[" + strings.Join(strings.Split(flags.keys, ""), ",") + "]?"
	}
	wprint(stdout, prompt)

	patience := clock.Forever
	if flags.timeout >= 0 {
		patience = time.Duration(flags.timeout) * time.Second
	}
	key, got := flags.def, keyNone
	if patience > 0 {
		var b byte
		b, got = s.readKey(ctx, stdin, patience, func(b byte) bool {
			if flags.index(b) > 0 {
				return true
			}
			if s.keys != nil && b != '\n' && b != 0x03 {
				wprint(s.keys, "\a")
			}
			return false
		})
		if got == keyPressed {
			key = flags.keys[flags.index(b)-1 : flags.index(b)]
		}
	}
	switch {
	case got == keyInterrupt:
		return 0
	case got == keyEOF && !dos:
		wprint(stderr, "\r\nERROR: The file is either empty or does not contain the valid choices.\r\n")
		return statusChoiceError
	case got == keyEOF || key == "": // or the client is gone
		wprint(stdout, "\r\n")
		return statusChoiceError
	default:
		wprint(stdout, key+"\r\n")
		return flags.index(key[0])
	}
}

// cmdPause implements the pause builtin.
func (s *cmdSession) cmdPause(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) int {
	dos := s.env.flavor.isDOS()
	switch {
	case slices.Contains(args, "/?") && dos:
		wprint(stdout, "Suspends processing of a batch program and displays the message \"Press any\r\nkey to continue....\"\r\n\r\nPAUSE\r\n")
		return 0
	case slices.Contains(args, "/?"):
		wprint(stdout, "Suspends processing of a batch program and displays the message\r\n    Press any key to continue . . .\r\n")
		return 0
	case dos:
		wprint(stdout, "Press any key to continue . . .")
	default:
		wprint(stdout, "Press any key to continue . . . ")
	}
	_, got := s.readKey(ctx, stdin, clock.Forever, func(byte) bool { return true })
	if got == keyInterrupt {
		return statusControlC
	}
	wprint(stdout, "\r\n")
	return 0
}

// A keyResult is how waiting for a key ended.
type keyResult int

const (
	keyNone      keyResult = iota // in time
	keyPressed                    // a wanted one
	keyInterrupt                  // Ctrl-C
	keyEOF                        // there is no more input
)

// readKey waits for a key that is wanted, on the terminal or from redirected
// input. Others are dropped.
func (s *cmdSession) readKey(ctx context.Context, stdin io.Reader, patience time.Duration, wanted func(byte) bool) (byte, keyResult) {
	if _, ok := stdin.(*shell.TerminalReader); !ok {
		return readRedirectedKey(ctx, stdin, patience, wanted)
	}
	waiting, enough := context.WithCancel(ctx)
	defer enough()
	var key byte
	pressed := false
	waiting, stop := s.watch(waiting, func(b byte) bool {
		// A newline or a zero byte comes along with Enter.
		if pressed || b == 0 || b == '\n' || b == 0x03 {
			return false
		}
		if wanted(b) {
			key, pressed = b, true
			enough()
		}
		return true
	})
	clock.Sleep(waiting, patience)
	switch interrupted := stop(); {
	case interrupted:
		return 0, keyInterrupt
	case pressed:
		return key, keyPressed
	default:
		return 0, keyNone
	}
}

// readRedirectedKey is readKey for a file or a pipe, which may have nothing to
// read for as long as the client does not send or close it.
func readRedirectedKey(ctx context.Context, stdin io.Reader, patience time.Duration, wanted func(byte) bool) (byte, keyResult) {
	type result struct {
		key byte
		got keyResult
	}
	var late atomic.Bool
	done := make(chan result, 1)
	waiting, enough := context.WithCancel(ctx)
	defer enough()
	go func() {
		defer enough()
		var b [1]byte
		for !late.Load() {
			n, err := stdin.Read(b[:])
			if n > 0 && wanted(b[0]) {
				done <- result{b[0], keyPressed}
				return
			}
			if err != nil {
				done <- result{0, keyEOF}
				return
			}
		}
	}()
	if clock.Skips(ctx) { // nobody sends anything any more
		r := <-done
		return r.key, r.got
	}
	clock.Sleep(waiting, patience)
	late.Store(true)
	select {
	case r := <-done:
		return r.key, r.got
	default:
		return 0, keyNone
	}
}
