package nextjs

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// The Node CLI models a few complete operations. Inputs are matched as data,
// never passed to a JavaScript engine, a host process, or a network client.
const (
	nodeString   = `("(?:[^"\\\x00-\x1f]|\\.)*")`
	nodeFS       = `require\(\s*["'](?:node:)?fs["']\s*\)\.`
	maxNodeBytes = 64 << 10
)

var (
	nodeRead   = regexp.MustCompile(`^` + nodeFS + `readFileSync\(\s*` + nodeString + `\s*,\s*["']utf-?8["']\s*\)$`)
	nodeWrite  = regexp.MustCompile(`^` + nodeFS + `writeFileSync\(\s*` + nodeString + `\s*,\s*` + nodeString + `\s*\)$`)
	nodeLog    = regexp.MustCompile(`^console\.log\((.*)\)$`)
	nodeEnvKey = regexp.MustCompile(`^process\.env\.([A-Za-z_][A-Za-z_0-9]*)$`)
)

// NodeRuntime connects the bounded CLI model to one persona shell. Resolve
// translates shell paths to virtual paths, including drive letters on Windows.
type NodeRuntime struct {
	FS        *vfs.FS
	Resolve   func(string) string
	LookupEnv func(string) (string, bool)
	Stdout    io.Writer
	Stderr    io.Writer
	CWD       string
	FileMode  fs.FileMode
	fallback  func(source string) int
}

// Printf writes to the runtime's stdout, if any.
func (p *NodeRuntime) Printf(format string, args ...any) {
	if p.Stdout != nil {
		_, _ = fmt.Fprintf(p.Stdout, format, args...) //nolint:errcheck // best-effort CLI output
	}
}

// Errorf writes a line to the runtime's stderr, if any.
func (p *NodeRuntime) Errorf(format string, args ...any) {
	if p.Stderr != nil {
		_, _ = fmt.Fprintf(p.Stderr, format+"\n", args...) //nolint:errcheck // best-effort CLI output
	}
}

func (a *App) nodeEval(p *NodeRuntime, src string, printResult bool) int {
	if len(src) > maxNodeBytes {
		p.Errorf("RangeError: script exceeds evaluation limit")
		return 1
	}
	source := src
	src = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(src), ";"))
	if src == "" {
		if printResult {
			p.Printf("undefined\n")
		}
		return 0
	}
	if m := nodeLog.FindStringSubmatch(src); m != nil {
		value, ok, err := a.nodeValue(p, strings.TrimSpace(m[1]))
		if err != nil {
			p.Errorf("%s", err)
			return 1
		}
		if ok {
			p.Printf("%s\n", value)
			if printResult {
				p.Printf("undefined\n")
			}
			return 0
		}
	} else {
		value, ok, err := a.nodeValue(p, src)
		if err != nil {
			p.Errorf("%s", err)
			return 1
		}
		if ok {
			if printResult {
				p.Printf("%s\n", value)
			}
			return 0
		}
	}
	if m := nodeWrite.FindStringSubmatch(src); m != nil && p.FS != nil && p.Resolve != nil {
		name, fileOK := nodeLiteral(m[1])
		value, valueOK := nodeLiteral(m[2])
		if fileOK && valueOK {
			err := p.FS.WriteFile(p.Resolve(name), []byte(value), p.FileMode, false)
			if err != nil {
				p.Errorf("%s", nodeFileError(err, "open", name))
				return 1
			}
			if printResult {
				p.Printf("undefined\n")
			}
			return 0
		}
	}
	if p.fallback != nil {
		return p.fallback(source)
	}
	p.Errorf("Error: unsupported JavaScript operation")
	return 1
}

func (a *App) nodeValue(p *NodeRuntime, src string) (value string, ok bool, err error) {
	switch src {
	case "process.version":
		return a.NodeVersion, true, nil
	case "process.platform":
		return a.platform(), true, nil
	case "process.cwd()":
		if p.CWD != "" {
			return p.CWD, true, nil
		}
		return a.Dir, true, nil
	default:
	}
	if m := nodeEnvKey.FindStringSubmatch(src); m != nil {
		if p.LookupEnv != nil {
			if v, found := p.LookupEnv(m[1]); found {
				return v, true, nil
			}
		}
		return "undefined", true, nil
	}
	if m := nodeRead.FindStringSubmatch(src); m != nil && p.FS != nil && p.Resolve != nil {
		if name, lit := nodeLiteral(m[1]); lit {
			value, err = nodeReadVirtual(p, name)
			return value, true, err
		}
	}
	value, ok = nodeLiteral(src)
	return value, ok, nil
}

func nodeReadVirtual(p *NodeRuntime, name string) (string, error) {
	abs := p.Resolve(name)
	n, err := p.FS.Stat(abs)
	if err != nil {
		return "", nodeFileError(err, "open", name)
	}
	if n.Size > maxNodeBytes {
		return "", errors.New("RangeError: file exceeds read limit")
	}
	data, err := p.FS.ReadFile(abs)
	if err != nil {
		return "", nodeFileError(err, "read", name)
	}
	if len(data) > maxNodeBytes {
		return "", errors.New("RangeError: file exceeds read limit")
	}
	return strings.ToValidUTF8(string(data), "\uFFFD"), nil
}

func nodeLiteral(src string) (string, bool) {
	var value string
	if !strings.HasPrefix(src, `"`) || json.Unmarshal([]byte(src), &value) != nil {
		return "", false
	}
	return value, true
}

func nodeFileError(err error, op, name string) error {
	code := "EIO"
	switch {
	case errors.Is(err, vfs.ErrNotExist):
		code = "ENOENT"
	case errors.Is(err, vfs.ErrPerm):
		code = "EACCES"
	case errors.Is(err, vfs.ErrIsDir):
		code = "EISDIR"
	default:
	}
	return errors.New("Error: " + code + ": " + err.Error() + ", " + op + " " + strconv.Quote(name))
}
