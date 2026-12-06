// Package env defines the shared interface for VFS-backed honeypot OS
// personalities (such as Solaris 11.2 SPARC and Debian 13 RISC-V).
package env

import (
	"bufio"
	"context"
	"io"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// User describes a local account parsed from /etc/passwd.
type User struct {
	Name   string
	Group  string
	GECOS  string
	Home   string
	Shell  string
	UID    int
	GID    int
	Locked bool
}

// TelnetConfig describes incoming Telnet (RFC 854) login presentation for an
// OS persona. A nil Telnet pointer on Info indicates the OS does not support
// incoming Telnet connections.
type TelnetConfig struct {
	Banner         string // Pre-login banner written before the first login prompt
	LoginPrompt    string // e.g. "login: ", "OpenWrt login: ", "Username: "
	PasswordPrompt string // e.g. "Password: ", "%s's Password: " (formatted with user if %s present)
	FailMessage    string // e.g. "Login incorrect\r\n", "User authorization failure\r\n"
	MaxAttempts    int    // Max login attempts per TCP connection (0 defaults to 3)
}

// Info holds immutable identity metadata and base filesystem for an OS persona.
type Info struct {
	Base            *vfs.Base
	Telnet          *TelnetConfig
	Name            string // canonical short name, e.g. "solaris11", "debian-riscv"
	OSDisplayName   string // e.g. "Oracle Solaris 11.2 SPARC"
	Hostname        string
	IPv4            string
	Arch            string // e.g. "sparc", "riscv64"
	SSHBanner       string // e.g. "SSH-2.0-Sun_SSH_2.2"
	MOTD            string
	UseLegacySunSSH bool
}

// SupportsTelnet reports whether this OS persona supports incoming Telnet.
func (i Info) SupportsTelnet() bool {
	return i.Telnet != nil
}

// Persona is a deterministic VFS-backed OS environment served by Holodeck.
type Persona interface {
	Info() Info
	Prompt(user, cwd string) string
	InitialEnv(user string) map[string]string
	Commands() map[string]shell.Command
	LookupPersonaUser(name string) (User, bool)
	LookupPersonaUID(uid int) (User, bool)
	CheckELF(data []byte, arg0 string) string
	ExecDelay(ctx context.Context, resolvedPath string)
	LoginDelay(ctx context.Context, interactive bool)
	LLMPromptHeader(user, cwd string) string
}

// ExecRequest carries per-session I/O and hooks for non-POSIX ShellRunner exec calls.
type ExecRequest struct {
	FS      *vfs.FS
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	OnStart func(string)
	OnCmd   func(string, string, int)
	Home    string
	Cmd     string
}

// LoginBannerProvider is optionally implemented by personas to render a
// dynamic interactive SSH login banner (MOTD + Last login timestamp) at session
// start rather than freezing timestamps at process startup.
type LoginBannerProvider interface {
	LoginBanner(now time.Time) string
}

// TimeZoneProvider is optionally implemented by personas whose local system
// timezone is not UTC, so repeated-login banners format Last login timestamps
// in the persona's local time.
type TimeZoneProvider interface {
	TimeZone() *time.Location
}

// AccountProvisioner is optionally implemented by personas with non-POSIX user
// databases (such as Windows 11, OpenVMS, Plan 9, and Haiku) to dynamically
// register an authenticated unknown SSH user in the per-IP VFS overlay and
// return their home directory.
type AccountProvisioner interface {
	ProvisionUser(fsys *vfs.FS, usr User) (home string)
}

// Metadata keys holodeck records on a session's filesystem, so that a
// ShellRunner's process and socket listings can show the caller's own
// connection.
const (
	MetaPeer    = "session:peer"    // the client's address, as host:port
	MetaService = "session:service" // "ssh" or "telnet"
)

// InputEchoer is optionally implemented by a ShellRunner that echoes and
// edits the input it reads, so that Telnet keeps echo on the server.
type InputEchoer interface {
	EchoesInput()
}

// ShellRunner is optionally implemented by non-POSIX personas (such as Windows
// OpenSSH cmd.exe / PowerShell) that supply their own shell interpreter instead
// of using pkg/shell's POSIX Bourne shell.
type ShellRunner interface {
	RunExec(ctx context.Context, req ExecRequest) int
	RunInteractive(
		ctx context.Context, fsys *vfs.FS, home string,
		rw io.ReadWriter,
		onStart func(string), onCmd func(string, string, int),
	) int
}

const maxInteractiveLineBytes = 64 << 10

// LineReader reads interactive command lines terminated by CR (\r), LF (\n),
// or CRLF (\r\n) so raw SSH PTY clients (which send \r for Enter) do not stall
// or merge multiple commands into one line.
type LineReader struct {
	r      *bufio.Reader
	skipLF bool
}

// NewLineReader wraps r in a CR/LF-aware line reader.
func NewLineReader(r io.Reader) *LineReader {
	return &LineReader{r: bufio.NewReader(r)}
}

// ReadLine returns the next line without its trailing CR/LF terminator.
func (l *LineReader) ReadLine() (string, error) {
	var buf []byte
	for {
		b, err := l.r.ReadByte()
		if err != nil {
			return string(buf), err
		}
		if l.skipLF {
			l.skipLF = false
			if b == '\n' {
				continue
			}
		}
		switch b {
		case '\r':
			l.skipLF = true
			return string(buf), nil
		case '\n':
			return string(buf), nil
		case 0x04: // Ctrl-D (EOF on empty line)
			if len(buf) == 0 {
				return "", io.EOF
			}
		case 0x03: // Ctrl-C cancels current input line
			buf = buf[:0]
		case 0x08, 0x7f: // BS / DEL
			if len(buf) > 0 {
				buf = buf[:len(buf)-1]
			}
		default:
			if len(buf) < maxInteractiveLineBytes {
				buf = append(buf, b)
			}
		}
	}
}
