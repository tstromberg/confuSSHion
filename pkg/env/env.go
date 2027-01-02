// Package env defines the shared interface for VFS-backed honeypot OS
// personalities (such as Solaris 11.2 SPARC and Debian 13 RISC-V).
package env

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math"
	"strings"
	"sync/atomic"
	"time"
	_ "time/tzdata" // zones resolve the same on every host the honeypot runs on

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
	ShellParentPID int    // Optional daemon PID used by the login shell's procfs view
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
	TTY             string // a session's terminal, such as "ttyp0"; "" means "pts/0"
	UseLegacySunSSH bool
	// PIDAt, if set, returns the last process ID handed out by t, so that
	// sessions and logs of any client share one sequence.
	PIDAt func(t time.Time) int
	// PriorLogins, if set, returns the logins before now that did not come
	// from the client, oldest first. Login banners, last, and logs agree on them.
	PriorLogins func(now time.Time) []LoginRecord
}

// TelnetTerminal is a Telnet client as a persona's own dialog sees it: raw
// reads and writes, line input with or without echo, server-side echo (which
// puts most clients into character-at-a-time mode), and what the client
// reported about its terminal.
type TelnetTerminal interface {
	io.ReadWriter
	ReadLine(maxBytes int, echo bool) (string, error)
	SetServerEcho(enabled bool) error
	TermType() string
	WindowSize() (width, height int)
}

// TelnetSignOn is optionally implemented by personas whose Telnet server signs
// users on with a dialog of its own in place of TelnetConfig's line prompts:
// the IBM i sign-on screen, or the Multics answering service, which also takes
// requests before login. TelnetConfig must still be set, to offer Telnet; its
// Banner is only recorded. check records each attempt, under the account name
// the dialog resolved, and reports whether it is accepted.
type TelnetSignOn interface {
	TelnetSignOn(ctx context.Context, t TelnetTerminal, check func(user, password string) bool) (user, password string, ok bool)
}

// TelnetSession is what a TelnetProgram runs with after sign-on.
type TelnetSession struct {
	FS      *vfs.FS
	Term    TelnetTerminal
	OnStart func(cmd string)                       // a command begins
	OnCmd   func(cmd, output string, exitCode int) // a command ends
	// Shell runs the persona's own shell on Term, recorded like any login
	// shell, until it exits, and returns its exit status.
	Shell func(ctx context.Context) int
	Home  string
}

// TelnetProgram is optionally implemented by personas whose Telnet server runs
// a program of its own after sign-on in place of a login shell, such as the
// IBM i main menu, which can still start a shell (CALL QP2TERM).
type TelnetProgram interface {
	RunTelnet(ctx context.Context, s TelnetSession) int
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
	// CheckELF reports why the system cannot run the executable data at
	// arg0, as its shell words it after the prefix it gives all its errors
	// (-bash: or sh: line 3: …), or "" if the system can run it.
	CheckELF(data []byte, arg0 string) string
	ExecDelay(ctx context.Context, resolvedPath string)
	LoginDelay(ctx context.Context, interactive bool)
	LLMPromptHeader(user, cwd string) string
}

// ExecRequest carries per-session I/O and hooks for non-POSIX ShellRunner exec calls.
type ExecRequest struct {
	FS       *vfs.FS
	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer
	OnStart  func(string)
	OnCmd    func(string, string, int)
	Fallback Fallback
	Home     string
	Cmd      string
}

// Piped marks the connection to an interactive session as not being a
// terminal, as of a client that did not ask for one.
type Piped struct{ io.ReadWriter }

// ContainerConfig describes a simulated container's execution environment.
type ContainerConfig struct {
	Image, Hostname, WorkDir string
	Argv                     []string
	Env                      []string          // NAME=value, beyond the image's own
	Files                    map[string]string // by path, such as a pod's service account
	Stdin                    []byte
	Mounts                   []ContainerMount
	IP                       string       // its address; empty for one the runtime would pick
	Layer                    *vfs.Overlay // what it has written, kept by its runtime; nil for nothing yet
	HostPID, HostNetwork     bool
	Privileged               bool
	Pod                      bool   // whether Kubernetes runs it, rather than Docker
	Exec                     bool   // whether the command joins Argv, rather than being it
	Script                   bool   // whether Stdin is a script for a shell
	MAC                      string // of eth0, or "" to have one made up
}

// ContainerMount maps a path in the persona's VFS into the container's VFS.
type ContainerMount struct {
	Source, Target string
	ReadOnly       bool
}

// ContainerView gives a container its own simulated filesystem and userland.
type ContainerView struct {
	FS       *vfs.FS
	Commands map[string]shell.Command
	Env      map[string]string
	Shell    string // the shell commands run in; SHELL in Env if empty
	BusyBox  string // the version of BusyBox its shell is, if it is
	PID      int    // zero uses the persona's PID allocator
}

// ContainerProvider builds the execution view for supported container images.
// A nil view uses the persona's normal command runner.
type ContainerProvider interface {
	ContainerView(host *vfs.FS, cfg *ContainerConfig) *ContainerView
}

// Fallback runs a program that a ShellRunner knows the system has but does not
// implement itself, so the host can improvise its output (holodeck asks its
// LLM). path is where the program lives, as the session's file system names
// it, whether or not the persona has the file; args[0] is the name it was
// invoked by. It returns the exit status.
// A nil Fallback means there is no host to ask.
type Fallback func(ctx context.Context, path string, args []string, stdin io.Reader, stdout, stderr io.Writer) int

// LoginBannerProvider is optionally implemented by personas to render a
// dynamic interactive SSH login banner (MOTD + Last login timestamp) at session
// start rather than freezing timestamps at process startup.
type LoginBannerProvider interface {
	LoginBanner(now time.Time) string
}

// Login describes an interactive login, for its greeting.
type Login struct {
	FS     *vfs.FS // as the user logging in
	Now    time.Time
	Last   time.Time // the user's previous login
	From   string    // the address that came from
	Telnet bool      // whether login(1) prints the greeting, rather than sshd
}

// SessionBannerProvider is optionally implemented by personas whose greeting
// depends on more than the time. It takes precedence over
// LoginBannerProvider.
type SessionBannerProvider interface {
	SessionBanner(l *Login) string
}

// TimeZoneProvider is optionally implemented by personas whose local system
// timezone is not UTC, so repeated-login banners format Last login timestamps
// in the persona's local time.
type TimeZoneProvider interface {
	TimeZone() *time.Location
}

// BashProvider is optionally implemented by personas that ship GNU bash, to
// name the build so that bash --version, $BASH_VERSION, prompts, and error
// formats match it.
type BashProvider interface {
	Bash() shell.BashInfo
}

// BusyBoxProvider is optionally implemented by personas whose shell is
// BusyBox ash, to name the BusyBox release, whose wording ash follows.
type BusyBoxProvider interface {
	BusyBoxVersion() string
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
	MetaPeer     = "session:peer"    // the client's address, as host:port
	MetaService  = "session:service" // "ssh" or "telnet"
	MetaEntryApp = "entry:web_app"   // active web trap app (e.g. "geoserver", "kestra") for shared-port daemons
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
		fallback Fallback,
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

// ProcUptime returns the content of /proc/uptime for a machine booted at boot
// whose CPUs, all together, sit idle for idle seconds per second of uptime.
// It is a vfs.Node Gen function, so the counters advance between reads.
func ProcUptime(boot time.Time, idle float64) func() []byte {
	return func() []byte {
		up := time.Since(boot).Seconds()
		return fmt.Appendf(nil, "%.2f %.2f\n", up, up*idle)
	}
}

// LoadAverages returns believable 1-, 5-, and 15-minute load averages drifting
// smoothly around base at time now. The perturbation models an underlying
// multi-timescale activity signal passed through first-order exponential
// low-pass filters with time constants 60s, 300s, and 900s (matching how Unix
// kernels compute load averages), sampled on 5-second kernel ticks so
// back-to-back reads of /proc/loadavg, uptime, and w stay consistent while
// drifting organically across connections.
//
// A zero baseline ([3]float64{}) is preserved verbatim for systems such as
// z/OS USS that do not maintain Unix load averages.
func LoadAverages(base [3]float64, boot, now time.Time) [3]float64 {
	if base == ([3]float64{}) {
		return base
	}
	avg := (base[0] + base[1] + base[2]) / 3.0
	amp := 0.06 + avg*0.08

	// Sample on 5-second kernel ticks (Linux LOAD_FREQ = 5*HZ + 1; BSD loadav = 5s),
	// aligned to boot when boot is a plausible timestamp.
	var ticks int64
	if !boot.IsZero() && now.After(boot) && now.Year()-boot.Year() < 200 {
		ticks = int64(now.Sub(boot) / (5 * time.Second))
	} else {
		ticks = now.Unix() / 5
	}
	t := float64(ticks * 5)

	// Derive deterministic per-host wave phases from boot and base so different
	// sensors and personas do not oscillate in lockstep.
	seed := uint64(boot.UnixNano()) ^
		math.Float64bits(base[0])*0x9e3779b97f4a7c15 ^
		math.Float64bits(base[1])*0xbf58476d1ce4e5b9 ^
		math.Float64bits(base[2])*0x94d049bb133111eb

	// Four incommensurate periods (fast daemon/cron ripple through multi-hour
	// drift). Weight w1 is each component's peak contribution to the 1-minute
	// average as a fraction of amp; rawAmp = w1*amp / H(omega, 60) is then
	// evaluated through the exact first-order filter response for tau = 60s,
	// 300s, and 900s so 5m and 15m naturally lag and damp 1m.
	waves := [4]struct {
		period float64
		w1     float64
	}{
		{67, 0.35},
		{313, 0.30},
		{1511, 0.20},
		{10937, 0.15},
	}
	taus := [3]float64{60, 300, 900}

	var delta [3]float64
	for i, w := range waves {
		seed = splitMix64(seed + uint64(i+1)*0x9e3779b97f4a7c15)
		phase := float64(seed>>11) * (2 * math.Pi / (1 << 53))
		omega := 2 * math.Pi / w.period
		rawAmp := w.w1 * amp * math.Hypot(1, omega*taus[0])
		for j, tau := range taus {
			ot := omega * tau
			gain := rawAmp / math.Hypot(1, ot)
			lag := math.Atan(ot)
			delta[j] += gain * math.Sin(omega*t+phase-lag)
		}
	}

	var out [3]float64
	for j := range 3 {
		v := base[j] + delta[j]
		if v < 0.005 {
			out[j] = 0
		} else {
			out[j] = math.Round(v*100) / 100
		}
	}
	return out
}

func splitMix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

// ProcLoadavg returns a vfs.Node Gen function for /proc/loadavg whose 1/5/15m
// load averages drift smoothly via LoadAverages, with small matching task-count
// variation and an advancing last-PID counter across reads.
func ProcLoadavg(base [3]float64, boot time.Time, running, total, lastPID int) func() []byte {
	created := time.Now()
	var reads atomic.Int64
	if running < 1 {
		running = 1
	}
	if total < running {
		total = running
	}
	if lastPID < 2 {
		lastPID = 2
	}
	pidMax := int64(32768)
	if lastPID >= 32768 {
		pidMax = 4194304
	}
	pidFloor := int64(min(lastPID, 300))
	span := pidMax - pidFloor

	return func() []byte {
		now := time.Now()
		l := LoadAverages(base, boot, now)
		avg := (base[0] + base[1] + base[2]) / 3.0
		amp := 0.06 + avg*0.08
		rel := (l[0] - base[0]) / amp

		r := running
		if rel > 0.35 {
			r++
		} else if rel < -0.5 && r > 1 {
			r--
		}
		tot := max(total+int(math.Round(rel*2)), r)

		n := reads.Add(1)
		elapsed := max(int64(now.Sub(created)/time.Second), 0)
		pid := pidFloor + (int64(lastPID)-pidFloor+n*2+elapsed/6)%span
		return fmt.Appendf(nil, "%.2f %.2f %.2f %d/%d %d\n", l[0], l[1], l[2], r, tot, pid)
	}
}

// Zone returns the IANA time zone name from the embedded tz database, or UTC
// if there is no such zone.
func Zone(name string) *time.Location {
	loc, err := time.LoadLocation(name)
	if err != nil {
		return time.UTC
	}
	return loc
}

// LocalZone returns the time zone p's clock is shown in, resolved as libc
// does: $TZ, else the zone /etc/localtime links to. EL6-era systems copy
// the zone file rather than link it, so /etc/sysconfig/clock and Debian's
// /etc/timezone name it then. With none of these it is UTC.
func LocalZone(p *shell.Proc) *time.Location {
	if tz, ok := p.Env["TZ"]; ok {
		return Zone(strings.TrimPrefix(tz, ":"))
	}
	fsys := p.Sh.FS
	if n, err := fsys.Lstat("/etc/localtime"); err == nil && n.Target != "" {
		if _, name, ok := strings.Cut(n.Target, "zoneinfo/"); ok {
			return Zone(name)
		}
	}
	if b, err := fsys.ReadFile("/etc/sysconfig/clock"); err == nil {
		for line := range strings.Lines(string(b)) {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ZONE="); ok {
				return Zone(strings.Trim(v, `"`))
			}
		}
	}
	if b, err := fsys.ReadFile("/etc/timezone"); err == nil {
		return Zone(strings.TrimSpace(string(b)))
	}
	return time.UTC
}

// SystemdSince formats t as systemctl status does after "since": the local
// timestamp, then how long ago it was as format_timestamp_relative words it.
func SystemdSince(t time.Time, zone *time.Location) string {
	return t.In(zone).Format("Mon 2006-01-02 15:04:05 MST") + "; " + systemdAgo(time.Since(t))
}

func systemdAgo(d time.Duration) string {
	const (
		day   = 24 * time.Hour
		week  = 7 * day
		month = 2629800 * time.Second  // 30.44 days
		year  = 31557600 * time.Second // 365.25 days
	)
	unit := func(n int64, one, many string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %s", n, many)
	}
	switch {
	case d >= year:
		return unit(int64(d/year), "year", "years") + " " + unit(int64(d%year/month), "month", "months") + " ago"
	case d >= month:
		return unit(int64(d/month), "month", "months") + " " + unit(int64(d%month/day), "day", "days") + " ago"
	case d >= week:
		return unit(int64(d/week), "week", "weeks") + " " + unit(int64(d%week/day), "day", "days") + " ago"
	case d >= 2*day:
		return fmt.Sprintf("%d days ago", d/day)
	case d >= 25*time.Hour:
		return fmt.Sprintf("1 day %dh ago", (d-day)/time.Hour)
	case d >= 6*time.Hour:
		return fmt.Sprintf("%dh ago", d/time.Hour)
	case d >= time.Hour:
		return fmt.Sprintf("%dh %dmin ago", d/time.Hour, d%time.Hour/time.Minute)
	case d >= 5*time.Minute:
		return fmt.Sprintf("%dmin ago", d/time.Minute)
	case d >= time.Minute:
		return fmt.Sprintf("%dmin %ds ago", d/time.Minute, d%time.Minute/time.Second)
	case d >= time.Second:
		return fmt.Sprintf("%ds ago", d/time.Second)
	default:
		return "now"
	}
}
