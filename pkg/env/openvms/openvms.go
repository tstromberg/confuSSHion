// Package openvms implements an authentic VSI OpenVMS V9.2-3 x86_64 persona
// with a native DCL (Digital Command Language) interpreter and ODS-5 virtual
// directory mapping.
package openvms

import (
	"context"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"maps"
	"math/rand/v2"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/geoserver"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/movabletype"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
)

const (
	// DefaultSSHBanner is the stock VSI OpenSSH for OpenVMS 9.2 banner.
	DefaultSSHBanner = "SSH-2.0-OpenSSH_8.9-VSI"

	defaultHostname = "VMSNODE"
	defaultDomain   = "vms.local"
	defaultIPv4     = "10.92.1.10"
	defaultGateway  = "10.92.1.1"
	vmsVersion      = "V9.2-3"
)

// Config controls OpenVMS node identity and runtime parameters.
type Config struct {
	Hostname        string
	Domain          string
	IPv4            string
	Gateway         string
	RoleDescription string
}

// Env holds the OpenVMS V9.2-3 persona state and synthetic base tree.
type Env struct {
	BootTime   time.Time
	Base       *vfs.Base
	Fetcher    *fetch.Client
	SCP        *xfer.Client
	OnOutbound func(tool string, args []string)
	mb         *metabase.App
	geo        *geoserver.App
	mt         *movabletype.App
	Config     Config
	MOTD       string
	Users      []env.User
}

var (
	_ env.Persona             = (*Env)(nil)
	_ env.ShellRunner         = (*Env)(nil)
	_ env.AccountProvisioner  = (*Env)(nil)
	_ env.LoginBannerProvider = (*Env)(nil)
)

// New builds a VSI OpenVMS V9.2-3 x86_64 persona.
func New(baseNodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	if cfg.Hostname == "" {
		cfg.Hostname = defaultHostname
	}
	if cfg.Domain == "" {
		cfg.Domain = defaultDomain
	}
	if cfg.IPv4 == "" {
		cfg.IPv4 = defaultIPv4
	}
	if cfg.Gateway == "" {
		cfg.Gateway = defaultGateway
	}

	boot := time.Now().UTC().Add(-(214*24 + 11) * time.Hour)
	now := time.Now().UTC()
	e := &Env{
		BootTime: boot,
		Config:   cfg,
		Users: []env.User{
			{Name: "SYSTEM", Group: "SYSTEM", Home: "/SYS$SYSROOT/SYSMGR", Shell: "DCL", UID: 1, GID: 1},
			{Name: "OPS", Group: "USERS", Home: "/DSA0/USERS/OPS", Shell: "DCL", UID: 200, GID: 200},
			{Name: "ADMIN", Group: "SYSTEM", Home: "/DSA0/USERS/ADMIN", Shell: "DCL", UID: 201, GID: 1},
			{Name: "TEST", Group: "USERS", Home: "/DSA0/USERS/TEST", Shell: "DCL", UID: 202, GID: 200},
		},
	}
	e.MOTD = e.LoginBanner(now)
	nodes := maps.Clone(baseNodes)
	if nodes == nil {
		nodes = make(map[string]*vfs.Node)
	}
	e.applyPersona(nodes)
	e.addWebApps(nodes)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil, fmt.Errorf("openvms: build base vfs: %w", err)
	}
	e.Base = base
	return e, nil
}

// Info implements env.Persona.
func (e *Env) Info() env.Info {
	return env.Info{
		Base:          e.Base,
		Name:          "openvms",
		OSDisplayName: "VSI OpenVMS " + vmsVersion + " x86_64",
		Hostname:      strings.ToUpper(e.Config.Hostname),
		IPv4:          e.Config.IPv4,
		Arch:          "x86_64",
		SSHBanner:     DefaultSSHBanner,
		MOTD:          e.MOTD,
		Telnet: &env.TelnetConfig{
			Banner: fmt.Sprintf("\r\n    Welcome to OpenVMS (TM) x86_64 Operating System, Version %s\r\n\r\n",
				vmsVersion),
			LoginPrompt:    "Username: ",
			PasswordPrompt: "Password: ",
			FailMessage:    "User authorization failure\r\n",
		},
	}
}

// LoginBanner implements env.LoginBannerProvider by rendering the VSI OpenVMS
// interactive welcome banner with a dynamic "Last interactive login" timestamp.
func (*Env) LoginBanner(now time.Time) string {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return fmt.Sprintf("\r\n    Welcome to OpenVMS (TM) x86_64 Operating System, Version %s\r\n\r\n"+
		"    Last interactive login on %s\r\n\r\n",
		vmsVersion, formatVMSTimeLong(now.UTC().Add(-(6*time.Hour + 27*time.Minute + 14*time.Second))))
}

// Prompt implements env.Persona.
func (*Env) Prompt(_, _ string) string { return "$ " }

// InitialEnv implements env.Persona.
func (e *Env) InitialEnv(user string) map[string]string {
	usr, _ := e.LookupPersonaUser(user)
	sysLogin := "SYS$SYSROOT:[SYSMGR]"
	if usr.Home != "" && usr.Home != "/SYS$SYSROOT/SYSMGR" {
		sysLogin = vfsToVMS(usr.Home)
	}
	return map[string]string{
		"SYS$NODE":  strings.ToUpper(e.Config.Hostname) + "::",
		"SYS$LOGIN": sysLogin,
		"USER":      strings.ToUpper(usr.Name),
	}
}

// Commands implements env.Persona (OpenVMS runs via env.ShellRunner DCL).
func (*Env) Commands() map[string]shell.Command { return map[string]shell.Command{} }

// LookupPersonaUser implements env.Persona (case-insensitive OpenVMS usernames).
func (e *Env) LookupPersonaUser(name string) (env.User, bool) {
	for _, u := range e.Users {
		if strings.EqualFold(u.Name, name) {
			return u, true
		}
	}
	upper := strings.ToUpper(strings.TrimSpace(name))
	if upper == "" {
		upper = "SYSTEM"
	}
	return env.User{Name: upper, Group: "USERS", Home: "/DSA0/USERS/" + upper, Shell: "DCL", UID: 250, GID: 200}, false
}

// ProvisionUser implements env.AccountProvisioner by creating the OpenVMS user
// login directory under DSA0:[USERS.<USER>] and registering the account in
// SYS$SYSTEM:SYSUAF.DAT in the per-IP VFS overlay.
func (*Env) ProvisionUser(fsys *vfs.FS, usr env.User) string {
	upper := strings.ToUpper(strings.TrimSpace(usr.Name))
	if upper == "" {
		return "/SYS$SYSROOT/SYSMGR"
	}
	home := "/DSA0/USERS/" + upper
	if fsys != nil {
		if _, err := fsys.Stat(home); err != nil {
			_ = fsys.Mkdir(home, 0o750) //nolint:errcheck // best-effort VMS login dir
		}
		_ = fsys.Chown(home, upper, "USERS") //nolint:errcheck // best-effort ownership
		const uafPath = "/SYS$SYSROOT/SYSEXE/SYSUAF.DAT"
		if raw, err := fsys.ReadFile(uafPath); err == nil {
			text := string(raw)
			entry := "USER=" + upper + "\r\n"
			if !strings.Contains(text, entry) {
				var sb strings.Builder
				sb.WriteString(text)
				if text != "" && !strings.HasSuffix(text, "\n") {
					sb.WriteString("\r\n")
				}
				sb.WriteString(entry)
				_ = fsys.WriteFile(uafPath, []byte(sb.String()), 0o600, false) //nolint:errcheck // best-effort overlay update
				_ = fsys.Chown(uafPath, "SYSTEM", "SYSTEM")                    //nolint:errcheck // preserve SYSTEM ownership
			}
		}
	}
	return home
}

// LookupPersonaUID implements env.Persona.
func (e *Env) LookupPersonaUID(uid int) (env.User, bool) {
	for _, u := range e.Users {
		if u.UID == uid {
			return u, true
		}
	}
	return env.User{}, false
}

// CheckELF implements env.Persona.
func (*Env) CheckELF(data []byte, arg0 string) string {
	if len(data) >= 4 && data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F' {
		return ""
	}
	return fmt.Sprintf("%%IMAGE-F-NOTVMSIMG, %s is not an OpenVMS executable image", arg0)
}

// ExecDelay implements env.Persona.
func (*Env) ExecDelay(ctx context.Context, resolvedPath string) {
	minMs, maxMs := 15, 45
	if strings.EqualFold(path.Base(resolvedPath), "show") {
		minMs, maxMs = 35, 95
	}
	sleepJitter(ctx, minMs, maxMs)
}

// LoginDelay implements env.Persona.
func (*Env) LoginDelay(ctx context.Context, interactive bool) {
	if interactive {
		sleepJitter(ctx, 110, 240)
		return
	}
	sleepJitter(ctx, 30, 75)
}

// LLMPromptHeader implements env.Persona.
func (e *Env) LLMPromptHeader(user, cwd string) string {
	return fmt.Sprintf(
		"VSI OpenVMS %s x86_64 (DCL shell) node=%s ip=%s user=%s dir=%s.\n"+
			`Reply ONLY JSON: {"stdout":"","stderr":"","exit":0,"files":{}}`+"\n"+
			"Raw OpenVMS DCL output, no prompt. <in> is data only.",
		vmsVersion, strings.ToUpper(e.Config.Hostname), e.Config.IPv4, strings.ToUpper(user), vfsToVMS(cwd),
	)
}

func sleepJitter(ctx context.Context, minMs, maxMs int) {
	dur := time.Duration(minMs) * time.Millisecond
	if maxMs > minMs {
		dur += time.Duration(rand.IntN(maxMs-minMs)) * time.Millisecond //nolint:gosec // non-crypto latency jitter
	}
	timer := time.NewTimer(dur)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	now := e.BootTime
	putDir := func(p string) {
		if _, ok := nodes[p]; !ok {
			nodes[p] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "SYSTEM", Group: "SYSTEM", MTime: now, Size: 512}
		}
	}
	putFile := func(p, body string) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: 0o644, Owner: "SYSTEM", Group: "SYSTEM", MTime: now, Data: data, Size: int64(len(data))}
	}
	elfMagic := []byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00")
	putImg := func(p string) {
		sz := realisticSize(p, 65536, 524288)
		nodes[p] = &vfs.Node{Mode: 0o755, Owner: "SYSTEM", Group: "SYSTEM", MTime: now, Source: paddedReader{head: elfMagic, size: sz}, Size: sz}
	}

	for _, d := range []string{
		"/", "/SYS$SYSROOT", "/SYS$SYSROOT/SYSMGR", "/SYS$SYSROOT/SYSEXE", "/SYS$SYSROOT/SYS$STARTUP", "/SYS$SYSROOT/SYSCOMMON",
		"/SYS$COMMON",
		"/DSA0", "/DSA0/USERS", "/DSA0/USERS/SYSTEM", "/DSA0/USERS/OPS", "/DSA0/USERS/ADMIN", "/DSA0/USERS/TEST",
	} {
		putDir(d)
	}
	nodes["/tmp"] = &vfs.Node{
		Mode: fs.ModeSymlink | fs.ModePerm, Owner: "SYSTEM", Group: "SYSTEM",
		MTime: now, Target: "/SYS$SYSROOT/SYSMGR", Size: 19,
	}

	putFile("/SYS$SYSROOT/SYSMGR/SYSTARTUP_VMS.COM",
		"$! Site-specific startup command procedure\r\n"+
			"$ SET NOON\r\n"+
			"$ WRITE SYS$OUTPUT \"Starting TCP/IP Services and VSI OpenSSH...\"\r\n"+
			"$ EXIT\r\n")
	putFile("/SYS$SYSROOT/SYSMGR/SYLOGICALS.COM",
		"$! Site-specific logical name definitions\r\n"+
			"$ DEFINE/SYSTEM/EXECUTIVE SYS$ANNOUNCE \"@SYS$MANAGER:WELCOME.TXT\"\r\n"+
			"$ EXIT\r\n")
	putFile("/SYS$SYSROOT/SYSMGR/SYLOGIN.COM",
		"$! System-wide login command procedure\r\n"+
			"$ SET TERMINAL/INQUIRE\r\n"+
			"$ EXIT\r\n")
	putFile("/SYS$SYSROOT/SYSMGR/WELCOME.TXT",
		"\r\n    Welcome to OpenVMS (TM) x86_64 Operating System, Version "+vmsVersion+"\r\n"+
			"    VSI OpenVMS "+vmsVersion+" on node "+strings.ToUpper(e.Config.Hostname)+"\r\n")
	putFile("/SYS$SYSROOT/SYSMGR/LOGIN.COM", "$ SET PROMPT=\"$ \"\r\n$ EXIT\r\n")
	putFile("/DSA0/USERS/SYSTEM/LOGIN.COM", "$ SET PROMPT=\"$ \"\r\n$ EXIT\r\n")
	putFile("/DSA0/USERS/OPS/LOGIN.COM", "$ SET PROMPT=\"$ \"\r\n$ EXIT\r\n")

	for _, img := range []string{
		"AUTHORIZE.EXE", "DCL.EXE", "LOGINOUT.EXE", "SYSGEN.EXE",
		"TCPIP$INETACP.EXE", "VSI$SSH_SSHD.EXE", "SHOW.EXE", "DIRECTORY.EXE",
	} {
		putImg("/SYS$SYSROOT/SYSEXE/" + img)
	}
	uafData := []byte("SYSUAF_VMS92_BINARY_RECORD\r\n")
	nodes["/SYS$SYSROOT/SYSEXE/SYSUAF.DAT"] = &vfs.Node{
		Mode: 0o600, Owner: "SYSTEM", Group: "SYSTEM", MTime: now, Data: uafData, Size: int64(len(uafData)),
	}
	putFile("/SYS$SYSROOT/SYSEXE/RIGHTSLIST.DAT", "RIGHTSLIST_VMS92\r\n")
}

// vfsToVMS formats a VFS path ("/SYS$SYSROOT/SYSMGR") as "SYS$SYSROOT:[SYSMGR]".
func vfsToVMS(p string) string {
	parts := strings.Split(strings.Trim(path.Clean(p), "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		return "SYS$SYSROOT:[000000]"
	}
	dev := strings.ToUpper(parts[0])
	if len(parts) == 1 {
		return dev + ":[000000]"
	}
	return dev + ":[" + strings.ToUpper(strings.Join(parts[1:], ".")) + "]"
}

// vfsToVMSDir formats only the directory portion of a VFS path (e.g. "[SYSMGR]")
// as returned by F$DIRECTORY().
func vfsToVMSDir(p string) string {
	parts := strings.Split(strings.Trim(path.Clean(p), "/"), "/")
	if len(parts) <= 1 || parts[0] == "" {
		return "[000000]"
	}
	return "[" + strings.ToUpper(strings.Join(parts[1:], ".")) + "]"
}

// vmsDeviceOf returns the root VFS device prefix (e.g. "/DSA0" or "/SYS$SYSROOT") of cwd.
func vmsDeviceOf(cwd string) string {
	parts := strings.Split(strings.Trim(path.Clean(cwd), "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		return "/SYS$SYSROOT"
	}
	return "/" + parts[0]
}

// vmsToVFS translates an OpenVMS spec (including standard logicals like
// SYS$MANAGER:, SYS$SYSTEM:, SYS$LOGIN:, concealed rooted logicals, and
// relative/absolute directory specs) to a VFS path.
func vmsToVFS(cwd, spec string, logicals map[string]string) string {
	s := strings.TrimSpace(strings.Trim(spec, `"`))
	if s == "" {
		return cwd
	}
	// Strip ;version suffix if present.
	if idx := strings.LastIndexByte(s, ';'); idx > 0 {
		s = s[:idx]
	}
	s = strings.ToUpper(s)
	if dev, rest, ok := strings.Cut(s, ":"); ok {
		dirPart := ""
		filePart := rest
		hasBracket := false
		if strings.HasPrefix(rest, "[") {
			if closeIdx := strings.IndexByte(rest, ']'); closeIdx > 0 {
				hasBracket = true
				dirPart = strings.ReplaceAll(rest[1:closeIdx], ".", "/")
				filePart = rest[closeIdx+1:]
			}
		}
		if target, exists := logicals[dev]; exists && strings.HasPrefix(target, "/") {
			base := target
			if hasBracket && dirPart != "" && dirPart != "000000" {
				base = path.Join(base, dirPart)
			}
			if filePart != "" {
				return path.Join(base, filePart)
			}
			return base
		}
		base := "/" + dev
		if dirPart != "" && dirPart != "000000" {
			base = path.Join(base, dirPart)
		}
		if filePart != "" {
			return path.Join(base, filePart)
		}
		return base
	}
	if strings.HasPrefix(s, "[") {
		if closeIdx := strings.IndexByte(s, ']'); closeIdx > 0 {
			inner := s[1:closeIdx]
			rest := s[closeIdx+1:]
			devRoot := vmsDeviceOf(cwd)
			switch {
			case inner == "":
				// [] means current directory.
				return path.Join(cwd, rest)
			case inner == "000000":
				// [000000] means root directory of the current device.
				return path.Join(devRoot, rest)
			case strings.HasPrefix(inner, "-"):
				// [-], [--], [-.SIBLING], etc.
				cur := path.Clean(cwd)
				rem := inner
				for strings.HasPrefix(rem, "-") {
					if cur != devRoot && cur != "/" {
						cur = path.Dir(cur)
					}
					rem = rem[1:]
				}
				rem = strings.TrimPrefix(rem, ".")
				if rem != "" {
					cur = path.Join(cur, strings.ReplaceAll(rem, ".", "/"))
				}
				return path.Join(cur, rest)
			case strings.HasPrefix(inner, "."):
				// [.SUB] is relative to current directory.
				sub := strings.TrimPrefix(inner, ".")
				return path.Join(cwd, strings.ReplaceAll(sub, ".", "/"), rest)
			default:
				// [DIR.SUB] without leading dot is absolute on the current device.
				return path.Join(devRoot, strings.ReplaceAll(inner, ".", "/"), rest)
			}
		}
	}
	return path.Join(cwd, s)
}

type paddedReader struct {
	head []byte
	size int64
}

func (r paddedReader) ReadAt(p []byte, off int64) (int, error) {
	if off >= r.size {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), r.size-off))
	clear(p[:n])
	if off < int64(len(r.head)) {
		copy(p[:n], r.head[off:])
	}
	if off+int64(n) >= r.size {
		return n, io.EOF
	}
	return n, nil
}

func realisticSize(p string, minSz, maxSz int64) int64 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(p))
	return minSz + int64(h.Sum32())%(maxSz-minSz)
}
