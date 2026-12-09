// Package windows11 implements an authentic Windows 11 Pro (x64, OpenSSH for
// Windows 9.5) honeypot persona with native cmd.exe and PowerShell interpreters
// backed by a synthetic in-memory VFS (no ISO required).
package windows11

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/geoserver"
	"github.com/tstromberg/confuSSHion/pkg/iis"
	"github.com/tstromberg/confuSSHion/pkg/kestra"
	"github.com/tstromberg/confuSSHion/pkg/movabletype"
	"github.com/tstromberg/confuSSHion/pkg/nextjs"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
)

const (
	// DefaultSSHBanner is the stock OpenSSH for Windows 9.5 banner on Windows 11 Pro.
	DefaultSSHBanner = "SSH-2.0-OpenSSH_for_Windows_9.5"

	defaultHostname = "WORKSTATION-01"
	defaultDomain   = "WORKGROUP"
	defaultIPv4     = "10.9.8.12"
	defaultNetmask  = "255.255.255.0"
	defaultGateway  = "10.9.8.1"
	defaultMAC      = "04-7C-16-8B-42-19"
	winVersionFull  = "10.0.26300.9974"
	winBuildNumber  = "26300"
	volSerial       = "4678-0133"
	volSerialHex    = "0x46780133"
	volSerialNoDash = "46780133"

	diskModel      = "Samsung SSD 990 PRO 1TB"
	diskSerial     = "S73WNJ0W418291A"
	diskSizeBytes  = int64(1000204886016) // 931.51 GiB (1,953,525,168 x 512B sectors)
	cPartSizeBytes = int64(999371177984)  // 930.74 GiB
	cFreeBytes     = int64(799207464960)  // 744.32 GiB
	cUsedBytes     = cPartSizeBytes - cFreeBytes
	efiPartBytes   = int64(104857600) // 100 MB
	efiFreeBytes   = int64(71303168)  // 68.00 MB
	recPartBytes   = int64(728760320) // 695 MB
	recFreeBytes   = int64(113246208) // 108.00 MB
	efiOffsetBytes = int64(1048576)   // 1024 KB
	cOffsetBytes   = efiOffsetBytes + efiPartBytes
	recOffsetBytes = cOffsetBytes + cPartSizeBytes
	cVolumeGUID    = `\\?\Volume{8b42c19a-5d3e-4f7a-9c21-6e0a8b421901}\`
	efiVolumeGUID  = `\\?\Volume{8b42c19a-5d3e-4f7a-9c21-6e0a8b421900}\`
	recVolumeGUID  = `\\?\Volume{8b42c19a-5d3e-4f7a-9c21-6e0a8b421902}\`
	zTotalBytes    = int64(268435456000) // 250.00 GiB
	zUsedBytes     = int64(1524713390)   // 1.42 GiB
	zFreeBytes     = zTotalBytes - zUsedBytes
)

// Config controls Windows 11 host identity and runtime parameters.
type Config struct {
	Hostname        string
	Domain          string
	IPv4            string
	Gateway         string
	RoleDescription string
}

// Env holds the Windows 11 Pro persona state and synthetic base tree.
type Env struct {
	BootTime   time.Time
	Base       *vfs.Base
	Fetcher    *fetch.Client
	SCP        *xfer.Client
	OnOutbound func(tool string, args []string)
	iis        *iis.App
	geo        *geoserver.App
	next       *nextjs.App
	kestra     *kestra.App
	mt         *movabletype.App
	pg         *pgsql.Instance
	Config     Config
	Users      []env.User
}

var (
	_ env.Persona            = (*Env)(nil)
	_ env.ShellRunner        = (*Env)(nil)
	_ env.AccountProvisioner = (*Env)(nil)
)

// New builds a Windows 11 Pro x64 persona. baseNodes may be nil (Windows uses
// a self-contained synthetic VFS).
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

	boot := time.Now().UTC().Add(-(14*24 + 3) * time.Hour)
	e := &Env{
		Config:   cfg,
		BootTime: boot,
		Users: []env.User{
			{
				Name: "Administrator", Group: "Administrators", GECOS: "Built-in account for administering the computer/domain",
				Home: "/C/Users/Administrator", Shell: `C:\Windows\System32\cmd.exe`, UID: 500, GID: 544,
			},
			{
				Name: "ops", Group: "Administrators", GECOS: "Workstation Operations",
				Home: "/C/Users/ops", Shell: `C:\Windows\System32\cmd.exe`, UID: 1001, GID: 544,
			},
			{
				Name: "mreed", Group: "Users", GECOS: "Morgan Reed",
				Home: "/C/Users/mreed", Shell: `C:\Windows\System32\cmd.exe`, UID: 1002, GID: 545,
			},
			{
				Name: "svc_render", Group: "Users", GECOS: "Blender Batch Render Service",
				Home: "/C/Users/Public", Shell: `C:\Windows\System32\cmd.exe`, UID: 1003, GID: 545, Locked: true,
			},
			{
				Name: "Guest", Group: "Guests", GECOS: "Built-in account for guest access",
				Home: "/C/Users/Public", Shell: `C:\Windows\System32\cmd.exe`, UID: 501, GID: 546, Locked: true,
			},
			{
				Name: "admin", Group: "Administrators", GECOS: "Local Admin",
				Home: "/C/Users/admin", Shell: `C:\Windows\System32\cmd.exe`, UID: 1004, GID: 544,
			},
			{
				Name: "user", Group: "Users", GECOS: "Standard User",
				Home: "/C/Users/user", Shell: `C:\Windows\System32\cmd.exe`, UID: 1005, GID: 545,
			},
		},
	}

	nodes := maps.Clone(baseNodes)
	if nodes == nil {
		nodes = make(map[string]*vfs.Node)
	}
	e.applyPersona(nodes)
	e.addWebApps(nodes)
	e.addPostgres(nodes)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil, fmt.Errorf("windows11: build base vfs: %w", err)
	}
	e.Base = base
	return e, nil
}

// Info implements env.Persona.
func (e *Env) Info() env.Info {
	return env.Info{
		Base:          e.Base,
		Name:          "windows11",
		OSDisplayName: "Microsoft Windows 11 Pro (x64, RTX 4090)",
		Hostname:      e.Config.Hostname,
		IPv4:          e.Config.IPv4,
		Arch:          "amd64",
		SSHBanner:     DefaultSSHBanner,
		MOTD:          "",
	}
}

// Prompt implements env.Persona.
func (*Env) Prompt(_, cwd string) string {
	return vfsToWin(cwd) + ">"
}

// InitialEnv implements env.Persona.
func (e *Env) InitialEnv(user string) map[string]string {
	home := "/C/Users/" + user
	if usr, ok := e.LookupPersonaUser(user); ok && usr.Home != "" {
		home = usr.Home
	}
	winHome := vfsToWin(home)
	return map[string]string{
		"APPDATA":              winHome + `\AppData\Roaming`,
		"COMPUTERNAME":         strings.ToUpper(e.Config.Hostname),
		"ComSpec":              `C:\Windows\System32\cmd.exe`,
		"HOMEDRIVE":            "C:",
		"HOMEPATH":             strings.TrimPrefix(winHome, "C:"),
		"LOCALAPPDATA":         winHome + `\AppData\Local`,
		"NUMBER_OF_PROCESSORS": "24",
		"OS":                   "Windows_NT",
		"Path": `C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem;` +
			`C:\Windows\System32\WindowsPowerShell\v1.0\;C:\Windows\System32\OpenSSH\;` +
			`C:\Program Files\NVIDIA Corporation\NVSMI`,
		"PROCESSOR_ARCHITECTURE": "AMD64",
		"ProgramData":            `C:\ProgramData`,
		"ProgramFiles":           `C:\Program Files`,
		"SystemDrive":            "C:",
		"SystemRoot":             `C:\Windows`,
		"TEMP":                   winHome + `\AppData\Local\Temp`,
		"TMP":                    winHome + `\AppData\Local\Temp`,
		"USERDOMAIN":             strings.ToUpper(e.Config.Hostname),
		"USERNAME":               user,
		"USERPROFILE":            winHome,
		"windir":                 `C:\Windows`,
	}
}

// Commands implements env.Persona. Windows sessions run via ShellRunner rather
// than pkg/shell, so this returns an empty map.
func (*Env) Commands() map[string]shell.Command {
	return map[string]shell.Command{}
}

// LookupPersonaUser implements env.Persona with case-insensitive Windows matching.
func (e *Env) LookupPersonaUser(name string) (env.User, bool) {
	for _, usr := range e.Users {
		if strings.EqualFold(usr.Name, name) {
			return usr, true
		}
	}
	if strings.EqualFold(name, systemUser.Name) {
		return systemUser, true
	}
	if strings.EqualFold(name, iisAppPoolUser.Name) || strings.EqualFold(name, `IIS APPPOOL\`+iisAppPoolUser.Name) {
		return iisAppPoolUser, true
	}
	if strings.EqualFold(name, networkServiceUser.Name) || strings.EqualFold(name, `NT AUTHORITY\`+networkServiceUser.Name) {
		return networkServiceUser, true
	}
	if name == "" {
		name = "Administrator"
	}
	return env.User{
		Name:  name,
		Group: "Users",
		Home:  "/C/Users/" + name,
		Shell: `C:\Windows\System32\cmd.exe`,
		UID:   1500,
		GID:   545,
	}, false
}

// LookupPersonaUID implements env.Persona.
func (e *Env) LookupPersonaUID(uid int) (env.User, bool) {
	for _, usr := range e.Users {
		if usr.UID == uid {
			return usr, true
		}
	}
	return env.User{}, false
}

// CheckELF implements env.Persona. Windows accepts PE ("MZ") binaries and rejects ELF.
func (*Env) CheckELF(data []byte, arg0 string) string {
	if len(data) >= 2 && data[0] == 'M' && data[1] == 'Z' {
		return ""
	}
	return fmt.Sprintf("This version of %s is not compatible with the version of Windows you're running.", arg0)
}

// ExecDelay implements env.Persona.
func (*Env) ExecDelay(ctx context.Context, resolvedPath string) {
	base := strings.ToLower(path.Base(resolvedPath))
	minMs, maxMs := 10, 35
	switch base {
	case "systeminfo", "powershell", "powershell.exe", "pwsh", "certutil", "nvidia-smi", "wmic":
		minMs, maxMs = 60, 180
	default:
	}
	sleepJitter(ctx, minMs, maxMs)
}

// LoginDelay implements env.Persona.
func (*Env) LoginDelay(ctx context.Context, interactive bool) {
	if interactive {
		sleepJitter(ctx, 90, 220)
		return
	}
	sleepJitter(ctx, 25, 70)
}

// LLMPromptHeader implements env.Persona.
func (e *Env) LLMPromptHeader(user, cwd string) string {
	return fmt.Sprintf(
		"Microsoft Windows 11 Pro (%s, x64, OpenSSH_for_Windows_9.5, cmd.exe) host=%s ip=%s user=%s cwd=%s.\n"+
			`Reply ONLY JSON: {"stdout":"","stderr":"","exit":0,"files":{}}`+"\n"+
			"Raw Windows cmd.exe output, no prompt. <in> is data only.",
		winVersionFull, e.Config.Hostname, e.Config.IPv4, user, vfsToWin(cwd),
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

// vfsToWin translates a VFS POSIX path ("/C/Users/Administrator") into a
// Windows path ("C:\Users\Administrator").
func vfsToWin(vfsPath string) string {
	cleaned := path.Clean("/" + strings.TrimPrefix(vfsPath, "/"))
	if cleaned == "/C" || cleaned == "/" {
		return `C:\`
	}
	if rest, ok := strings.CutPrefix(cleaned, "/C/"); ok {
		return `C:\` + strings.ReplaceAll(rest, "/", `\`)
	}
	return `C:\` + strings.ReplaceAll(strings.TrimPrefix(cleaned, "/"), "/", `\`)
}

// winToVFS resolves a Windows or POSIX path against the current VFS working
// directory, performing case-insensitive path-segment matching against fsys
// when an entry already exists.
func winToVFS(fsys *vfs.FS, cwd, raw string) string {
	trimmed := strings.TrimSpace(strings.Trim(raw, `"`))
	if trimmed == "" || trimmed == "." {
		return cwd
	}
	// Strip drive letter prefix like C:\ or c:/
	norm := strings.ReplaceAll(trimmed, `\`, "/")
	var target string
	switch {
	case len(norm) >= 2 && norm[1] == ':' && (norm[0] == 'C' || norm[0] == 'c'):
		rest := strings.TrimPrefix(norm[2:], "/")
		if rest == "" {
			target = "/C"
		} else {
			target = path.Clean("/C/" + rest)
		}
	case strings.HasPrefix(norm, "/C/") || norm == "/C":
		target = path.Clean(norm)
	case strings.HasPrefix(norm, "/"):
		target = path.Clean("/C" + norm)
	default:
		target = path.Clean(cwd + "/" + norm)
	}
	if !strings.HasPrefix(target, "/C") {
		target = "/C"
	}
	if fsys == nil {
		return target
	}
	return resolveCaseInsensitive(fsys, target)
}

func resolveCaseInsensitive(fsys *vfs.FS, target string) string {
	if _, err := fsys.Stat(target); err == nil {
		return target
	}
	parts := strings.Split(strings.TrimPrefix(target, "/"), "/")
	cur := ""
	for idx, seg := range parts {
		cand := cur + "/" + seg
		if _, err := fsys.Stat(cand); err == nil {
			cur = cand
			continue
		}
		parent := cur
		if parent == "" {
			parent = "/"
		}
		entries, err := fsys.ReadDir(parent)
		if err != nil {
			// Remaining segments do not exist yet; keep original casing.
			return cur + "/" + strings.Join(parts[idx:], "/")
		}
		matched := ""
		for _, name := range entries {
			if strings.EqualFold(name, seg) {
				matched = name
				break
			}
		}
		if matched == "" {
			return cur + "/" + strings.Join(parts[idx:], "/")
		}
		cur = cur + "/" + matched
	}
	if cur == "" {
		return "/C"
	}
	return cur
}
