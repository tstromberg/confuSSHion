package linuxcmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// HostIdentity holds distro-accurate metadata rendered by systemd's hostnamectl(1).
type HostIdentity struct {
	Hostname        string
	OSPrettyName    string
	Kernel          string
	Arch            string
	Chassis         string
	Vendor          string
	Model           string
	HardwareSKU     string
	HardwareVersion string
	FirmwareVersion string
	FirmwareDate    string
	FirmwareAge     string
}

// NewHostnamectlCmd returns a systemd hostnamectl(1) handler tailored to id.
func NewHostnamectlCmd(id HostIdentity) shell.Command {
	h := sha256.Sum256([]byte(id.Hostname + ":" + id.OSPrettyName))
	h2 := sha256.Sum256(h[:])
	machineID := hex.EncodeToString(h[:16])
	bootID := hex.EncodeToString(h2[:16])
	return func(_ context.Context, p *shell.Proc) int {
		for _, arg := range p.Args[1:] {
			switch arg {
			case "hostname", "--static", "--transient", "--pretty":
				p.Printf("%s\n", id.Hostname)
				return 0
			}
		}
		p.Printf(" Static hostname: %s\n", id.Hostname)
		if id.Chassis != "" {
			p.Printf("       Icon name: computer-%s\n", id.Chassis)
			p.Printf("         Chassis: %s\n", id.Chassis)
		}
		p.Printf("      Machine ID: %s\n", machineID)
		p.Printf("         Boot ID: %s\n", bootID)
		p.Printf("Operating System: %s\n", id.OSPrettyName)
		p.Printf("          Kernel: Linux %s\n", id.Kernel)
		p.Printf("    Architecture: %s\n", id.Arch)
		if id.Vendor != "" {
			p.Printf(" Hardware Vendor: %s\n", id.Vendor)
		}
		if id.Model != "" {
			p.Printf("  Hardware Model: %s\n", id.Model)
		}
		if id.HardwareSKU != "" {
			p.Printf("    Hardware SKU: %s\n", id.HardwareSKU)
		}
		if id.HardwareVersion != "" {
			p.Printf("Hardware Version: %s\n", id.HardwareVersion)
		}
		if id.FirmwareVersion != "" {
			p.Printf("Firmware Version: %s\n", id.FirmwareVersion)
		}
		if id.FirmwareDate != "" {
			p.Printf("   Firmware Date: %s\n", id.FirmwareDate)
		}
		if id.FirmwareAge != "" {
			p.Printf("    Firmware Age: %s\n", id.FirmwareAge)
		}
		return 0
	}
}

// CmdTimedatectl renders authentic systemd timedatectl(1) output using the
// shell's local timezone.
func CmdTimedatectl(ctx context.Context, p *shell.Proc) int {
	return NewTimedatectlCmd(nil)(ctx, p)
}

// NewTimedatectlCmd returns a timedatectl(1) command pinned to zone (or the
// shell's local timezone when zone is nil).
func NewTimedatectlCmd(zone *time.Location) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		loc := zone
		if loc == nil {
			loc = env.LocalZone(p)
		}
		now := time.Now().In(loc)
		name := loc.String()
		if name == "UTC" {
			name = "Etc/UTC"
		}
		p.Printf("               Local time: %s\n", now.Format("Mon 2006-01-02 15:04:05 MST"))
		p.Printf("           Universal time: %s\n", now.UTC().Format("Mon 2006-01-02 15:04:05 UTC"))
		p.Printf("                 RTC time: %s\n", now.UTC().Format("Mon 2006-01-02 15:04:05"))
		p.Printf("                Time zone: %s (%s)\n", name, now.Format("MST, -0700"))
		p.Printf("System clock synchronized: yes\n")
		p.Printf("              NTP service: active\n")
		p.Printf("          RTC in local TZ: no\n")
		return 0
	}
}

// CmdLoginctl renders authentic systemd loginctl(1) output.
func CmdLoginctl(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	if user == "" {
		user = "root"
	}
	uid := 0
	if user != "root" {
		uid = 1000
	}
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		switch arg {
		case "list-users":
			p.Printf(" UID USER   LINGER STATE\n%4d %-6s no     active\n\n1 users listed.\n", uid, user)
			return 0
		case "enable-linger", "disable-linger":
			if user != "root" {
				p.Errorf("Could not enable linger: Interactive authentication required.")
				return 1
			}
			return 0
		case "show-user":
			p.Printf("UID=%d\nGID=%d\nName=%s\nState=active\nLinger=no\n", uid, uid, user)
			return 0
		default:
		}
		break
	}
	p.Printf("SESSION  UID USER   SEAT TTY   STATE  IDLE SINCE\n")
	p.Printf("      1 %4d %-6s -    pts/0 active no   -\n\n1 sessions listed.\n", uid, user)
	return 0
}

// NewJournalctlCmd reads the persona's syslog/messages file and filters by -u / -n.
func NewJournalctlCmd(logPath string) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		unit := ""
		limit := 0
		for i := 1; i < len(p.Args); i++ {
			arg := p.Args[i]
			switch {
			case (arg == "-u" || arg == "--unit") && i+1 < len(p.Args):
				i++
				unit = strings.TrimSuffix(p.Args[i], ".service")
			case strings.HasPrefix(arg, "--unit="):
				unit = strings.TrimSuffix(arg[len("--unit="):], ".service")
			case (arg == "-n" || arg == "--lines") && i+1 < len(p.Args):
				i++
				if n, err := strconv.Atoi(p.Args[i]); err == nil {
					limit = n
				}
			case strings.HasPrefix(arg, "-n") && len(arg) > 2:
				if n, err := strconv.Atoi(arg[2:]); err == nil {
					limit = n
				}
			default:
			}
		}
		data, err := p.Sh.FS.ReadFile(logPath)
		if err != nil {
			p.Printf("-- No entries --\n")
			return 0
		}
		var lines []string
		for raw := range strings.Lines(string(data)) {
			line := strings.TrimSuffix(raw, "\n")
			if unit != "" && !strings.Contains(strings.ToLower(line), strings.ToLower(unit)) {
				continue
			}
			lines = append(lines, line)
		}
		if len(lines) == 0 && unit != "" {
			lines = virtualProcJournalLines(p, unit)
		}
		if len(lines) == 0 {
			p.Printf("-- No entries --\n")
			return 0
		}
		if limit > 0 && len(lines) > limit {
			lines = lines[len(lines)-limit:]
		}
		for _, l := range lines {
			p.Printf("%s\n", l)
		}
		return 0
	}
}

func virtualProcJournalLines(p *shell.Proc, unit string) []string {
	wantUnit := normalizeSystemdUnit(unit)
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		if !strings.EqualFold(vp.Unit, wantUnit) && !strings.EqualFold(vp.Cmd, unit) {
			continue
		}
		host := p.Env["HOSTNAME"]
		if host == "" {
			host = "localhost"
		}
		desc, _ := p.Sh.FS.Meta("systemctl:desc:" + wantUnit)
		if desc == "" {
			desc = vp.Cmd
		}
		ts := time.Now().UTC()
		if vp.Started > 0 {
			ts = time.Unix(vp.Started, 0).UTC()
		}
		stamp := ts.UTC().Format("Jan _2 15:04:05")
		return []string{
			fmt.Sprintf("%s %s systemd[1]: Started %s - %s.", stamp, host, wantUnit, desc),
			fmt.Sprintf("%s %s %s[%d]: service initialized", stamp, host, vp.Cmd, vp.PID),
		}
	}
	return nil
}

// NewPython3Cmd handles python3 --version/-V and simple `python3 -c 'print(...)'`
// probes with the distro's exact Python 3 version string.
func NewPython3Cmd(version string) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		if slices.Contains(p.Args[1:], "--version") || slices.Contains(p.Args[1:], "-V") {
			p.Printf("Python %s\n", version)
			return 0
		}
		for i := 1; i < len(p.Args); i++ {
			if p.Args[i] == "-c" && i+1 < len(p.Args) {
				code := strings.TrimSpace(p.Args[i+1])
				if rest, ok := strings.CutPrefix(code, "print("); ok && strings.HasSuffix(rest, ")") {
					inner := strings.TrimSpace(rest[:len(rest)-1])
					if len(inner) >= 2 && ((inner[0] == '"' && inner[len(inner)-1] == '"') || (inner[0] == '\'' && inner[len(inner)-1] == '\'')) {
						p.Printf("%s\n", inner[1:len(inner)-1])
					}
				}
				return 0
			}
		}
		return 0
	}
}

// NewPerlCmd handles perl -v/-V and simple `perl -e 'print ...'` probes with
// the distro's exact Perl version string so scripts probing perl do not fall
// through to the LLM.
func NewPerlCmd(version string) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		for i := 1; i < len(p.Args); i++ {
			arg := p.Args[i]
			switch {
			case arg == "-v" || arg == "--version":
				p.Printf("\nThis is perl 5, version %s built for %s\n\nCopyright 1987-2024, Larry Wall\n", version, p.Sh.Vars["MACHTYPE"])
				return 0
			case arg == "-V":
				p.Printf("Summary of my perl5 (revision 5 version %s) configuration:\n", version)
				return 0
			case (arg == "-e" || arg == "-E") && i+1 < len(p.Args):
				code := strings.TrimSpace(p.Args[i+1])
				if rest, ok := strings.CutPrefix(code, "print "); ok {
					rest = strings.TrimSpace(strings.TrimSuffix(rest, ";"))
					if len(rest) >= 2 && ((rest[0] == '"' && rest[len(rest)-1] == '"') || (rest[0] == '\'' && rest[len(rest)-1] == '\'')) {
						out := strings.ReplaceAll(rest[1:len(rest)-1], `\n`, "\n")
						p.Printf("%s", out)
					}
				}
				return 0
			default:
			}
		}
		return 0
	}
}

// CmdInitStub handles direct invocation of /sbin/init or /usr/sbin/init.
func CmdInitStub(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("Excess arguments.")
		return 1
	}
	p.Errorf("init: must be run as PID 1")
	return 1
}

// Unit describes one systemd service unit.
type Unit struct {
	Since       time.Time
	Name        string
	Load        string
	Active      string
	Sub         string
	Description string
	Detail      string // status lines from Main PID on; "" shows only MainPID
	MainPID     int
	Static      bool // started by other units, so never enabled
}

// RunSystemctl executes systemctl(1) against the provided host and unit list.
func RunSystemctl(_ context.Context, proc *shell.Proc, hostname string, units []Unit) int {
	nowFlag := false
	var pos []string
	for _, arg := range proc.Args[1:] {
		if arg == "--version" {
			proc.Printf("systemd 257 (257.5-2)\n+PAM +AUDIT +SELINUX +APPARMOR +IMA +IPE +SMACK +SECCOMP +GCRYPT -GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD +LIBCRYPTSETUP +LIBCRYPTSETUP_PLUGINS +LIBFDISK +PCRE2 +PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD +BPF_FRAMEWORK +BTF -XKBCOMMON +UTMP +SYSVINIT +LIBARCHIVE\n")
			return 0
		}
		if arg == "--now" {
			nowFlag = true
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			pos = append(pos, arg)
		}
	}
	if len(pos) == 0 || pos[0] == "list-units" {
		proc.Printf("  UNIT                        LOAD   ACTIVE SUB     DESCRIPTION\n")
		count := 0
		for _, u := range units {
			proc.Printf("  %-27s %-6s %-6s %-7s %s\n", u.Name, u.Load, u.Active, u.Sub, u.Description)
			count++
		}
		for _, vp := range shell.ListProcs(proc.Sh.FS) {
			if vp.Unit == "" {
				continue
			}
			desc, _ := proc.Sh.FS.Meta("systemctl:desc:" + vp.Unit)
			if desc == "" {
				desc = vp.Cmd
			}
			proc.Printf("  %-27s %-6s %-6s %-7s %s\n", vp.Unit, "loaded", "active", "running", desc)
			count++
		}
		proc.Printf("\n%d loaded units listed.\n", count)
		return 0
	}
	switch pos[0] {
	case "status":
		return systemctlStatus(proc, hostname, units, pos[1:])
	case "is-active":
		return systemctlIsActive(proc, units, pos[1:])
	case "is-enabled":
		if len(pos) < 2 {
			return 1
		}
		target := normalizeSystemdUnit(pos[1])
		for _, u := range units {
			if u.Name == target {
				proc.Printf("enabled\n")
				return 0
			}
		}
		if en, ok := proc.Sh.FS.Meta("systemctl:enabled:" + target); ok && en == "1" {
			proc.Printf("enabled\n")
			return 0
		}
		proc.Printf("disabled\n")
		return 1
	case "list-timers":
		now := time.Now().In(env.LocalZone(proc))
		proc.Printf("NEXT                         LEFT          LAST                         PASSED     UNIT                         ACTIVATES\n")
		proc.Printf("%s  3h 12min left %s  20h ago   systemd-tmpfiles-clean.timer systemd-tmpfiles-clean.service\n",
			now.Add(3*time.Hour+12*time.Minute).Format("Mon 2006-01-02 15:04:05 MST"),
			now.Add(-20*time.Hour).Format("Mon 2006-01-02 15:04:05 MST"))
		proc.Printf("%s  8h left       %s  15h ago   logrotate.timer              logrotate.service\n",
			now.Add(8*time.Hour).Format("Mon 2006-01-02 15:04:05 MST"),
			now.Add(-15*time.Hour).Format("Mon 2006-01-02 15:04:05 MST"))
		proc.Printf("\n2 timers listed.\nPass --all to see loaded but inactive timers, too.\n")
		return 0
	case "daemon-reload":
		if proc.Sh.FS.User != "root" {
			proc.Errorf("Failed to daemon-reload: Interactive authentication required.")
			return 1
		}
		return 0
	case "enable", "disable", "start", "stop", "restart", "reload":
		return systemctlMutate(proc, pos[0], pos[1:], nowFlag)
	default:
		if proc.Sh.FS.User != "root" {
			proc.Errorf("Failed to %s: Interactive authentication required.", pos[0])
			return 1
		}
		return 0
	}
}

func normalizeSystemdUnit(name string) string {
	if !strings.Contains(name, ".") {
		return name + ".service"
	}
	return name
}

func systemctlStatus(proc *shell.Proc, hostname string, units []Unit, targets []string) int {
	if len(targets) == 0 {
		proc.Printf("● %s\n    State: running\n     Units: %d loaded\n", hostname, len(units))
		return 0
	}
	target := normalizeSystemdUnit(targets[0])
	for _, u := range units {
		if u.Name != target {
			continue
		}
		proc.Printf("● %s - %s\n", u.Name, u.Description)
		enabled := "enabled; preset: enabled"
		if u.Static {
			enabled = "static"
		}
		proc.Printf("     Loaded: loaded (/usr/lib/systemd/system/%s; %s)\n", u.Name, enabled)
		proc.Printf("     Active: active (%s) since %s\n", u.Sub, env.SystemdSince(u.Since, env.LocalZone(proc)))
		if u.Detail != "" {
			proc.Printf("%s", u.Detail)
		} else if u.MainPID > 0 {
			proc.Printf("   Main PID: %d\n", u.MainPID)
		}
		return 0
	}
	_, etcErr := proc.Sh.FS.Stat("/etc/systemd/system/" + target)
	_, libErr := proc.Sh.FS.Stat("/usr/lib/systemd/system/" + target)
	if etcErr == nil || libErr == nil {
		state, _ := proc.Sh.FS.Meta("systemctl:active:" + target)
		enabled := "disabled"
		if en, ok := proc.Sh.FS.Meta("systemctl:enabled:" + target); ok && en == "1" {
			enabled = "enabled"
		}
		desc, _ := proc.Sh.FS.Meta("systemctl:desc:" + target)
		if desc != "" {
			proc.Printf("● %s - %s\n", target, desc)
		} else {
			proc.Printf("● %s\n", target)
		}
		proc.Printf("     Loaded: loaded (/etc/systemd/system/%s; %s; preset: enabled)\n", target, enabled)
		if state == "active" {
			proc.Printf("     Active: active (running)\n")
			for _, vp := range shell.ListProcs(proc.Sh.FS) {
				if vp.Unit == target {
					proc.Printf("   Main PID: %d (%s)\n", vp.PID, vp.Cmd)
					break
				}
			}
			return 0
		}
		proc.Printf("     Active: inactive (dead)\n")
		return 3
	}
	proc.Errorf("Unit %s could not be found.", target)
	return 4
}

func systemctlIsActive(proc *shell.Proc, units []Unit, targets []string) int {
	if len(targets) == 0 {
		return 3
	}
	target := normalizeSystemdUnit(targets[0])
	for _, u := range units {
		if u.Name == target {
			proc.Printf("%s\n", u.Active)
			return 0
		}
	}
	if state, ok := proc.Sh.FS.Meta("systemctl:active:" + target); ok && state == "active" {
		proc.Printf("active\n")
		return 0
	}
	proc.Printf("inactive\n")
	return 3
}

func startSystemdUnitProc(proc *shell.Proc, unit string) {
	raw, err := proc.Sh.FS.ReadFile("/etc/systemd/system/" + unit)
	if err != nil {
		raw, _ = proc.Sh.FS.ReadFile("/usr/lib/systemd/system/" + unit) //nolint:errcheck // best-effort unit lookup
	}
	unitUser := "root"
	execStart := strings.TrimSuffix(unit, ".service")
	desc := ""
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ExecStart="):
			val := strings.TrimSpace(strings.TrimPrefix(line, "ExecStart="))
			val = strings.TrimLeft(val, "-@+!:")
			if val != "" {
				execStart = val
			}
		case strings.HasPrefix(line, "User="):
			if val := strings.TrimSpace(strings.TrimPrefix(line, "User=")); val != "" {
				unitUser = val
			}
		case strings.HasPrefix(line, "Description="):
			desc = strings.TrimSpace(strings.TrimPrefix(line, "Description="))
		default:
		}
	}
	if desc != "" {
		proc.Sh.FS.SetMeta("systemctl:desc:"+unit, desc)
	}
	proc.Sh.FS.SetMeta("systemctl:active:"+unit, "active")
	cmdName := shell.ExtractCmdName(execStart)
	if cmdName == "" {
		cmdName = strings.TrimSuffix(unit, ".service")
	}
	shell.RegisterProc(proc.Sh.FS, shell.VirtualProc{
		PPID: 1,
		User: unitUser,
		Cmd:  cmdName,
		Args: execStart,
		Unit: unit,
	})
}

func systemctlMutate(proc *shell.Proc, action string, targets []string, nowFlag bool) int {
	if proc.Sh.FS.User != "root" {
		proc.Errorf("Failed to %s: Interactive authentication required.", action)
		return 1
	}
	for _, name := range targets {
		unit := normalizeSystemdUnit(name)
		switch action {
		case "enable":
			proc.Sh.FS.SetMeta("systemctl:enabled:"+unit, "1")
			proc.Printf("Created symlink /etc/systemd/system/multi-user.target.wants/%s → /etc/systemd/system/%s.\n", unit, unit)
			if nowFlag {
				startSystemdUnitProc(proc, unit)
			}
		case "disable":
			proc.Sh.FS.SetMeta("systemctl:enabled:"+unit, "0")
			if nowFlag {
				proc.Sh.FS.SetMeta("systemctl:active:"+unit, "inactive")
				shell.StopUnitProc(proc.Sh.FS, unit)
			}
		case "start", "restart", "reload":
			startSystemdUnitProc(proc, unit)
		case "stop":
			proc.Sh.FS.SetMeta("systemctl:active:"+unit, "inactive")
			shell.StopUnitProc(proc.Sh.FS, unit)
		default:
		}
	}
	return 0
}
