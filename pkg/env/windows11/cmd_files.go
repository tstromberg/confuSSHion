package windows11

import (
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/iis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func (s *cmdSession) cmdWhoami(args []string, stdout io.Writer) int {
	user := strings.TrimSpace(s.fsys.User)
	if user == "" {
		user = "Administrator"
	}
	var hostUser string
	switch {
	case strings.EqualFold(user, "SYSTEM"):
		hostUser = `nt authority\system`
	case strings.EqualFold(user, pgAccount):
		hostUser = `nt authority\network service`
	case strings.EqualFold(user, iis.DefaultUser):
		hostUser = `iis apppool\defaultapppool`
	default:
		hostUser = strings.ToLower(s.env.Config.Hostname) + `\` + strings.ToLower(user)
	}
	sid, groups, isAdmin := s.currentUserToken()
	isService := strings.EqualFold(user, iis.DefaultUser) || strings.EqualFold(user, pgAccount)
	for _, arg := range args {
		switch strings.ToLower(arg) {
		case "/user":
			writeWhoamiUser(stdout, hostUser, sid)
			return 0
		case "/priv":
			writeWhoamiPrivs(stdout, isAdmin, isService)
			return 0
		case "/groups":
			writeWhoamiGroups(stdout, groups, isAdmin, s.env.flavor.isModern())
			return 0
		case "/all":
			writeWhoamiUser(stdout, hostUser, sid)
			writeWhoamiGroups(stdout, groups, isAdmin, s.env.flavor.isModern())
			writeWhoamiPrivs(stdout, isAdmin, isService)
			return 0
		default:
		}
	}
	wprintf(stdout, "%s\r\n", hostUser)
	return 0
}

func writeWhoamiUser(stdout io.Writer, hostUser, sid string) {
	wprintf(stdout, "\r\nUSER INFORMATION\r\n----------------\r\n\r\n"+
		"User Name                      SID\r\n"+
		"============================== =============================================\r\n"+
		"%-30s %s\r\n", hostUser, sid)
}

func writeWhoamiGroups(stdout io.Writer, groups []string, isAdmin, hasIntegrity bool) {
	wprint(stdout, "\r\nGROUP INFORMATION\r\n-----------------\r\n\r\n"+
		"Group Name                             Type             SID          Attributes\r\n"+
		"====================================== ================ ============ "+
		"==================================================\r\n"+
		"Everyone                               Well-known group S-1-1-0      "+
		"Mandatory group, Enabled by default, Enabled group\r\n")
	if isAdmin {
		wprint(stdout, "BUILTIN\\Administrators                 Alias            S-1-5-32-544 "+
			"Mandatory group, Enabled by default, Enabled group, Group owner\r\n")
	}
	wprint(stdout, "BUILTIN\\Users                          Alias            S-1-5-32-545 "+
		"Mandatory group, Enabled by default, Enabled group\r\n")
	if hasGroupCI(groups, "Remote Desktop Users") {
		wprint(stdout, "BUILTIN\\Remote Desktop Users           Alias            S-1-5-32-555 "+
			"Mandatory group, Enabled by default, Enabled group\r\n")
	}
	wprint(stdout, "NT AUTHORITY\\Authenticated Users       Well-known group S-1-5-11     "+
		"Mandatory group, Enabled by default, Enabled group\r\n")
	if hasIntegrity {
		if isAdmin {
			wprint(stdout, "Mandatory Label\\High Mandatory Level   Label            S-1-16-12288 \r\n")
		} else {
			wprint(stdout, "Mandatory Label\\Medium Mandatory Level Label            S-1-16-8192  \r\n")
		}
	}
}

func writeWhoamiPrivs(stdout io.Writer, isAdmin, isService bool) {
	wprint(stdout, "\r\nPRIVILEGES INFORMATION\r\n----------------------\r\n\r\n"+
		"Privilege Name                Description                          State\r\n"+
		"============================= ==================================== ========\r\n")
	if isAdmin {
		wprint(stdout,
			"SeDebugPrivilege              Debug programs                       Enabled\r\n"+
				"SeBackupPrivilege             Back up files and directories        Disabled\r\n"+
				"SeRestorePrivilege            Restore files and directories        Disabled\r\n"+
				"SeTakeOwnershipPrivilege      Take ownership of files or other obj Disabled\r\n"+
				"SeImpersonatePrivilege        Impersonate a client after auth      Enabled\r\n"+
				"SeShutdownPrivilege           Shut down the system                 Disabled\r\n"+
				"SeChangeNotifyPrivilege       Bypass traverse checking             Enabled\r\n")
		return
	}
	if isService {
		wprint(stdout,
			"SeAssignPrimaryTokenPrivilege Replace a process level token        Disabled\r\n"+
				"SeIncreaseQuotaPrivilege      Adjust memory quotas for a process   Disabled\r\n"+
				"SeAuditPrivilege              Generate security audits             Disabled\r\n"+
				"SeChangeNotifyPrivilege       Bypass traverse checking             Enabled\r\n"+
				"SeImpersonatePrivilege        Impersonate a client after auth      Enabled\r\n"+
				"SeCreateGlobalPrivilege       Create global objects                Enabled\r\n"+
				"SeIncreaseWorkingSetPrivilege Increase a process working set       Enabled\r\n")
		return
	}
	wprint(stdout,
		"SeShutdownPrivilege           Shut down the system                 Disabled\r\n"+
			"SeChangeNotifyPrivilege       Bypass traverse checking             Enabled\r\n"+
			"SeUndockPrivilege             Remove computer from docking station Disabled\r\n"+
			"SeIncreaseWorkingSetPrivilege Increase a process working set       Disabled\r\n"+
			"SeTimeZonePrivilege           Change the time zone                 Disabled\r\n")
}

func (s *cmdSession) cmdQuser(stdout io.Writer) int {
	user := strings.TrimSpace(s.fsys.User)
	if user == "" {
		user = "Administrator"
	}
	logon := s.login.Format("1/2/2006 3:04 PM")
	wprintf(stdout, " USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\r\n"+
		">%-21s %-18s %2d  Active      none  %s\r\n", user, "console", 1, logon)
	return 0
}

func (s *cmdSession) cmdQuery(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "Invalid parameter(s)\r\nQUERY { PROCESS | SESSION | TERMSERVER | USER }\r\n")
		return 1
	}
	switch strings.ToLower(args[0]) {
	case "user":
		return s.cmdQuser(stdout)
	case "session":
		user := strings.TrimSpace(s.fsys.User)
		if user == "" {
			user = "Administrator"
		}
		wprintf(stdout, " SESSIONNAME       USERNAME                 ID  STATE   TYPE        DEVICE\r\n"+
			" services                                    0  Disc\r\n"+
			">console           %-24s  1  Active\r\n", user)
		return 0
	default:
		wprint(stderr, "Invalid parameter(s)\r\nQUERY { PROCESS | SESSION | TERMSERVER | USER }\r\n")
		return 1
	}
}

func (*cmdSession) cmdEcho(rawLine string, stdout io.Writer) int {
	trimmed := strings.TrimSpace(rawLine)
	rest := trimmed[4:] // after "echo"
	if rest == "" {
		_, _ = io.WriteString(stdout, "ECHO is on.\r\n") //nolint:errcheck // best-effort
		return 0
	}
	if strings.IndexByte(echoDelimiters, rest[0]) >= 0 {
		_, _ = fmt.Fprintf(stdout, "%s\r\n", rest[1:]) //nolint:errcheck // best-effort
		return 0
	}
	text := strings.TrimPrefix(rest, " ")
	if strings.EqualFold(strings.TrimSpace(text), "off") || strings.EqualFold(strings.TrimSpace(text), "on") {
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "%s\r\n", text) //nolint:errcheck // best-effort
	return 0
}

func (s *cmdSession) cmdSet(args []string, stdout io.Writer) int {
	if len(args) == 0 {
		keys := make([]string, 0, len(s.envVars))
		for k := range s.envVars {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			_, _ = fmt.Fprintf(stdout, "%s=%s\r\n", k, s.envVars[k]) //nolint:errcheck // best-effort
		}
		return 0
	}
	joined := strings.Join(args, " ")
	if k, v, ok := strings.Cut(joined, "="); ok {
		s.envVars[strings.TrimSpace(k)] = v
		return 0
	}
	prefix := strings.ToLower(args[0])
	for k, v := range s.envVars {
		if strings.HasPrefix(strings.ToLower(k), prefix) {
			_, _ = fmt.Fprintf(stdout, "%s=%s\r\n", k, v) //nolint:errcheck // best-effort
		}
	}
	return 0
}

func (s *cmdSession) cmdCD(args []string, stdout, stderr io.Writer) int {
	target := ""
	for _, a := range args {
		if strings.EqualFold(a, "/d") {
			continue
		}
		target = a
		break
	}
	if target == "" {
		_, _ = fmt.Fprintf(stdout, "%s\r\n", vfsToWin(s.cwd)) //nolint:errcheck // best-effort
		return 0
	}
	vfsTarget := winToVFS(s.fsys, s.cwd, target)
	info, err := s.fsys.Stat(vfsTarget)
	if err != nil || !info.Mode.IsDir() {
		s.say(stderr, "The system cannot find the path specified.", "Invalid directory")
		return 1
	}
	s.cwd = vfsTarget
	return 0
}

func (s *cmdSession) cmdDir(args []string, stdout, stderr io.Writer) int {
	bare := false
	recursive := false
	rawTarget := ""
	for _, a := range args {
		low := strings.ToLower(a)
		switch {
		case low == "/b":
			bare = true
		case low == "/s":
			recursive = true
		case strings.HasPrefix(a, "/"):
		default:
			rawTarget = a
		}
	}
	dirVFS := s.cwd
	pattern := ""
	if rawTarget != "" {
		if strings.ContainsAny(rawTarget, "*?") {
			norm := strings.ReplaceAll(strings.TrimSpace(strings.Trim(rawTarget, `"`)), `\`, "/")
			if dp, pat, ok := strings.CutLast(norm, "/"); ok {
				if dp == "" {
					dp = "/"
				} else if len(dp) == 2 && dp[1] == ':' {
					dp += "/"
				}
				dirVFS = winToVFS(s.fsys, s.cwd, dp)
				pattern = pat
			} else {
				pattern = norm
			}
		} else {
			cand := winToVFS(s.fsys, s.cwd, rawTarget)
			if st, err := s.fsys.Stat(cand); err == nil && !st.Mode.IsDir() {
				dirVFS = path.Dir(cand)
				pattern = path.Base(cand)
			} else {
				dirVFS = cand
			}
		}
	}
	return s.renderDirListing(dirVFS, pattern, bare, recursive, stdout, stderr)
}

func (s *cmdSession) cmdType(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		s.say(stderr, "The syntax of the command is incorrect.", "Required parameter missing")
		return 1
	}
	code := 0
	for _, arg := range args {
		if strings.EqualFold(strings.Trim(arg, `"`), "nul") {
			continue
		}
		targets := resolveWinGlob(s.fsys, s.cwd, arg)
		if len(targets) == 0 {
			s.say(stderr, "The system cannot find the file specified.", "File not found - "+strings.ToUpper(arg))
			code = 1
			continue
		}
		for _, vfsTarget := range targets {
			data, err := s.fsys.ReadFile(vfsTarget)
			if err != nil {
				s.say(stderr, "The system cannot find the file specified.", "File not found - "+strings.ToUpper(arg))
				code = 1
				continue
			}
			_, _ = stdout.Write(data) //nolint:errcheck // best-effort
		}
	}
	return code
}

func (s *cmdSession) cmdMkdir(args []string, stderr io.Writer) int {
	if len(args) == 0 {
		s.say(stderr, "The syntax of the command is incorrect.", "Required parameter missing")
		return 1
	}
	for _, a := range args {
		if err := mkdirAll(s.fsys, winToVFS(s.fsys, s.cwd, a)); err != nil {
			switch {
			case errors.Is(err, vfs.ErrExist):
				s.say(stderr, fmt.Sprintf("A subdirectory or file %s already exists.", a), "Directory already exists")
			case errors.Is(err, vfs.ErrPerm):
				s.say(stderr, "Access is denied.", "Unable to create directory")
			default:
				s.say(stderr, "The system cannot find the path specified.", "Unable to create directory")
			}
			return 1
		}
	}
	return 0
}

func (s *cmdSession) cmdDel(args []string, stderr io.Writer) int {
	for _, a := range args {
		if strings.HasPrefix(a, "/") {
			continue
		}
		targets := resolveWinGlob(s.fsys, s.cwd, a)
		if len(targets) == 0 {
			s.say(stderr, "Could Not Find "+vfsToWin(winToVFS(s.fsys, s.cwd, a)), "File not found")
			return 1
		}
		for _, p := range targets {
			if err := s.fsys.Remove(p); err != nil {
				s.say(stderr, "Could Not Find "+vfsToWin(winToVFS(s.fsys, s.cwd, a)), "File not found")
				return 1
			}
		}
	}
	return 0
}

func (s *cmdSession) cmdRmdir(args []string, stderr io.Writer) int {
	recursive := false
	var targets []string
	for _, a := range args {
		if strings.EqualFold(a, "/s") {
			recursive = true
			continue
		}
		if strings.HasPrefix(a, "/") {
			continue
		}
		targets = append(targets, a)
	}
	for _, t := range targets {
		p := winToVFS(s.fsys, s.cwd, t)
		var err error
		if recursive {
			err = removeAll(s.fsys, p)
		} else {
			err = s.fsys.Remove(p)
		}
		if err != nil {
			nt := "The system cannot find the file specified."
			switch {
			case errors.Is(err, vfs.ErrNotEmpty):
				nt = "The directory is not empty."
			case errors.Is(err, vfs.ErrPerm):
				nt = "Access is denied."
			default:
			}
			s.say(stderr, nt, "Invalid path, not directory,\r\nor directory not empty")
			return 1
		}
	}
	return 0
}

func (s *cmdSession) cmdFindstr(args []string, stdin io.Reader, stdout io.Writer) int {
	caseInsensitive := false
	pattern := ""
	var files []string
	for _, a := range args {
		if strings.EqualFold(a, "/i") {
			caseInsensitive = true
			continue
		}
		if strings.HasPrefix(strings.ToLower(a), "/c:") {
			pattern = strings.Trim(a[3:], `"`)
			continue
		}
		if strings.HasPrefix(a, "/") {
			continue
		}
		if pattern == "" {
			pattern = a
		} else {
			files = append(files, a)
		}
	}
	var src []byte
	if len(files) == 0 && stdin != nil {
		var readErr error
		src, readErr = io.ReadAll(stdin)
		if readErr != nil {
			return 1
		}
	} else {
		for _, f := range files {
			if data, err := s.fsys.ReadFile(winToVFS(s.fsys, s.cwd, f)); err == nil {
				src = append(src, data...)
			}
		}
	}
	matched := false
	needle := pattern
	if caseInsensitive {
		needle = strings.ToLower(needle)
	}
	for line := range strings.SplitSeq(string(src), "\n") {
		clean := strings.TrimRight(line, "\r")
		hay := clean
		if caseInsensitive {
			hay = strings.ToLower(hay)
		}
		if needle != "" && strings.Contains(hay, needle) {
			_, _ = fmt.Fprintf(stdout, "%s\r\n", clean) //nolint:errcheck // best-effort
			matched = true
		}
	}
	if matched {
		return 0
	}
	return 1
}
