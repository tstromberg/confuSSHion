package windows11

import (
	"io"
	"regexp"
	"strings"
)

var rePSProfileVar = regexp.MustCompile(`(?i)\$profile\b`)

// dispatchPSPersistence handles registry, scheduled-task, service, and profile
// content cmdlets backed by the per-IP overlay.
func (s *cmdSession) dispatchPSPersistence(cmd string, args []string, stdout, stderr io.Writer) (int, bool) {
	switch cmd {
	case "set-itemproperty", "sp", "new-itemproperty":
		return s.psSetItemProperty(args, stdout, stderr), true
	case "remove-itemproperty", "rp":
		return s.psRemoveItemProperty(args, stderr), true
	case "new-service":
		return s.psNewService(args, stdout, stderr), true
	case "start-service", "sasv":
		return s.psControlService(true, args, stdout, stderr), true
	case "stop-service", "spsv":
		return s.psControlService(false, args, stdout, stderr), true
	case "set-service":
		return s.psSetService(args, stdout, stderr), true
	case "register-scheduledtask":
		return s.psRegisterScheduledTask(args, stdout, stderr), true
	case "get-scheduledtask":
		return s.psGetScheduledTask(args, stdout), true
	case "unregister-scheduledtask":
		return s.psUnregisterScheduledTask(args, stderr), true
	case "add-content", "ac":
		return s.psWriteContent(true, args, "", stderr), true
	case "set-content", "out-file":
		return s.psWriteContent(false, args, "", stderr), true
	case "set-localuser":
		return s.psSetLocalUser(args, stderr), true
	default:
		return 0, false
	}
}

func (s *cmdSession) psProfilePath() string {
	home, ok := s.lookupEnv("USERPROFILE")
	if !ok || home == "" {
		home = vfsToWin(s.env.flavor.userHome(s.fsys.User))
	}
	return home + `\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1`
}

func (s *cmdSession) expandPSProfile(stmt string) string {
	if !rePSProfileVar.MatchString(stmt) {
		return stmt
	}
	return rePSProfileVar.ReplaceAllString(stmt, s.psProfilePath())
}

// handlePSPipeWrite handles `'payload' | Out-File [-Append] [-FilePath] <path>`
// and `'payload' | Add-Content/Set-Content [-Path] <path>` statements.
func (s *cmdSession) handlePSPipeWrite(stmt string, stderr io.Writer) (int, bool) {
	lhs, rhs, hasPipe := strings.Cut(stmt, "|")
	if !hasPipe {
		return 0, false
	}
	rhsArgs := splitPSArgs(strings.TrimSpace(rhs))
	if len(rhsArgs) == 0 {
		return 0, false
	}
	cmd := strings.ToLower(rhsArgs[0])
	switch cmd {
	case "out-file", "set-content", "add-content", "ac":
		payload := strings.TrimSpace(lhs)
		if len(payload) >= 2 && ((payload[0] == '\'' && payload[len(payload)-1] == '\'') ||
			(payload[0] == '"' && payload[len(payload)-1] == '"')) {
			payload = payload[1 : len(payload)-1]
		}
		appendMode := cmd == "add-content" || cmd == "ac"
		return s.psWriteContent(appendMode, rhsArgs[1:], payload, stderr), true
	default:
		return 0, false
	}
}

func psRegType(raw string) string {
	switch strings.ToLower(raw) {
	case "dword":
		return "REG_DWORD"
	case "qword":
		return "REG_QWORD"
	case "expandstring":
		return "REG_EXPAND_SZ"
	case "multistring":
		return "REG_MULTI_SZ"
	case "binary":
		return "REG_BINARY"
	default:
		return "REG_SZ"
	}
}

func (s *cmdSession) psSetItemProperty(args []string, stdout, stderr io.Writer) int {
	var regPath, name, value, propType string
	var pos []string
	for i := 0; i < len(args); i++ {
		switch strings.ToLower(args[i]) {
		case "-path", "-literalpath":
			if i+1 < len(args) {
				i++
				regPath = args[i]
			}
		case "-name":
			if i+1 < len(args) {
				i++
				name = args[i]
			}
		case "-value":
			if i+1 < len(args) {
				i++
				value = args[i]
			}
		case "-propertytype", "-type":
			if i+1 < len(args) {
				i++
				propType = args[i]
			}
		case "-force":
		default:
			if !strings.HasPrefix(args[i], "-") {
				pos = append(pos, args[i])
			}
		}
	}
	if regPath == "" && len(pos) > 0 {
		regPath, pos = pos[0], pos[1:]
	}
	if name == "" && len(pos) > 0 {
		name, pos = pos[0], pos[1:]
	}
	if value == "" && len(pos) > 0 {
		value = strings.Join(pos, " ")
	}
	if regPath == "" || name == "" {
		wprint(stderr, "Set-ItemProperty : Missing required -Path or -Name parameter.\r\n")
		return 1
	}
	s.setRegValue(regPath, name, psRegType(propType), value)
	wprintf(stdout, "\r\n%s : %s\r\nPSPath : Microsoft.PowerShell.Core\\Registry::%s\r\n\r\n",
		name, value, normalizeRegKey(regPath))
	return 0
}

func (s *cmdSession) psRemoveItemProperty(args []string, stderr io.Writer) int {
	var regPath, name string
	var pos []string
	for i := 0; i < len(args); i++ {
		switch strings.ToLower(args[i]) {
		case "-path", "-literalpath":
			if i+1 < len(args) {
				i++
				regPath = args[i]
			}
		case "-name":
			if i+1 < len(args) {
				i++
				name = args[i]
			}
		case "-force":
		default:
			if !strings.HasPrefix(args[i], "-") {
				pos = append(pos, args[i])
			}
		}
	}
	if regPath == "" && len(pos) > 0 {
		regPath, pos = pos[0], pos[1:]
	}
	if name == "" && len(pos) > 0 {
		name = pos[0]
	}
	if regPath == "" || name == "" || !s.deleteRegValue(regPath, name) {
		wprintf(stderr, "Remove-ItemProperty : Property %s does not exist at path %s.\r\n", name, regPath)
		return 1
	}
	return 0
}

func (s *cmdSession) psRegisterScheduledTask(args []string, stdout, stderr io.Writer) int {
	var name, actionCmd, sched string
	for i := 0; i < len(args); i++ {
		switch strings.ToLower(args[i]) {
		case "-taskname":
			if i+1 < len(args) {
				i++
				name = strings.Trim(args[i], `"'`)
			}
		case "-action":
			if i+1 < len(args) {
				actionCmd, i = extractPSNestedCmd(args, i+1)
			}
		case "-trigger":
			if i+1 < len(args) {
				sched, i = extractPSNestedCmd(args, i+1)
			}
		default:
			if !strings.HasPrefix(args[i], "-") && name == "" {
				name = strings.Trim(args[i], `"'`)
			}
		}
	}
	if name == "" {
		wprint(stderr, "Register-ScheduledTask : Missing required parameter -TaskName.\r\n")
		return 1
	}
	s.addWinTask(name, actionCmd, sched)
	wprintf(stdout, "\r\nTaskPath                                       TaskName                          State\r\n"+
		"--------                                       --------                          -----\r\n"+
		"\\                                              %-33s Ready\r\n\r\n",
		strings.TrimLeft(name, `\`))
	return 0
}

func extractPSNestedCmd(args []string, startIdx int) (val string, nextIdx int) {
	first := args[startIdx]
	if !strings.HasPrefix(first, "(") {
		return strings.Trim(first, `"'`), startIdx
	}
	var parts []string
	i := startIdx
	for i < len(args) {
		tok := args[i]
		cleaned := strings.Trim(strings.TrimLeft(strings.TrimRight(tok, ")"), "("), `"'`)
		low := strings.ToLower(cleaned)
		if !strings.HasPrefix(low, "-") && !strings.HasPrefix(low, "new-scheduledtask") && cleaned != "" {
			parts = append(parts, cleaned)
		}
		if strings.HasSuffix(tok, ")") {
			return strings.Join(parts, " "), i
		}
		i++
	}
	return strings.Join(parts, " "), len(args) - 1
}

func (s *cmdSession) psGetScheduledTask(args []string, stdout io.Writer) int {
	var want string
	for i := 0; i < len(args); i++ {
		if strings.EqualFold(args[i], "-taskname") && i+1 < len(args) {
			i++
			want = strings.TrimLeft(strings.Trim(args[i], `"'`), `\`)
		} else if !strings.HasPrefix(args[i], "-") && want == "" {
			want = strings.TrimLeft(strings.Trim(args[i], `"'`), `\`)
		}
	}
	wprint(stdout, "\r\nTaskPath                                       TaskName                          State\r\n"+
		"--------                                       --------                          -----\r\n")
	baseName := strings.TrimLeft(s.env.flavor.SchedTask, `\`)
	if want == "" || strings.EqualFold(baseName, want) {
		wprintf(stdout, "\\                                              %-33s Ready\r\n", baseName)
	}
	for _, t := range s.loadWinTasks() {
		if want != "" && !strings.EqualFold(t.Name, want) {
			continue
		}
		wprintf(stdout, "\\                                              %-33s %s\r\n", t.Name, t.State)
	}
	wprint(stdout, "\r\n")
	return 0
}

func (s *cmdSession) psUnregisterScheduledTask(args []string, stderr io.Writer) int {
	var name string
	for i := 0; i < len(args); i++ {
		if strings.EqualFold(args[i], "-taskname") && i+1 < len(args) {
			i++
			name = strings.Trim(args[i], `"'`)
		} else if !strings.HasPrefix(args[i], "-") && name == "" {
			name = strings.Trim(args[i], `"'`)
		}
	}
	if name == "" || !s.deleteWinTask(name) {
		wprintf(stderr, "Unregister-ScheduledTask : No MSFT_ScheduledTask objects found with property 'TaskName' equal to %q.\r\n", name)
		return 1
	}
	return 0
}

func (s *cmdSession) psNewService(args []string, stdout, stderr io.Writer) int {
	var name, binPath, display, startType string
	for i := 0; i < len(args); i++ {
		switch strings.ToLower(args[i]) {
		case "-name":
			if i+1 < len(args) {
				i++
				name = strings.Trim(args[i], `"'`)
			}
		case "-binarypathname":
			if i+1 < len(args) {
				i++
				binPath = strings.Trim(args[i], `"'`)
			}
		case "-displayname":
			if i+1 < len(args) {
				i++
				display = strings.Trim(args[i], `"'`)
			}
		case "-startuptype":
			if i+1 < len(args) {
				i++
				startType = strings.ToLower(strings.Trim(args[i], `"'`))
			}
		default:
			if !strings.HasPrefix(args[i], "-") && name == "" {
				name = strings.Trim(args[i], `"'`)
			}
		}
	}
	if name == "" {
		wprint(stderr, "New-Service : Missing required parameter -Name.\r\n")
		return 1
	}
	if display == "" {
		display = name
	}
	if startType == "" || startType == "automatic" {
		startType = "auto"
	}
	svcs := s.loadCustomServices()
	if s.findCustomService(svcs, name) >= 0 {
		wprintf(stderr, "New-Service : Service %q already exists.\r\n", name)
		return 1
	}
	svcs = append(svcs, winCustomService{
		Name: name, Display: display, BinPath: binPath, StartType: startType, State: "STOPPED",
	})
	s.saveCustomServices(svcs)
	wprintf(stdout, "\r\nStatus   Name               DisplayName\r\n------   ----               -----------\r\n"+
		"Stopped  %-18s %s\r\n\r\n", name, display)
	return 0
}

func (s *cmdSession) psControlService(start bool, args []string, stdout, stderr io.Writer) int {
	var name string
	for i := 0; i < len(args); i++ {
		if strings.EqualFold(args[i], "-name") && i+1 < len(args) {
			i++
			name = strings.Trim(args[i], `"'`)
		} else if !strings.HasPrefix(args[i], "-") && name == "" {
			name = strings.Trim(args[i], `"'`)
		}
	}
	if name == "" {
		wprint(stderr, "Service : Missing required parameter -Name.\r\n")
		return 1
	}
	if start {
		return s.cmdSCStart([]string{name}, stdout, stderr)
	}
	return s.cmdSCStop([]string{name}, stdout, stderr)
}

func (s *cmdSession) psSetService(args []string, stdout, stderr io.Writer) int {
	var name, display, startType string
	for i := 0; i < len(args); i++ {
		switch strings.ToLower(args[i]) {
		case "-name":
			if i+1 < len(args) {
				i++
				name = strings.Trim(args[i], `"'`)
			}
		case "-displayname":
			if i+1 < len(args) {
				i++
				display = strings.Trim(args[i], `"'`)
			}
		case "-startuptype":
			if i+1 < len(args) {
				i++
				startType = strings.Trim(args[i], `"'`)
			}
		default:
			if !strings.HasPrefix(args[i], "-") && name == "" {
				name = strings.Trim(args[i], `"'`)
			}
		}
	}
	if name == "" {
		wprint(stderr, "Set-Service : Missing required parameter -Name.\r\n")
		return 1
	}
	scArgs := []string{name}
	if display != "" {
		scArgs = append(scArgs, "displayName="+display)
	}
	if startType != "" {
		scArgs = append(scArgs, "start="+startType)
	}
	return s.cmdSCConfig(scArgs, stdout, stderr)
}

func (s *cmdSession) psWriteContent(appendMode bool, args []string, piped string, stderr io.Writer) int {
	var target, val string
	var pos []string
	for i := 0; i < len(args); i++ {
		switch strings.ToLower(args[i]) {
		case "-path", "-filepath", "-literalpath":
			if i+1 < len(args) {
				i++
				target = args[i]
			}
		case "-value", "-inputobject":
			if i+1 < len(args) {
				i++
				val = args[i]
			}
		case "-append":
			appendMode = true
		case "-encoding":
			if i+1 < len(args) {
				i++
			}
		case "-force", "-nonewline":
		default:
			if !strings.HasPrefix(args[i], "-") {
				pos = append(pos, args[i])
			}
		}
	}
	if target == "" && len(pos) > 0 {
		target, pos = pos[0], pos[1:]
	}
	if val == "" {
		if piped != "" {
			val = piped
		} else if len(pos) > 0 {
			val = strings.Join(pos, " ")
		}
	}
	if target == "" {
		wprint(stderr, "Set-Content : Missing required -Path parameter.\r\n")
		return 1
	}
	vfsPath := winToVFS(s.fsys, s.cwd, target)
	if err := s.checkRedirectTarget(vfsPath); err != nil {
		wprintf(stderr, "Set-Content : Could not find a part of the path '%s'.\r\n", target)
		return 1
	}
	if err := s.fsys.WriteFile(vfsPath, []byte(val+"\r\n"), 0o644, appendMode); err != nil {
		wprintf(stderr, "Set-Content : Access to the path '%s' is denied.\r\n", target)
		return 1
	}
	return 0
}
