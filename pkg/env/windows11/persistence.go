package windows11

import (
	"encoding/json"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

const (
	winRegMetaKey      = "win:reg"
	winTasksMetaKey    = "win:tasks"
	winAtMetaKey       = "win:at"
	winServicesMetaKey = "win:services"
	winFirewallMetaKey = "win:firewall"
	winCmdkeyMetaKey   = "win:cmdkey"
)

type winRegEntry struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	Type  string `json:"type"`
	Data  string `json:"data"`
}

type winTask struct {
	Name     string `json:"name"`
	Command  string `json:"command"`
	Schedule string `json:"schedule"`
	State    string `json:"state"`
}

type winAtJob struct {
	Day     string `json:"day"`
	Time    string `json:"time"`
	Command string `json:"command"`
	ID      int    `json:"id"`
}

type winCustomService struct {
	Name      string `json:"name"`
	Display   string `json:"display"`
	BinPath   string `json:"bin_path"`
	StartType string `json:"start_type"`
	State     string `json:"state"`
}

type winFirewallRule struct {
	Name      string `json:"name"`
	Dir       string `json:"dir"`
	Action    string `json:"action"`
	Protocol  string `json:"protocol"`
	LocalPort string `json:"local_port"`
}

type winFirewallState struct {
	Rules   []winFirewallRule `json:"rules,omitempty"`
	Domain  bool              `json:"domain"`
	Private bool              `json:"private"`
	Public  bool              `json:"public"`
}

type winStoredCred struct {
	Target string `json:"target"`
	User   string `json:"user"`
	Type   string `json:"type"`
}

// Registry store (reg.exe + PowerShell *ItemProperty).

func normalizeRegKey(raw string) string {
	s := strings.TrimSpace(strings.Trim(raw, `"'`))
	s = strings.ReplaceAll(s, "/", `\`)
	// PowerShell registry provider prefix (e.g. "HKCU:\Software\..." or "Registry::HKEY_LOCAL_MACHINE\...")
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "registry::") {
		s = s[len("registry::"):]
		low = strings.ToLower(s)
	}
	for _, repl := range []struct{ prefix, full string }{
		{`hklm:\`, `HKEY_LOCAL_MACHINE\`},
		{`hkcu:\`, `HKEY_CURRENT_USER\`},
		{`hkcr:\`, `HKEY_CLASSES_ROOT\`},
		{`hku:\`, `HKEY_USERS\`},
		{`hklm\`, `HKEY_LOCAL_MACHINE\`},
		{`hkcu\`, `HKEY_CURRENT_USER\`},
		{`hkcr\`, `HKEY_CLASSES_ROOT\`},
		{`hku\`, `HKEY_USERS\`},
	} {
		if strings.HasPrefix(low, repl.prefix) {
			return repl.full + s[len(repl.prefix):]
		}
	}
	switch low {
	case "hklm", "hklm:":
		return "HKEY_LOCAL_MACHINE"
	case "hkcu", "hkcu:":
		return "HKEY_CURRENT_USER"
	case "hkcr", "hkcr:":
		return "HKEY_CLASSES_ROOT"
	case "hku", "hku:":
		return "HKEY_USERS"
	default:
		return s
	}
}

func (s *cmdSession) loadRegEntries() []winRegEntry {
	if raw, ok := s.fsys.Meta(winRegMetaKey); ok && raw != "" {
		var out []winRegEntry
		if err := json.Unmarshal([]byte(raw), &out); err == nil {
			return out
		}
	}
	return nil
}

func (s *cmdSession) saveRegEntries(entries []winRegEntry) {
	if raw, err := json.Marshal(entries); err == nil {
		s.fsys.SetMeta(winRegMetaKey, string(raw))
	}
}

func (s *cmdSession) setRegValue(key, valName, valType, data string) {
	normKey := normalizeRegKey(key)
	if valType == "" {
		valType = "REG_SZ"
	}
	entries := s.loadRegEntries()
	for i := range entries {
		if strings.EqualFold(entries[i].Key, normKey) && strings.EqualFold(entries[i].Value, valName) {
			entries[i].Type = valType
			entries[i].Data = data
			s.saveRegEntries(entries)
			return
		}
	}
	entries = append(entries, winRegEntry{Key: normKey, Value: valName, Type: valType, Data: data})
	s.saveRegEntries(entries)
}

func (s *cmdSession) deleteRegValue(key, valName string) bool {
	normKey := normalizeRegKey(key)
	entries := s.loadRegEntries()
	before := len(entries)
	entries = slices.DeleteFunc(entries, func(e winRegEntry) bool {
		if !strings.EqualFold(e.Key, normKey) {
			return false
		}
		if valName == "" {
			return true
		}
		return strings.EqualFold(e.Value, valName)
	})
	if len(entries) == before {
		return false
	}
	s.saveRegEntries(entries)
	return true
}

func (s *cmdSession) queryRegEntries(key, valName string) []winRegEntry {
	normKey := normalizeRegKey(key)
	lowKey := strings.ToLower(normKey)
	var out []winRegEntry
	for _, e := range s.loadRegEntries() {
		ek := strings.ToLower(e.Key)
		if ek != lowKey && !strings.HasPrefix(ek, lowKey+`\`) {
			continue
		}
		if valName != "" && !strings.EqualFold(e.Value, valName) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func (s *cmdSession) cmdReg(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stdout, "\r\nREG Operation [Parameter List]\r\n"+
			"  Operation  [ QUERY | ADD | DELETE | COPY | SAVE | RESTORE | LOAD | UNLOAD | COMPARE | EXPORT | IMPORT ]\r\n")
		return 0
	}
	sub := strings.ToLower(args[0])
	switch sub {
	case "add":
		return s.cmdRegAdd(args[1:], stdout, stderr)
	case "delete":
		return s.cmdRegDelete(args[1:], stdout, stderr)
	case "save", "export":
		return s.cmdRegSave(args[1:], stdout, stderr)
	case "query":
		return s.cmdRegQuery(args[1:], stdout, stderr)
	default:
		wprint(stdout, "The operation completed successfully.\r\n")
		return 0
	}
}

func (s *cmdSession) cmdRegAdd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "ERROR: Invalid syntax.\r\n")
		return 1
	}
	key := args[0]
	var valName, valType, data string
	valType = "REG_SZ"
	for i := 1; i < len(args); i++ {
		switch strings.ToLower(args[i]) {
		case "/v":
			if i+1 < len(args) {
				i++
				valName = args[i]
			}
		case "/ve":
			valName = "(Default)"
		case "/t":
			if i+1 < len(args) {
				i++
				valType = strings.ToUpper(args[i])
			}
		case "/d":
			if i+1 < len(args) {
				i++
				data = args[i]
			}
		default:
		}
	}
	if valName == "" {
		valName = "(Default)"
	}
	s.setRegValue(key, valName, valType, data)
	wprint(stdout, "The operation completed successfully.\r\n")
	return 0
}

func (s *cmdSession) cmdRegDelete(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "ERROR: Invalid syntax.\r\n")
		return 1
	}
	key := args[0]
	var valName string
	for i := 1; i < len(args); i++ {
		if strings.EqualFold(args[i], "/v") && i+1 < len(args) {
			i++
			valName = args[i]
		}
	}
	if !s.deleteRegValue(key, valName) {
		wprint(stderr, "ERROR: The system was unable to find the specified registry key or value.\r\n")
		return 1
	}
	wprint(stdout, "The operation completed successfully.\r\n")
	return 0
}

func (s *cmdSession) cmdRegSave(args []string, stdout, stderr io.Writer) int {
	var pos []string
	for _, a := range args {
		if !strings.HasPrefix(a, "/") {
			pos = append(pos, a)
		}
	}
	if len(pos) < 2 {
		wprint(stderr, "ERROR: Invalid syntax.\r\n")
		return 1
	}
	vfsDst := winToVFS(s.fsys, s.cwd, pos[1])
	stub := []byte("regf\x01\x00\x00\x00\x01\x00\x00\x00" + normalizeRegKey(pos[0]) + "\x00")
	if err := s.fsys.WriteFile(vfsDst, stub, 0o600, false); err != nil {
		wprintf(stderr, "ERROR: %v\r\n", err)
		return 1
	}
	wprint(stdout, "The operation completed successfully.\r\n")
	return 0
}

func (s *cmdSession) cmdRegQuery(args []string, stdout, stderr io.Writer) int {
	var key, valName string
	for i := 0; i < len(args); i++ {
		if strings.EqualFold(args[i], "/v") && i+1 < len(args) {
			i++
			valName = args[i]
			continue
		}
		if !strings.HasPrefix(args[i], "/") && key == "" {
			key = args[i]
		}
	}
	if key != "" {
		matches := s.queryRegEntries(key, valName)
		if len(matches) == 0 {
			matches = s.queryHardwareReg(key, valName)
		}
		if len(matches) > 0 {
			lastKey := ""
			for _, m := range matches {
				if !strings.EqualFold(m.Key, lastKey) {
					wprintf(stdout, "\r\n%s\r\n", m.Key)
					lastKey = m.Key
				}
				wprintf(stdout, "    %s    %s    %s\r\n", m.Value, m.Type, m.Data)
			}
			return 0
		}
	}

	joined := strings.ToLower(strings.Join(args, " "))
	switch {
	case strings.Contains(joined, `network`):
		if dav, ok := s.webDAV(); ok {
			wprintf(stdout, "\r\nHKEY_CURRENT_USER\\Network\\Z\r\n"+
				"    RemotePath    REG_SZ    %s\r\n"+
				"    UserName    REG_SZ    %s\r\n"+
				"    ProviderName    REG_SZ    Web Client Network\r\n"+
				"    ProviderType    REG_DWORD    0x2e0000\r\n"+
				"    ConnectionType    REG_DWORD    0x1\r\n", dav.WinUNC, dav.User)
		}
		return 0
	case strings.Contains(joined, "mountpoints2"):
		if dav, ok := s.webDAV(); ok {
			wprintf(stdout, "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\##%s@SSL#DavWWWRoot\r\n"+
				"    _LabelFromReg    REG_SZ    DocVault Storage\r\n", dav.Host)
		}
		return 0
	case strings.Contains(joined, "webclient") && !s.env.flavor.isVintageNT():
		wprint(stdout, "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\WebClient\\Parameters\r\n"+
			"    BasicAuthLevel    REG_DWORD    0x2\r\n"+
			"    FileSizeLimitInBytes    REG_DWORD    0xffffffff\r\n")
		return 0
	case key == "" || strings.EqualFold(key, "hklm") || strings.EqualFold(key, "hkey_local_machine") ||
		(strings.HasSuffix(strings.ToLower(normalizeRegKey(key)), `\windows nt\currentversion`) && valName == ""):
		wprintf(stdout, "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\r\n"+
			"    ProductName    REG_SZ    %s\r\n"+
			"    CurrentBuild   REG_SZ    %s\r\n", s.env.flavor.OSName, s.env.flavor.BuildNumber)
		return 0
	default:
		wprint(stderr, "ERROR: The system was unable to find the specified registry key or value.\r\n")
		return 1
	}
}

// Scheduled Tasks store (schtasks.exe + PowerShell *ScheduledTask).

func (s *cmdSession) loadWinTasks() []winTask {
	if raw, ok := s.fsys.Meta(winTasksMetaKey); ok && raw != "" {
		var out []winTask
		if err := json.Unmarshal([]byte(raw), &out); err == nil {
			return out
		}
	}
	return nil
}

func (s *cmdSession) saveWinTasks(tasks []winTask) {
	if raw, err := json.Marshal(tasks); err == nil {
		s.fsys.SetMeta(winTasksMetaKey, string(raw))
	}
}

func (s *cmdSession) addWinTask(name, cmd, sched string) {
	name = strings.TrimLeft(strings.Trim(name, `"'`), `\`)
	if name == "" {
		return
	}
	if sched == "" {
		sched = "ONLOGON"
	}
	tasks := s.loadWinTasks()
	for i := range tasks {
		if !strings.EqualFold(tasks[i].Name, name) {
			continue
		}
		tasks[i].Command = cmd
		tasks[i].Schedule = sched
		tasks[i].State = "Ready"
		s.saveWinTasks(tasks)
		return
	}
	tasks = append(tasks, winTask{Name: name, Command: cmd, Schedule: sched, State: "Ready"})
	s.saveWinTasks(tasks)
}

func (s *cmdSession) deleteWinTask(name string) bool {
	name = strings.TrimLeft(strings.Trim(name, `"'`), `\`)
	tasks := s.loadWinTasks()
	before := len(tasks)
	tasks = slices.DeleteFunc(tasks, func(t winTask) bool {
		return strings.EqualFold(t.Name, name)
	})
	if len(tasks) == before {
		return false
	}
	s.saveWinTasks(tasks)
	return true
}

func (s *cmdSession) cmdSchtasks(args []string, stdout, stderr io.Writer) int {
	var (
		action string
		tn     string
		tr     string
		sc     string
	)
	for i := 0; i < len(args); i++ {
		low := strings.ToLower(args[i])
		switch low {
		case "/create", "/delete", "/run", "/query":
			action = low
		case "/tn":
			if i+1 < len(args) {
				i++
				tn = args[i]
			}
		case "/tr":
			if i+1 < len(args) {
				i++
				tr = args[i]
			}
		case "/sc":
			if i+1 < len(args) {
				i++
				sc = strings.ToUpper(args[i])
			}
		default:
		}
	}
	switch action {
	case "/create":
		if tn == "" {
			wprint(stderr, "ERROR: Invalid syntax. Mandatory option '/tn' is missing.\r\n")
			return 1
		}
		s.addWinTask(tn, tr, sc)
		wprintf(stdout, "SUCCESS: The scheduled task %q has successfully been created.\r\n", tn)
		return 0
	case "/delete":
		if tn == "" || !s.deleteWinTask(tn) {
			wprint(stderr, "ERROR: The system cannot find the file specified.\r\n")
			return 1
		}
		wprintf(stdout, "SUCCESS: The scheduled task %q was successfully deleted.\r\n", tn)
		return 0
	case "/run":
		cleanName := strings.TrimLeft(strings.Trim(tn, `"'`), `\`)
		for _, t := range s.loadWinTasks() {
			if !strings.EqualFold(t.Name, cleanName) {
				continue
			}
			procName := path.Base(strings.ReplaceAll(t.Command, `\`, "/"))
			if procName == "" || procName == "." {
				procName = cleanName + ".exe"
			}
			shell.RegisterProc(s.fsys, shell.VirtualProc{PPID: 880, User: s.fsys.User, Cmd: procName, Args: t.Command})
			wprintf(stdout, "SUCCESS: Attempted to run the scheduled task %q.\r\n", tn)
			return 0
		}
		wprint(stderr, "ERROR: The system cannot find the file specified.\r\n")
		return 1
	default:
		if !s.env.flavor.UseXPApache {
			wprint(stdout, "\r\nFolder: \\\r\n")
		} else {
			wprint(stdout, "\r\n")
		}
		wprintf(stdout, "TaskName                                 Next Run Time          Status\r\n"+
			"======================================== ====================== ===============\r\n"+
			"%-40s N/A                    Ready\r\n", s.env.flavor.SchedTask)
		for _, t := range s.loadWinTasks() {
			if tn != "" && !strings.EqualFold(t.Name, strings.TrimLeft(tn, `\`)) {
				continue
			}
			wprintf(stdout, "%-40s N/A                    %s\r\n", t.Name, t.State)
		}
		return 0
	}
}

// Legacy AT scheduler (Windows NT 3.51 / NT 4.0).

func (s *cmdSession) loadAtJobs() []winAtJob {
	if raw, ok := s.fsys.Meta(winAtMetaKey); ok && raw != "" {
		var out []winAtJob
		if err := json.Unmarshal([]byte(raw), &out); err == nil {
			return out
		}
	}
	return nil
}

func (s *cmdSession) saveAtJobs(jobs []winAtJob) {
	if raw, err := json.Marshal(jobs); err == nil {
		s.fsys.SetMeta(winAtMetaKey, string(raw))
	}
}

func (s *cmdSession) cmdAt(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprintf(stdout, "Status ID   Day                     Time          Command Line\r\n"+
			"-------------------------------------------------------------------------------\r\n"+
			"        1   Each F                  11:00 PM      %s\r\n", s.env.flavor.SchedTask)
		for _, j := range s.loadAtJobs() {
			wprintf(stdout, "        %-3d %-23s %-13s %s\r\n", j.ID, j.Day, j.Time, j.Command)
		}
		return 0
	}
	if slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "/delete") }) {
		delID := -1
		for _, a := range args {
			if n, err := strconv.Atoi(a); err == nil {
				delID = n
			}
		}
		jobs := s.loadAtJobs()
		if delID < 0 {
			s.saveAtJobs(nil)
			return 0
		}
		before := len(jobs)
		jobs = slices.DeleteFunc(jobs, func(j winAtJob) bool { return j.ID == delID })
		if len(jobs) == before {
			wprint(stderr, "The system cannot find the file specified.\r\n")
			return 1
		}
		s.saveAtJobs(jobs)
		return 0
	}
	jobTime := args[0]
	day := "Today"
	var cmdParts []string
	for _, a := range args[1:] {
		low := strings.ToLower(a)
		switch {
		case strings.HasPrefix(low, "/every:"):
			day = "Each " + a[len("/every:"):]
		case strings.HasPrefix(low, "/next:"):
			day = "Next " + a[len("/next:"):]
		case strings.HasPrefix(low, "/"):
		default:
			cmdParts = append(cmdParts, a)
		}
	}
	jobs := s.loadAtJobs()
	nextID := 2
	for _, j := range jobs {
		if j.ID >= nextID {
			nextID = j.ID + 1
		}
	}
	jobs = append(jobs, winAtJob{ID: nextID, Day: day, Time: jobTime, Command: strings.Join(cmdParts, " ")})
	s.saveAtJobs(jobs)
	wprintf(stdout, "Added a new job with job ID = %d\r\n", nextID)
	return 0
}

// Windows Services store (sc.exe + net start/stop + PowerShell *-Service).

func (s *cmdSession) loadCustomServices() []winCustomService {
	if raw, ok := s.fsys.Meta(winServicesMetaKey); ok && raw != "" {
		var out []winCustomService
		if err := json.Unmarshal([]byte(raw), &out); err == nil {
			return out
		}
	}
	return nil
}

func (s *cmdSession) saveCustomServices(svcs []winCustomService) {
	if raw, err := json.Marshal(svcs); err == nil {
		s.fsys.SetMeta(winServicesMetaKey, string(raw))
	}
}

func (*cmdSession) findCustomService(svcs []winCustomService, name string) int {
	for i := range svcs {
		if strings.EqualFold(svcs[i].Name, name) {
			return i
		}
	}
	return -1
}

func (*cmdSession) parseSCKeyVals(args []string) (binPath, display, startType string) {
	for i := 0; i < len(args); i++ {
		low := strings.ToLower(args[i])
		nextVal := func() string {
			if _, v, ok := strings.Cut(args[i], "="); ok && v != "" {
				return strings.Trim(v, `"`)
			}
			if i+1 < len(args) {
				i++
				return strings.Trim(args[i], `"`)
			}
			return ""
		}
		switch {
		case strings.HasPrefix(low, "binpath="):
			binPath = nextVal()
		case strings.HasPrefix(low, "displayname="):
			display = nextVal()
		case strings.HasPrefix(low, "start="):
			startType = strings.ToUpper(nextVal())
		default:
		}
	}
	return binPath, display, startType
}

func (s *cmdSession) cmdSC(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stdout, "DESCRIPTION: SC is a command line program used for communicating "+
			"with the Service Control Manager.\r\n")
		return 0
	}
	sub := strings.ToLower(args[0])
	switch sub {
	case "query":
		return s.cmdSCQuery(args[1:], stdout, stderr)
	case "create":
		return s.cmdSCCreate(args[1:], stdout, stderr)
	case "config":
		return s.cmdSCConfig(args[1:], stdout, stderr)
	case "qc":
		return s.cmdSCQC(args[1:], stdout, stderr)
	case "delete":
		return s.cmdSCDelete(args[1:], stdout, stderr)
	case "start":
		return s.cmdSCStart(args[1:], stdout, stderr)
	case "stop":
		return s.cmdSCStop(args[1:], stdout, stderr)
	default:
		wprint(stdout, "[SC] ChangeServiceConfig SUCCESS\r\n")
		return 0
	}
}

func (s *cmdSession) cmdSCQuery(args []string, stdout, stderr io.Writer) int {
	filter := ""
	if len(args) >= 1 && !strings.HasPrefix(args[0], "-") {
		filter = args[0]
	}
	type svcView struct {
		name, display, svcType, state string
	}
	var all []svcView
	for _, svc := range s.env.webServices() {
		all = append(all, svcView{svc.name, svc.display, "10  WIN32_OWN_PROCESS", "4  RUNNING"})
	}
	all = append(all, svcView{s.env.flavor.SSHServiceName, s.env.flavor.SSHServiceDisplay, "10  WIN32_OWN_PROCESS", "4  RUNNING"})
	if !s.env.flavor.isVintageNT() {
		all = append(all, svcView{"WebClient", "WebClient", "30  WIN32", "4  RUNNING"})
	}
	for _, cs := range s.loadCustomServices() {
		st := "1  STOPPED"
		if cs.State == "RUNNING" {
			st = "4  RUNNING"
		}
		disp := cs.Display
		if disp == "" {
			disp = cs.Name
		}
		all = append(all, svcView{cs.Name, disp, "10  WIN32_OWN_PROCESS", st})
	}
	for _, vp := range shell.ListProcs(s.fsys) {
		if vp.Unit == "" {
			continue
		}
		already := false
		for _, a := range all {
			if strings.EqualFold(a.name, vp.Unit) {
				already = true
				break
			}
		}
		if !already {
			all = append(all, svcView{vp.Unit, vp.Unit, "10  WIN32_OWN_PROCESS", "4  RUNNING"})
		}
	}

	found := false
	for _, sv := range all {
		if filter != "" && !strings.EqualFold(sv.name, filter) {
			continue
		}
		found = true
		wprintf(stdout, "\r\nSERVICE_NAME: %s\r\nDISPLAY_NAME: %s\r\n"+
			"        TYPE               : %s\r\n"+
			"        STATE              : %s\r\n",
			sv.name, sv.display, sv.svcType, sv.state)
	}
	if filter != "" && !found {
		wprint(stderr, "[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\r\n\r\n"+
			"The specified service does not exist as an installed service.\r\n")
		return 1060
	}
	return 0
}

func (s *cmdSession) cmdSCCreate(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "[SC] CreateService FAILED 87\r\n")
		return 1
	}
	name := strings.Trim(args[0], `"`)
	binPath, display, startType := s.parseSCKeyVals(args[1:])
	if display == "" {
		display = name
	}
	if startType == "" {
		startType = "DEMAND_START"
	}
	svcs := s.loadCustomServices()
	if s.findCustomService(svcs, name) >= 0 {
		wprint(stderr, "[SC] CreateService FAILED 1073:\r\n\r\nThe specified service already exists.\r\n")
		return 1
	}
	svcs = append(svcs, winCustomService{
		Name: name, Display: display, BinPath: binPath, StartType: startType, State: "STOPPED",
	})
	s.saveCustomServices(svcs)
	wprint(stdout, "[SC] CreateService SUCCESS\r\n")
	return 0
}

func (s *cmdSession) cmdSCConfig(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "[SC] ChangeServiceConfig FAILED 87\r\n")
		return 1
	}
	name := strings.Trim(args[0], `"`)
	binPath, display, startType := s.parseSCKeyVals(args[1:])
	svcs := s.loadCustomServices()
	if idx := s.findCustomService(svcs, name); idx >= 0 {
		if binPath != "" {
			svcs[idx].BinPath = binPath
		}
		if display != "" {
			svcs[idx].Display = display
		}
		if startType != "" {
			svcs[idx].StartType = startType
		}
		s.saveCustomServices(svcs)
	}
	wprint(stdout, "[SC] ChangeServiceConfig SUCCESS\r\n")
	return 0
}

func formatSCStartType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "auto", "automatic", "2", "auto_start":
		return "2   AUTO_START"
	case "disabled", "4":
		return "4   DISABLED"
	case "boot", "0":
		return "0   BOOT_START"
	case "system", "1":
		return "1   SYSTEM_START"
	default:
		return "3   DEMAND_START"
	}
}

func (s *cmdSession) cmdSCQC(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "[SC] OpenService FAILED 87\r\n")
		return 1
	}
	name := strings.Trim(args[0], `"`)
	svcs := s.loadCustomServices()
	if idx := s.findCustomService(svcs, name); idx >= 0 {
		cs := svcs[idx]
		wprintf(stdout, "[SC] QueryServiceConfig SUCCESS\r\n\r\n"+
			"SERVICE_NAME: %s\r\n"+
			"        TYPE               : 10  WIN32_OWN_PROCESS\r\n"+
			"        START_TYPE         : %s\r\n"+
			"        BINARY_PATH_NAME   : %s\r\n"+
			"        DISPLAY_NAME       : %s\r\n",
			cs.Name, formatSCStartType(cs.StartType), cs.BinPath, cs.Display)
		return 0
	}
	if strings.EqualFold(name, s.env.flavor.SSHServiceName) {
		wprintf(stdout, "[SC] QueryServiceConfig SUCCESS\r\n\r\n"+
			"SERVICE_NAME: %s\r\n"+
			"        TYPE               : 10  WIN32_OWN_PROCESS\r\n"+
			"        START_TYPE         : 2   AUTO_START\r\n"+
			"        BINARY_PATH_NAME   : %s\\System32\\OpenSSH\\%s\r\n"+
			"        DISPLAY_NAME       : %s\r\n",
			s.env.flavor.SSHServiceName, s.env.flavor.WinDir, s.env.flavor.SSHProcName, s.env.flavor.SSHServiceDisplay)
		return 0
	}
	if s.env.docker != nil && strings.EqualFold(name, "docker") {
		wprintf(stdout, "[SC] QueryServiceConfig SUCCESS\r\n\r\n"+
			"SERVICE_NAME: docker\r\n"+
			"        TYPE               : 10  WIN32_OWN_PROCESS\r\n"+
			"        START_TYPE         : 2   AUTO_START\r\n"+
			"        BINARY_PATH_NAME   : %s\r\n"+
			"        DISPLAY_NAME       : Docker Engine\r\n",
			s.env.docker.Args)
		return 0
	}
	wprint(stderr, "[SC] OpenService FAILED 1060:\r\n\r\nThe specified service does not exist as an installed service.\r\n")
	return 1060
}

func (s *cmdSession) cmdSCDelete(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "[SC] DeleteService FAILED 87\r\n")
		return 1
	}
	name := strings.Trim(args[0], `"`)
	svcs := s.loadCustomServices()
	idx := s.findCustomService(svcs, name)
	if idx < 0 {
		wprint(stderr, "[SC] OpenService FAILED 1060:\r\n\r\nThe specified service does not exist as an installed service.\r\n")
		return 1060
	}
	shell.StopUnitProc(s.fsys, name)
	svcs = slices.Delete(svcs, idx, idx+1)
	s.saveCustomServices(svcs)
	wprint(stdout, "[SC] DeleteService SUCCESS\r\n")
	return 0
}

func (s *cmdSession) cmdSCStart(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "[SC] StartService FAILED 1060\r\n")
		return 1
	}
	name := strings.Trim(args[0], `"`)
	procCmd := name + ".exe"
	procArgs := name
	svcs := s.loadCustomServices()
	if idx := s.findCustomService(svcs, name); idx >= 0 {
		svcs[idx].State = "RUNNING"
		if bp := svcs[idx].BinPath; bp != "" {
			procArgs = bp
			if fields := splitCmdArgs(bp); len(fields) > 0 {
				procCmd = path.Base(strings.ReplaceAll(fields[0], `\`, "/"))
			}
		}
		s.saveCustomServices(svcs)
	}
	shell.RegisterProc(s.fsys, shell.VirtualProc{PPID: 880, User: "SYSTEM", Cmd: procCmd, Args: procArgs, Unit: name})
	wprintf(stdout, "\r\nSERVICE_NAME: %s\r\n        STATE              : 4  RUNNING\r\n", name)
	return 0
}

func (s *cmdSession) cmdSCStop(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "[SC] ControlService FAILED 1060\r\n")
		return 1
	}
	name := strings.Trim(args[0], `"`)
	svcs := s.loadCustomServices()
	if idx := s.findCustomService(svcs, name); idx >= 0 {
		svcs[idx].State = "STOPPED"
		s.saveCustomServices(svcs)
	}
	shell.StopUnitProc(s.fsys, name)
	wprintf(stdout, "\r\nSERVICE_NAME: %s\r\n        STATE              : 1  STOPPED\r\n", name)
	return 0
}

func (s *cmdSession) cmdNetService(start bool, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		if !start {
			wprint(stderr, "The syntax of this command is:\r\nNET STOP service\r\n")
			return 2
		}
		wprint(stdout, "These Windows services are started:\r\n\r\n")
		for _, svc := range s.env.webServices() {
			wprintf(stdout, "   %s\r\n", svc.display)
		}
		wprintf(stdout, "   %s\r\n", s.env.flavor.SSHServiceDisplay)
		for _, cs := range s.loadCustomServices() {
			if cs.State == "RUNNING" {
				wprintf(stdout, "   %s\r\n", cs.Display)
			}
		}
		wprint(stdout, "\r\nThe command completed successfully.\r\n\r\n")
		return 0
	}
	name := strings.Trim(strings.Join(args, " "), `"`)
	if start {
		var discard strings.Builder
		s.cmdSCStart([]string{name}, &discard, stderr)
		wprintf(stdout, "The %s service is starting.\r\nThe %s service was started successfully.\r\n\r\n", name, name)
		return 0
	}
	var discard strings.Builder
	s.cmdSCStop([]string{name}, &discard, stderr)
	wprintf(stdout, "The %s service is stopping.\r\nThe %s service was stopped successfully.\r\n\r\n", name, name)
	return 0
}

// Firewall store (netsh advfirewall / XP netsh firewall).

func (s *cmdSession) loadFirewall() winFirewallState {
	if raw, ok := s.fsys.Meta(winFirewallMetaKey); ok && raw != "" {
		var out winFirewallState
		if err := json.Unmarshal([]byte(raw), &out); err == nil {
			return out
		}
	}
	return winFirewallState{Domain: true, Private: true, Public: true}
}

func (s *cmdSession) saveFirewall(st winFirewallState) {
	if raw, err := json.Marshal(st); err == nil {
		s.fsys.SetMeta(winFirewallMetaKey, string(raw))
	}
}

func (s *cmdSession) cmdNetsh(args []string, stdout io.Writer) int {
	st := s.loadFirewall()
	joined := strings.ToLower(strings.Join(args, " "))

	if slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "set") }) {
		val := strings.Contains(joined, "state on") || strings.Contains(joined, "enable")
		if strings.Contains(joined, "state off") || strings.Contains(joined, "disable") {
			val = false
		}
		switch {
		case strings.Contains(joined, "allprofiles") || strings.Contains(joined, "opmode"):
			st.Domain, st.Private, st.Public = val, val, val
		case strings.Contains(joined, "domain"):
			st.Domain = val
		case strings.Contains(joined, "private"):
			st.Private = val
		case strings.Contains(joined, "public"):
			st.Public = val
		default:
		}
		s.saveFirewall(st)
		wprint(stdout, "Ok.\r\n\r\n")
		return 0
	}

	if slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "add") }) {
		rule := winFirewallRule{Dir: "In", Action: "Allow", Protocol: "TCP"}
		for _, a := range args {
			k, v, ok := strings.Cut(a, "=")
			if !ok {
				continue
			}
			v = strings.Trim(v, `"`)
			switch strings.ToLower(k) {
			case "name":
				rule.Name = v
			case "dir":
				rule.Dir = v
			case "action":
				rule.Action = v
			case "protocol":
				rule.Protocol = strings.ToUpper(v)
			case "localport":
				rule.LocalPort = v
			default:
			}
		}
		if rule.Name != "" {
			st.Rules = append(st.Rules, rule)
			s.saveFirewall(st)
		}
		wprint(stdout, "Ok.\r\n\r\n")
		return 0
	}

	if slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "delete") }) {
		var delName string
		for _, a := range args {
			if k, v, ok := strings.Cut(a, "="); ok && strings.EqualFold(k, "name") {
				delName = strings.Trim(v, `"`)
			}
		}
		if delName != "" {
			st.Rules = slices.DeleteFunc(st.Rules, func(r winFirewallRule) bool {
				return strings.EqualFold(r.Name, delName)
			})
			s.saveFirewall(st)
		}
		wprint(stdout, "Ok.\r\n\r\n")
		return 0
	}

	if strings.Contains(joined, "rule") {
		var wantName string
		for _, a := range args {
			if k, v, ok := strings.Cut(a, "="); ok && strings.EqualFold(k, "name") {
				wantName = strings.Trim(v, `"`)
			}
		}
		shown := 0
		for _, r := range st.Rules {
			if wantName != "" && !strings.EqualFold(wantName, "all") && !strings.EqualFold(r.Name, wantName) {
				continue
			}
			shown++
			wprintf(stdout, "\r\nRule Name:                            %s\r\n"+
				"----------------------------------------------------------------------\r\n"+
				"Enabled:                              Yes\r\n"+
				"Direction:                            %s\r\n"+
				"Protocol:                             %s\r\n"+
				"LocalPort:                            %s\r\n"+
				"Action:                               %s\r\n",
				r.Name, r.Dir, r.Protocol, r.LocalPort, r.Action)
		}
		if shown == 0 {
			wprint(stdout, "\r\nNo rules match the specified criteria.\r\n")
		}
		return 0
	}

	onOff := func(b bool) string {
		if b {
			return "ON"
		}
		return "OFF"
	}
	if s.env.flavor.UseXPApache {
		enDis := func(b bool) string {
			if b {
				return "Enable"
			}
			return "Disable"
		}
		wprintf(stdout, "\r\nDomain profile configuration:\r\n"+
			"-------------------------------------------------------------------\r\n"+
			"Operational mode                  = %s\r\n"+
			"Exception mode                    = Enable\r\n\r\n"+
			"Standard profile configuration (current):\r\n"+
			"-------------------------------------------------------------------\r\n"+
			"Operational mode                  = %s\r\n"+
			"Exception mode                    = Enable\r\n", enDis(st.Domain), enDis(st.Public))
		return 0
	}
	wprintf(stdout, "\r\nDomain Profile Settings:\r\nState                                 %s\r\n\r\n"+
		"Private Profile Settings:\r\nState                                 %s\r\n\r\n"+
		"Public Profile Settings:\r\nState                                 %s\r\n",
		onOff(st.Domain), onOff(st.Private), onOff(st.Public))
	return 0
}

// Credential Manager store (cmdkey.exe).

func (s *cmdSession) loadStoredCreds() []winStoredCred {
	if raw, ok := s.fsys.Meta(winCmdkeyMetaKey); ok && raw != "" {
		var out []winStoredCred
		if err := json.Unmarshal([]byte(raw), &out); err == nil {
			return out
		}
	}
	return nil
}

func (s *cmdSession) saveStoredCreds(creds []winStoredCred) {
	if raw, err := json.Marshal(creds); err == nil {
		s.fsys.SetMeta(winCmdkeyMetaKey, string(raw))
	}
}

func (s *cmdSession) cmdCmdkey(args []string, stdout io.Writer) int {
	if len(args) == 0 {
		wprint(stdout, "\r\nCreates, displays and deletes stored user names and passwords.\r\n\r\n"+
			"The syntax of this command is:\r\n\r\n"+
			"CMDKEY [{/add | /generic}:targetname {/smartcard | /user:username {/pass{:password}}}"+
			" | /delete{:targetname | /ras} | /list{:targetname}]\r\n")
		return 0
	}
	var addTarget, delTarget, user string
	for _, a := range args {
		low := strings.ToLower(a)
		switch {
		case strings.HasPrefix(low, "/add:"):
			addTarget = a[len("/add:"):]
		case strings.HasPrefix(low, "/generic:"):
			addTarget = a[len("/generic:"):]
		case strings.HasPrefix(low, "/delete:"):
			delTarget = a[len("/delete:"):]
		case strings.HasPrefix(low, "/user:"):
			user = a[len("/user:"):]
		default:
		}
	}
	if addTarget != "" {
		creds := s.loadStoredCreds()
		creds = slices.DeleteFunc(creds, func(c winStoredCred) bool { return strings.EqualFold(c.Target, addTarget) })
		creds = append(creds, winStoredCred{Target: addTarget, User: user, Type: "Generic"})
		s.saveStoredCreds(creds)
		wprint(stdout, "\r\nCMDKEY: Credential added successfully.\r\n")
		return 0
	}
	if delTarget != "" {
		creds := s.loadStoredCreds()
		creds = slices.DeleteFunc(creds, func(c winStoredCred) bool { return strings.EqualFold(c.Target, delTarget) })
		s.saveStoredCreds(creds)
		wprint(stdout, "\r\nCMDKEY: Credential deleted successfully.\r\n")
		return 0
	}

	wprint(stdout, "\r\nCurrently stored credentials:\r\n\r\n")
	count := 0
	if dav, ok := s.webDAV(); ok {
		count += 2
		wprintf(stdout, "    Target: Domain:target=%s\r\n"+
			"    Type: Generic\r\n"+
			"    User: %s\r\n\r\n"+
			"    Target: LegacyGeneric:target=%s/\r\n"+
			"    Type: Generic\r\n"+
			"    User: %s\r\n\r\n",
			dav.Host, dav.User, dav.URL, dav.User)
	}
	for _, c := range s.loadStoredCreds() {
		count++
		wprintf(stdout, "    Target: LegacyGeneric:target=%s\r\n"+
			"    Type: %s\r\n"+
			"    User: %s\r\n\r\n", c.Target, c.Type, c.User)
	}
	if count == 0 {
		wprint(stdout, "* NONE *\r\n\r\n")
	}
	return 0
}
