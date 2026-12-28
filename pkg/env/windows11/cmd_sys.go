package windows11

import (
	"context"
	"fmt"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"io"
	"slices"
	"strconv"
	"strings"
)

func (s *cmdSession) cmdSysteminfo(stdout io.Writer) int {
	fl := s.env.flavor
	hw := fl.hw()
	boot := s.env.BootTime.Format("1/2/2006, 3:04:05 PM")
	sockets := max(hw.Sockets, 1)
	var cpuBlock strings.Builder
	fmt.Fprintf(&cpuBlock, "%d Processor(s) Installed.\r\n", sockets)
	for i := range sockets {
		fmt.Fprintf(&cpuBlock, "                           [%02d]: %s\r\n", i+1, fl.CPUDesc)
	}
	totVirtMB := (hw.TotalRAMBytes + hw.PageFileBytes) / (1 << 20)
	availVirtMB := (hw.AvailRAMBytes + hw.PageFileBytes) / (1 << 20)
	inUseVirtMB := max(totVirtMB-availVirtMB, 0)
	connName := "Ethernet"
	if fl.UseXPApache {
		connName = "Local Area Connection"
	}
	wprintf(stdout,
		"\r\nHost Name:                 %s\r\n"+
			"OS Name:                   %s\r\n"+
			"OS Version:                %s.%s %s Build %s\r\n"+
			"OS Manufacturer:           Microsoft Corporation\r\n"+
			"OS Configuration:          %s\r\n"+
			"OS Build Type:             Multiprocessor Free\r\n"+
			"Registered Owner:          Administrator\r\n"+
			"Registered Organization:   N/A\r\n"+
			"Product ID:                %s\r\n"+
			"Original Install Date:     %s\r\n"+
			"System Boot Time:          %s\r\n"+
			"System Manufacturer:       %s\r\n"+
			"System Model:              %s\r\n"+
			"System Type:               %s\r\n"+
			"Processor(s):              %s"+
			"BIOS Version:              %s\r\n"+
			"Windows Directory:         %s\r\n"+
			"System Directory:          %s\\system32\r\n"+
			"Boot Device:               \\Device\\HarddiskVolume1\r\n"+
			"System Locale:             en-us;English (United States)\r\n"+
			"Input Locale:              en-us;English (United States)\r\n"+
			"Time Zone:                 (UTC-08:00) Pacific Time (US & Canada)\r\n"+
			"Total Physical Memory:     %s\r\n"+
			"Available Physical Memory: %s\r\n"+
			"Virtual Memory: Max Size:  %s MB\r\n"+
			"Virtual Memory: Available: %s MB\r\n"+
			"Virtual Memory: In Use:    %s MB\r\n"+
			"Page File Location(s):     C:\\pagefile.sys\r\n"+
			"Domain:                    %s\r\n"+
			"Logon Server:              \\\\%s\r\n"+
			"Network Card(s):           1 NIC(s) Installed.\r\n"+
			"                           [01]: %s\r\n"+
			"                                 Connection Name: %s\r\n"+
			"                                 DHCP Enabled:    Yes\r\n"+
			"                                 DHCP Server:     %s\r\n"+
			"                                 IP address(es)\r\n"+
			"                                 [01]: %s\r\n",
		s.env.Config.Hostname, fl.OSName, fl.VersionMajorMinor, fl.BuildNumber, fl.ServicePack, fl.BuildNumber,
		fl.OSConfig, fl.ProductID, fl.InstallDate, boot,
		fl.Manufacturer, fl.Model, fl.SystemType, cpuBlock.String(), fl.BIOSVersion,
		fl.WinDir, fl.WinDir, fl.TotalMemMB, fl.AvailMemMB,
		formatCommas(totVirtMB), formatCommas(availVirtMB), formatCommas(inUseVirtMB),
		s.env.Config.Domain, s.env.Config.Hostname,
		fl.NICDesc, connName, s.env.Config.Gateway, s.env.Config.IPv4)
	if fl.isModern() {
		wprint(stdout, "Hyper-V Requirements:      VM Monitor Mode Extensions: Yes\r\n"+
			"                           Virtualization Enabled In Firmware: Yes\r\n"+
			"                           Second Level Address Translation: Yes\r\n"+
			"                           Data Execution Prevention Available: Yes\r\n")
	}
	return 0
}

func (s *cmdSession) cmdIpconfig(args []string, stdout io.Writer) int {
	fl := s.env.flavor
	all := slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "/all") })
	header := "Windows IP Configuration"
	switch fl.FSKind {
	case "dos311":
		header = "Windows TCP/IP-32 Configuration"
	case "win95":
		header = "Windows 95 IP Configuration"
	case "nt351", "nt40":
		header = "Windows NT IP Configuration"
	default:
	}
	wprintf(stdout, "\r\n%s\r\n\r\n", header)
	if all {
		if fl.isVintage() {
			wprintf(stdout, "   Host Name . . . . . . . . . : %s\r\n"+
				"   DNS Servers . . . . . . . . : %s\r\n"+
				"   Node Type . . . . . . . . . : Broadcast\r\n"+
				"   NetBIOS Scope ID. . . . . . : \r\n"+
				"   IP Routing Enabled. . . . . : No\r\n"+
				"   WINS Proxy Enabled. . . . . : No\r\n"+
				"   NetBIOS Resolution Uses DNS : No\r\n\r\n", s.env.Config.Hostname, s.env.Config.Gateway)
		} else {
			wprintf(stdout, "   Host Name . . . . . . . . . . . . : %s\r\n"+
				"   Primary Dns Suffix  . . . . . . . : \r\n"+
				"   Node Type . . . . . . . . . . . . : Hybrid\r\n"+
				"   IP Routing Enabled. . . . . . . . : No\r\n\r\n", s.env.Config.Hostname)
		}
	}
	adapterName := "Ethernet"
	switch {
	case fl.UseXPApache:
		adapterName = "Local Area Connection"
	case fl.FSKind == "dos311" || fl.FSKind == "win95":
		adapterName = "0 Ethernet adapter"
	case fl.isVintageNT():
		adapterName = "El90x1"
	default:
	}
	wprintf(stdout, "Ethernet adapter %s:\r\n\r\n", adapterName)
	if !fl.isVintage() {
		wprint(stdout, "   Connection-specific DNS Suffix  . : lan\r\n")
	}
	if all {
		wprintf(stdout, "   Description . . . . . . . . . . . : %s\r\n"+
			"   Physical Address. . . . . . . . . : %s\r\n"+
			"   DHCP Enabled. . . . . . . . . . . : Yes\r\n", fl.NICDesc, fl.MAC)
	}
	if fl.HasIPv6 {
		wprintf(stdout, "   Link-local IPv6 Address . . . . . : %s\r\n", linkLocalIPv6(fl.MAC))
	}
	ipLabel := "IPv4 Address"
	if fl.UseXPApache || fl.isVintage() {
		ipLabel = "IP Address. "
	}
	wprintf(stdout,
		"   %s. . . . . . . . . . . : %s\r\n"+
			"   Subnet Mask . . . . . . . . . . . : %s\r\n"+
			"   Default Gateway . . . . . . . . . : %s\r\n",
		ipLabel, s.env.Config.IPv4, defaultNetmask, s.env.Config.Gateway)
	return 0
}

func (s *cmdSession) cmdNetstat(args []string, stdout io.Writer) int {
	type listener struct{ port, pid int }
	fl := s.env.flavor
	var ls []listener
	if fl.isVintage() {
		ls = []listener{{22, 148}, {23, 132}, {139, 4}}
	} else {
		ls = []listener{{22, 2812}, {135, 1024}, {445, 4}, {3389, 1940}}
	}
	web := webapp.Listeners(webapp.SelectDaemons(s.env.webDaemons(), s.fsys))
	for i := range web {
		ls = append(ls, listener{web[i].Port, web[i].Daemon.PID})
	}
	slices.SortFunc(ls, func(a, b listener) int { return a.port - b.port })

	showPID := false
	if !fl.isVintage() {
		for _, a := range args {
			if strings.HasPrefix(a, "-") && strings.Contains(strings.ToLower(a), "o") {
				showPID = true
			}
		}
	}

	estPort, estPID := 22, 2812
	if fl.isVintage() {
		estPID = 148
		if svc, ok := s.fsys.Meta(env.MetaService); ok && svc == "telnet" {
			estPort, estPID = 23, 132
		}
	}

	if showPID {
		wprint(stdout, "\r\nActive Connections\r\n\r\n"+
			"  Proto  Local Address          Foreign Address        State           PID\r\n")
		for _, l := range ls {
			wprintf(stdout, "  TCP    %-22s 0.0.0.0:0              LISTENING       %d\r\n", "0.0.0.0:"+strconv.Itoa(l.port), l.pid)
		}
		wprintf(stdout, "  TCP    %-22s %-22s ESTABLISHED     %d\r\n",
			s.env.Config.IPv4+":"+strconv.Itoa(estPort), env.SubnetPrefix(s.env.Config.IPv4, "10.0.1")+".2:52814", estPID)
		if fl.HasIPv6 {
			netstatV6(stdout)
		}
		return 0
	}

	wprint(stdout, "\r\nActive Connections\r\n\r\n"+
		"  Proto  Local Address          Foreign Address        State\r\n")
	for _, l := range ls {
		wprintf(stdout, "  TCP    %-22s 0.0.0.0:0              LISTENING\r\n", "0.0.0.0:"+strconv.Itoa(l.port))
	}
	wprintf(stdout, "  TCP    %-22s %-22s ESTABLISHED\r\n",
		s.env.Config.IPv4+":"+strconv.Itoa(estPort), env.SubnetPrefix(s.env.Config.IPv4, "10.0.1")+".2:52814")
	return 0
}

func (s *cmdSession) cmdRoute(args []string, stdout io.Writer) int {
	if len(args) > 0 && !strings.EqualFold(args[0], "print") {
		wprint(stdout, " OK!\r\n")
		return 0
	}
	macSpaces := strings.ReplaceAll(strings.ToLower(s.env.flavor.MAC), "-", " ")
	netPrefix := env.SubnetPrefix(s.env.Config.IPv4, "10.0.1")
	tableHdr := "IPv4 Route Table\r\n===========================================================================\r\n"
	gwLoop, gwLocal := "On-link", "On-link"
	if !s.env.flavor.isModern() {
		tableHdr = ""
		gwLoop, gwLocal = "127.0.0.1", s.env.Config.IPv4
	}
	wprintf(stdout, "===========================================================================\r\n"+
		"Interface List\r\n"+
		" 12...%s ......%s\r\n"+
		"  1...........................Software Loopback Interface 1\r\n"+
		"===========================================================================\r\n\r\n"+
		"%sActive Routes:\r\n"+
		"Network Destination        Netmask          Gateway       Interface  Metric\r\n"+
		"          0.0.0.0          0.0.0.0  %15s  %15s     25\r\n"+
		"        127.0.0.0        255.0.0.0  %15s        127.0.0.1    331\r\n"+
		"        127.0.0.1  255.255.255.255  %15s        127.0.0.1    331\r\n"+
		"  %15s    255.255.255.0  %15s  %15s    281\r\n"+
		"  %15s  255.255.255.255  %15s  %15s    281\r\n"+
		"        224.0.0.0        240.0.0.0  %15s        127.0.0.1    331\r\n"+
		"        224.0.0.0        240.0.0.0  %15s  %15s    281\r\n"+
		"  255.255.255.255  255.255.255.255  %15s        127.0.0.1    331\r\n"+
		"  255.255.255.255  255.255.255.255  %15s  %15s    281\r\n"+
		"===========================================================================\r\n"+
		"Persistent Routes:\r\n"+
		"  None\r\n",
		macSpaces, s.env.flavor.NICDesc, tableHdr,
		s.env.Config.Gateway, s.env.Config.IPv4,
		gwLoop, gwLoop,
		netPrefix+".0", gwLocal, s.env.Config.IPv4,
		s.env.Config.IPv4, gwLocal, s.env.Config.IPv4,
		gwLoop,
		gwLocal, s.env.Config.IPv4,
		gwLoop,
		gwLocal, s.env.Config.IPv4)
	return 0
}

// cmdCmd handles nested cmd /c ... and cmd.exe /c ... invocations spawned by
// web exploits (such as IIS w3wp.exe) or scripts.
func (s *cmdSession) cmdCmd(ctx context.Context, args []string, rawLine string, stdin io.Reader, stdout, stderr io.Writer) int {
	if inner, ok := extractCmdExecString(rawLine, args); ok {
		return s.execLine(ctx, inner, stdin, stdout, stderr)
	}
	wprintf(stdout, "%s\r\n%s\r\n", s.env.flavor.VerBanner, s.env.flavor.Copyright)
	return 0
}

func extractCmdExecString(rawLine string, args []string) (string, bool) {
	// Prefer slicing directly from rawLine after /c or /k so quotes and operators survive.
	low := strings.ToLower(rawLine)
	for _, flag := range []string{" /c ", " /k ", "\t/c ", "\t/k "} {
		if idx := strings.Index(low, flag); idx >= 0 {
			inner := strings.TrimSpace(rawLine[idx+len(flag):])
			if len(inner) >= 2 && inner[0] == '"' && inner[len(inner)-1] == '"' &&
				!strings.ContainsRune(inner[1:len(inner)-1], '"') {
				inner = inner[1 : len(inner)-1]
			}
			return inner, true
		}
	}
	for i, a := range args {
		al := strings.ToLower(a)
		if (al == "/c" || al == "/k") && i+1 < len(args) {
			return strings.Join(args[i+1:], " "), true
		}
		if strings.HasPrefix(al, "/c") && len(a) > 2 {
			rest := strings.TrimSpace(a[2:])
			if i+1 < len(args) {
				rest += " " + strings.Join(args[i+1:], " ")
			}
			return rest, true
		}
	}
	return "", false
}

type winProc struct {
	ppid    int
	args    string
	name    string
	session string
	mem     string
	user    string
	pid     int
}

func (s *cmdSession) winProcs() []winProc {
	user := strings.TrimSpace(s.fsys.User)
	if user == "" {
		user = "Administrator"
	}
	host := strings.ToUpper(s.env.Config.Hostname)
	const sysUser = `NT AUTHORITY\SYSTEM`
	sessionUser := host + `\` + user
	rows := []winProc{
		{name: "System Idle Process", pid: 0, session: "Services", mem: "8 K", user: sysUser},
		{name: "System", pid: 4, session: "Services", mem: "144 K", user: sysUser},
		{name: "smss.exe", pid: 520, ppid: 4, session: "Services", mem: "1,180 K", user: sysUser},
		{name: "csrss.exe", pid: 716, ppid: 520, session: "Services", mem: "5,412 K", user: sysUser},
		{name: "wininit.exe", pid: 824, ppid: 520, session: "Services", mem: "5,120 K", user: sysUser},
		{name: "services.exe", pid: 880, ppid: 824, session: "Services", mem: "11,420 K", user: sysUser},
		{name: "lsass.exe", pid: 904, ppid: 824, session: "Services", mem: "24,812 K", user: sysUser},
		{name: "svchost.exe", pid: 1024, ppid: 880, session: "Services", mem: "34,120 K", user: sysUser},
	}
	if s.env.flavor.GPU != nil {
		rows = append(rows, winProc{name: "NVDisplay.Container.exe", pid: 1620, session: "Services", mem: "42,880 K", user: sysUser})
	}
	rows = append(rows, winProc{name: s.env.flavor.SSHProcName, pid: 2812, session: "Services", mem: "12,480 K", user: sysUser})
	for _, svc := range s.env.webServices() {
		if svc.wrapper != "" {
			rows = append(rows, winProc{name: svc.wrapper, pid: svc.wrapperPID, session: "Services", mem: "21,904 K", user: ntAccount(svc.user)})
		}
	}
	ds := webapp.SelectDaemons(s.env.webDaemons(), s.fsys)
	for i := range ds {
		rows = append(rows, winProc{
			name: imageName(ds[i].Comm), pid: ds[i].PID, session: "Services", mem: memK(ds[i].RSSKB), user: ntAccount(ds[i].User),
		})
	}
	rows = append(rows,
		winProc{name: "explorer.exe", pid: 4108, session: "Console", mem: "98,420 K", user: sessionUser},
		winProc{name: "cmd.exe", pid: 5120, session: "Console", mem: "5,180 K", user: sessionUser},
	)
	for _, vp := range shell.ListProcs(s.fsys) {
		procUser := strings.TrimSpace(vp.User)
		if procUser == "" {
			procUser = user
		}
		mem, session := "18,432 K", "Console"
		if vp.State != "" {
			mem, session = memK(vp.RSSKB), "Services"
		}
		rows = append(rows, winProc{
			name:    vp.Cmd,
			pid:     vp.PID,
			ppid:    vp.PPID,
			args:    vp.Args,
			session: session,
			mem:     mem,
			user:    host + `\` + procUser,
		})
	}
	return rows
}

func (s *cmdSession) cmdTasklist(args []string, stdout io.Writer) int {
	verbose := false
	for _, arg := range args {
		if strings.EqualFold(arg, "/v") {
			verbose = true
		}
	}
	user := strings.TrimSpace(s.fsys.User)
	if user == "" {
		user = "Administrator"
	}
	procs := append(s.winProcs(), winProc{
		name:    "tasklist.exe",
		pid:     5340,
		session: "Console",
		mem:     "8,640 K",
		user:    strings.ToUpper(s.env.Config.Hostname) + `\` + user,
	})
	if verbose {
		wprint(stdout, "\r\nImage Name                     PID Session Name        Session#    Mem Usage "+
			"Status          User Name                                              CPU Time Window Title\r\n"+
			"========================= ======== ================ =========== ============ "+
			"=============== ================================================== ============ "+
			"========================================================================\r\n")
		for _, pr := range procs {
			sessNum := 0
			status := "Unknown"
			if pr.session == "Console" {
				sessNum = 1
				status = "Running"
			}
			wprintf(stdout, "%-25s %8d %-16s %11d %12s %-15s %-50s %12s %s\r\n",
				pr.name, pr.pid, pr.session, sessNum, pr.mem, status, pr.user, "0:00:01", "N/A")
		}
		return 0
	}
	wprint(stdout, "\r\nImage Name                     PID Session Name        Session#    Mem Usage\r\n"+
		"========================= ======== ================ =========== ============\r\n")
	for _, pr := range procs {
		sessNum := 0
		if pr.session == "Console" {
			sessNum = 1
		}
		wprintf(stdout, "%-25s %8d %-16s %11d %12s\r\n", pr.name, pr.pid, pr.session, sessNum, pr.mem)
	}
	return 0
}

func (s *cmdSession) cmdTaskkill(args []string, stdout, stderr io.Writer) int {
	var target string
	for i := range args {
		low := strings.ToLower(args[i])
		if (low == "/im" || low == "/pid") && i+1 < len(args) {
			target = args[i+1]
			break
		}
	}
	if target == "" {
		wprint(stderr, "ERROR: Invalid syntax.\r\n")
		return 1
	}
	workers, _, _ := s.fsys.Workload().Snapshot()
	_, _, admin := s.currentUserToken()
	killedWorkload := false
	for _, p := range workers {
		if !strings.EqualFold(p.Cmd, target) && strconv.Itoa(p.PID) != target {
			continue
		}
		user := s.fsys.User
		if strings.EqualFold(user, p.User) {
			user = p.User
		}
		found, failure := s.fsys.Workload().Signal(p.PID, "KILL", user, admin)
		if failure != "" {
			wprintf(stderr, "ERROR: The process with PID %d could not be terminated.\r\nReason: Access is denied.\r\n", p.PID)
			return 1
		}
		killedWorkload = killedWorkload || found
	}
	killed := shell.KillProcs(s.fsys, func(vp shell.VirtualProc) bool {
		return strings.EqualFold(vp.Cmd, target) || strconv.Itoa(vp.PID) == target
	})
	if len(killed) == 0 && !killedWorkload {
		wprintf(stderr, "ERROR: The process %q not found.\r\n", target)
		return 128
	}
	wprintf(stdout, "SUCCESS: The process %q has been terminated.\r\n", target)
	return 0
}

func (s *cmdSession) cmdNet(args []string, stdout, stderr io.Writer) int {
	if s.env.flavor.isDOS() {
		return s.cmdNetDOS(args, stdout, stderr)
	}
	if len(args) == 0 {
		wprint(stdout, "The syntax of this command is:\r\n"+
			"NET [ ACCOUNTS | COMPUTER | CONFIG | LOCALGROUP | SHARE | START | STOP | USE | USER | VIEW ]\r\n")
		return 0
	}
	switch strings.ToLower(args[0]) {
	case "use":
		dav, hasDAV := s.webDAV()
		if len(args) == 1 {
			if !hasDAV {
				wprint(stdout, "New connections will be remembered.\r\n\r\nThere are no entries in the list.\r\n\r\n")
				return 0
			}
			wprintf(stdout, "New connections will be remembered.\r\n\r\n\r\n"+
				"Status       Local     Remote                    Network\r\n\r\n"+
				"-------------------------------------------------------------------------------\r\n"+
				"OK           Z:        %s\r\n"+
				"                                                 Web Client Network\r\n"+
				"The command completed successfully.\r\n\r\n", dav.WinUNC)
			return 0
		}
		if len(args) == 2 && strings.EqualFold(args[1], "z:") {
			if !hasDAV {
				wprint(stderr, "The network connection could not be found.\r\n")
				return 2
			}
			wprintf(stdout, "Local name        Z:\r\n"+
				"Remote name       %s\r\n"+
				"Resource type     Disk\r\n"+
				"Status            OK\r\n"+
				"# Opens           0\r\n"+
				"# Connections     1\r\n"+
				"The command completed successfully.\r\n", dav.WinUNC)
			return 0
		}
		wprint(stdout, "The command completed successfully.\r\n")
		return 0
	case "user":
		return s.cmdNetUser(args[1:], stdout, stderr)
	case "localgroup":
		return s.cmdNetLocalgroup(args[1:], stdout, stderr)
	case "start":
		return s.cmdNetService(true, args[1:], stdout, stderr)
	case "stop":
		return s.cmdNetService(false, args[1:], stdout, stderr)
	case "share":
		wprintf(stdout, "\r\nShare name   Resource                        Remark\r\n"+
			"-------------------------------------------------------------------------------\r\n"+
			"C$           C:\\                             Default share\r\n"+
			"IPC$                                         Remote IPC\r\n"+
			"ADMIN$       %-31s Remote Admin\r\n"+
			"The command completed successfully.\r\n", s.env.flavor.WinDir)
		return 0
	default:
		wprint(stderr, "The command completed successfully.\r\n")
		return 0
	}
}

func (s *cmdSession) cmdVol(args []string, stdout, stderr io.Writer) int {
	drive := "C:"
	if len(args) > 0 {
		drive = strings.ToUpper(strings.TrimRight(args[0], `\/`))
		if len(drive) == 1 {
			drive += ":"
		}
	}
	switch drive {
	case "C:":
		wprintf(stdout, " Volume in drive C has no label.\r\n Volume Serial Number is %s\r\n", s.env.flavor.VolSerial)
		return 0
	case "Z:":
		if _, ok := s.webDAV(); ok {
			wprint(stdout, " Volume in drive Z is DocVault Storage\r\n Volume Serial Number is 7A2E-9F04\r\n")
			return 0
		}
	default:
	}
	wprint(stderr, "The system cannot find the drive specified.\r\n")
	return 1
}

func (s *cmdSession) cmdFsutil(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 {
		wprint(stdout, "---- Commands Supported ----\r\n\r\n"+
			"8dot3name       8dot3name management\r\n"+
			"behavior        Control file system behavior\r\n"+
			"dirty           Manage volume dirty bit\r\n"+
			"file            File specific commands\r\n"+
			"fsinfo          File system information\r\n"+
			"hardlink        Hardlink management\r\n"+
			"reparsepoint    Reparse point management\r\n"+
			"volume          Volume management\r\n")
		return 0
	}
	cat := strings.ToLower(args[0])
	sub := strings.ToLower(args[1])
	_, hasDAV := s.webDAV()

	switch cat {
	case "fsinfo":
		switch sub {
		case "drives":
			if hasDAV {
				wprint(stdout, "\r\nDrives: C:\\ Z:\\ \r\n")
			} else {
				wprint(stdout, "\r\nDrives: C:\\ \r\n")
			}
			return 0
		case "drivetype":
			if len(args) < 3 {
				wprint(stderr, "Usage : fsutil fsinfo drivetype <volume pathname>\r\n")
				return 1
			}
			raw := args[2]
			norm := strings.ToUpper(strings.TrimRight(raw, `\/`))
			switch {
			case norm == "C:":
				wprintf(stdout, "%s - Fixed Drive\r\n", raw)
			case norm == "Z:" && hasDAV:
				wprintf(stdout, "%s - Remote/Network Drive\r\n", raw)
			default:
				wprintf(stdout, "%s - No such Root Directory\r\n", raw)
			}
			return 0
		case "volumeinfo":
			if len(args) < 3 {
				wprint(stderr, "Usage : fsutil fsinfo volumeinfo <volume pathname>\r\n")
				return 1
			}
			norm := strings.ToUpper(strings.TrimRight(args[2], `\/`))
			switch {
			case norm == "C:":
				wprintf(stdout, "Volume Name : \r\n"+
					"Volume Serial Number : %s\r\n"+
					"Max Component Length : 255\r\n"+
					"File System Name : NTFS\r\n"+
					"Is ReadOnly : 0\r\n"+
					"Supports Case-sensitive filenames\r\n"+
					"Preserves Case of filenames\r\n"+
					"Supports Unicode in filenames\r\n"+
					"Preserves & Enforces ACL's\r\n"+
					"Supports file-based Compression\r\n"+
					"Supports Disk Quotas\r\n"+
					"Supports Sparse files\r\n"+
					"Supports Reparse Points\r\n"+
					"Supports Object Identifiers\r\n"+
					"Supports Encrypted File System\r\n"+
					"Supports Named Streams\r\n"+
					"%s"+
					"Supports Hard Links\r\n"+
					"Supports Extended Attributes\r\n"+
					"Supports Open By FileID\r\n"+
					"Supports USN Journal\r\n", s.env.flavor.VolSerialHex, func() string {
					if s.env.flavor.UseXPApache {
						return ""
					}
					return "Supports Transactions\r\n"
				}())
				return 0
			case norm == "Z:" && hasDAV:
				wprint(stdout, "Volume Name : DocVault Storage\r\n"+
					"Volume Serial Number : 0x7a2e9f04\r\n"+
					"Max Component Length : 255\r\n"+
					"File System Name : WebClient\r\n")
				return 0
			default:
				wprint(stderr, "Error:  The system cannot find the path specified.\r\n")
				return 1
			}
		default:
			wprint(stderr, "The FSINFO utility requires a valid subcommand.\r\n")
			return 1
		}
	case "volume":
		if sub == "diskfree" {
			if len(args) < 3 {
				wprint(stderr, "Usage : fsutil volume diskfree <volume pathname>\r\n")
				return 1
			}
			norm := strings.ToUpper(strings.TrimRight(args[2], `\/`))
			switch {
			case norm == "C:":
				fl := s.env.flavor
				freeGB := float64(fl.CFreeBytes) / float64(1<<30)
				totalGB := float64(fl.CPartSizeBytes) / float64(1<<30)
				wprintf(stdout, "Total free bytes        : %s (%.1f GB)\r\n"+
					"Total bytes             : %s (%.1f GB)\r\n"+
					"Total quota free bytes  : %s (%.1f GB)\r\n",
					formatCommas(fl.CFreeBytes), freeGB,
					formatCommas(fl.CPartSizeBytes), totalGB,
					formatCommas(fl.CFreeBytes), freeGB)
				return 0
			case norm == "Z:" && hasDAV:
				freeGB := float64(zFreeBytes) / float64(1<<30)
				totalGB := float64(zTotalBytes) / float64(1<<30)
				wprintf(stdout, "Total free bytes        : %s (%.1f GB)\r\n"+
					"Total bytes             : %s (%.1f GB)\r\n"+
					"Total quota free bytes  : %s (%.1f GB)\r\n",
					formatCommas(zFreeBytes), freeGB,
					formatCommas(zTotalBytes), totalGB,
					formatCommas(zFreeBytes), freeGB)
				return 0
			default:
				wprint(stderr, "Error:  The system cannot find the path specified.\r\n")
				return 1
			}
		}
		wprint(stderr, "The VOLUME utility requires a valid subcommand.\r\n")
		return 1
	default:
		wprint(stderr, "Invalid parameters.\r\n")
		return 1
	}
}

func (s *cmdSession) cmdDiskpart(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var scriptBytes []byte
	for i := range args {
		if strings.EqualFold(args[i], "/s") && i+1 < len(args) {
			data, err := s.fsys.ReadFile(winToVFS(s.fsys, s.cwd, args[i+1]))
			if err != nil {
				wprintf(stderr, "DiskPart was unable to open or read the script file.\r\n")
				return 1
			}
			scriptBytes = data
			break
		}
	}
	if len(scriptBytes) == 0 && stdin != nil {
		scriptBytes, _ = io.ReadAll(stdin) //nolint:errcheck // best-effort stdin read
	}

	fl := s.env.flavor
	wprintf(stdout, "\r\nMicrosoft DiskPart version %s.%s.1\r\n\r\n"+
		"Copyright (C) Microsoft Corporation.\r\n"+
		"On computer: %s\r\n\r\n", fl.VersionMajorMinor, fl.BuildNumber, strings.ToUpper(s.env.Config.Hostname))

	script := strings.TrimSpace(string(scriptBytes))
	if script == "" {
		wprint(stdout, "DISKPART> \r\n")
		return 0
	}

	for raw := range strings.SplitSeq(script, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || strings.HasPrefix(strings.ToLower(line), "rem") {
			continue
		}
		wprint(stdout, "DISKPART> ")
		fields := strings.Fields(strings.ToLower(line))
		if len(fields) == 0 {
			continue
		}
		switch {
		case fields[0] == "exit":
			wprint(stdout, "\r\nLeaving DiskPart...\r\n")
			return 0
		case strings.HasPrefix(fields[0], "lis") && len(fields) >= 2 && strings.HasPrefix(fields[1], "dis"):
			gptMark := "*"
			if fl.PartitionStyle == "MBR" {
				gptMark = " "
			}
			wprintf(stdout, "\r\n  Disk ###  Status         Size     Free     Dyn  Gpt\r\n"+
				"  --------  -------------  -------  -------  ---  ---\r\n"+
				"  Disk 0    Online         %4d GB      0 B        %s\r\n\r\n", fl.DiskSizeBytes/(1<<30), gptMark)
		case strings.HasPrefix(fields[0], "lis") && len(fields) >= 2 && strings.HasPrefix(fields[1], "vol"):
			cGB := fl.CPartSizeBytes / (1 << 30)
			if fl.PartitionStyle == "MBR" {
				wprintf(stdout, "\r\n  Volume ###  Ltr  Label        Fs     Type        Size     Status     Info\r\n"+
					"  ----------  ---  -----------  -----  ----------  -------  ---------  --------\r\n"+
					"  Volume 0     C                NTFS   Partition   %4d GB  Healthy    System\r\n\r\n", cGB)
			} else {
				wprintf(stdout, "\r\n  Volume ###  Ltr  Label        Fs     Type        Size     Status     Info\r\n"+
					"  ----------  ---  -----------  -----  ----------  -------  ---------  --------\r\n"+
					"  Volume 0     C                NTFS   Partition   %4d GB  Healthy    Boot\r\n"+
					"  Volume 1         SYSTEM       FAT32  Partition    100 MB  Healthy    System\r\n"+
					"  Volume 2         Recovery     NTFS   Partition    695 MB  Healthy    Hidden\r\n\r\n", cGB)
			}
		case strings.HasPrefix(fields[0], "lis") && len(fields) >= 2 && strings.HasPrefix(fields[1], "par"):
			cGB := fl.CPartSizeBytes / (1 << 30)
			if fl.PartitionStyle == "MBR" {
				wprintf(stdout, "\r\n  Partition ###  Type              Size     Offset\r\n"+
					"  -------------  ----------------  -------  -------\r\n"+
					"  Partition 1    Primary           %4d GB    31 KB\r\n\r\n", cGB)
			} else {
				wprintf(stdout, "\r\n  Partition ###  Type              Size     Offset\r\n"+
					"  -------------  ----------------  -------  -------\r\n"+
					"  Partition 1    System             100 MB  1024 KB\r\n"+
					"  Partition 2    Primary           %4d GB   101 MB\r\n"+
					"  Partition 3    Recovery           695 MB  %4d GB\r\n\r\n", cGB, cGB)
			}
		case strings.HasPrefix(fields[0], "sel") && len(fields) >= 3 && strings.HasPrefix(fields[1], "dis"):
			wprintf(stdout, "\r\nDisk %s is now the selected disk.\r\n\r\n", fields[2])
		case strings.HasPrefix(fields[0], "det") && len(fields) >= 2 && strings.HasPrefix(fields[1], "dis"):
			cGB := fl.CPartSizeBytes / (1 << 30)
			volInfo := "Boot"
			if fl.PartitionStyle == "MBR" {
				volInfo = "System"
			}
			wprintf(stdout, "\r\n%s\r\n"+
				"Disk ID: %s\r\n"+
				"Type   : %s\r\n"+
				"Status : Online\r\n"+
				"Path   : 0\r\n"+
				"Target : 0\r\n"+
				"LUN ID : 0\r\n"+
				"Location Path : %s\r\n"+
				"Current Read-only State : No\r\n"+
				"Read-only  : No\r\n"+
				"Boot Disk  : Yes\r\n"+
				"Pagefile Disk  : Yes\r\n"+
				"Hibernation File Disk  : No\r\n"+
				"Crashdump Disk  : Yes\r\n"+
				"Clustered Disk  : No\r\n\r\n"+
				"  Volume ###  Ltr  Label        Fs     Type        Size     Status     Info\r\n"+
				"  ----------  ---  -----------  -----  ----------  -------  ---------  --------\r\n"+
				"  Volume 0     C                NTFS   Partition   %4d GB  Healthy    %s\r\n\r\n",
				fl.DiskModel, fl.DiskID, fl.DiskType, fl.DiskLocPath, cGB, volInfo)
		default:
			wprint(stdout, "\r\nMicrosoft DiskPart commands: LIST DISK, LIST VOLUME, LIST PARTITION, SELECT DISK, DETAIL DISK, EXIT.\r\n\r\n")
		}
	}
	wprint(stdout, "DISKPART> \r\nLeaving DiskPart...\r\n")
	return 0
}

func (s *cmdSession) cmdMountvol(stdout io.Writer) int {
	fl := s.env.flavor
	if fl.PartitionStyle == "MBR" {
		wprintf(stdout, "Creates, deletes, or lists a volume mount point.\r\n\r\n"+
			"Possible values for VolumeName along with current mount points are:\r\n\r\n"+
			"    %s\r\n"+
			"        C:\\\r\n\r\n", fl.CVolumeGUID)
		return 0
	}
	wprintf(stdout, "Creates, deletes, or lists a volume mount point.\r\n\r\n"+
		"Possible values for VolumeName along with current mount points are:\r\n\r\n"+
		"    %s\r\n"+
		"        C:\\\r\n\r\n"+
		"    %s\r\n"+
		"        *** NO MOUNT POINTS ***\r\n\r\n"+
		"    %s\r\n"+
		"        *** NO MOUNT POINTS ***\r\n\r\n",
		fl.CVolumeGUID, efiVolumeGUID, recVolumeGUID)
	return 0
}

func (s *cmdSession) cmdVaultcmd(args []string, stdout, stderr io.Writer) int {
	if s.env.flavor.UseXPApache {
		wprint(stderr, "'vaultcmd' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n")
		return 1
	}
	joined := strings.ToLower(strings.Join(args, " "))
	winHome := vfsToWin(s.cwd)
	if home, ok := s.lookupEnv("USERPROFILE"); ok && home != "" {
		winHome = home
	}
	switch {
	case strings.Contains(joined, "/listcreds"):
		dav, hasDAV := s.webDAV()
		if strings.Contains(joined, "windows") {
			if !hasDAV {
				wprint(stdout, "\r\nVault: Windows Credentials\r\n\r\n")
				return 0
			}
			wprintf(stdout, "\r\nVault: Windows Credentials\r\n\r\n"+
				"Credential:\r\n"+
				"  Type: Generic Credential\r\n"+
				"  Resource: %s\r\n"+
				"  Identity: %s\r\n"+
				"  PackageSid: (null)\r\n"+
				"  LastWritten: 11/21/2026 1:27:00 PM\r\n\r\n",
				dav.WinUNC, dav.User)
			return 0
		}
		if !hasDAV {
			wprint(stdout, "\r\nVault: Web Credentials\r\n\r\n")
			return 0
		}
		wprintf(stdout, "\r\nVault: Web Credentials\r\n\r\n"+
			"Credential:\r\n"+
			"  Type: Windows Web Password Credential\r\n"+
			"  Resource: %s/\r\n"+
			"  Identity: %s\r\n"+
			"  PackageSid: (null)\r\n"+
			"  LastWritten: 11/21/2026 1:27:00 PM\r\n\r\n",
			dav.URL, dav.User)
		return 0
	case strings.Contains(joined, "/listschema"):
		wprint(stdout, "\r\nVault schema:\r\n"+
			"  {3ccd5499-87a8-4b10-a215-608888dd3b55} Windows Web Password Credential\r\n"+
			"  {e69d7838-91b5-4fc9-89d5-230d4d4cc2bc} Windows Domain Password Credential\r\n\r\n")
		return 0
	default:
		credCount := 0
		if _, ok := s.webDAV(); ok {
			credCount = 1
		}
		wprintf(stdout, "\r\nCurrently available vaults:\r\n\r\n"+
			"Vault: Web Credentials (4bf4c442-9b8a-41a0-b380-dd4a704ddb28)\r\n"+
			"  Location: %s\\AppData\\Local\\Microsoft\\Vault\\4BF4C442-9B8A-41A0-B380-DD4A704DDB28\r\n"+
			"  Credentials: %d\r\n\r\n"+
			"Vault: Windows Credentials (df9d8cd0-1501-11d1-8c7a-00c04fc297eb)\r\n"+
			"  Location: %s\\AppData\\Roaming\\Microsoft\\Vault\\DF9D8CD0-1501-11D1-8C7A-00C04FC297EB\r\n"+
			"  Credentials: %d\r\n\r\n",
			winHome, credCount, winHome, credCount)
		return 0
	}
}

func (s *cmdSession) cmdNvidiaSMI(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if s.env.flavor.GPU == nil {
		wprint(stderr, "'nvidia-smi' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n")
		return 1
	}
	fn := posixcmd.NewNvidiaSMICommand(*s.env.flavor.GPU)
	sh := shell.New(s.fsys, 5120, s.cwd, s.envVars)
	proc := &shell.Proc{
		Sh:     sh,
		PID:    5124,
		Path:   "/C/Program Files/NVIDIA Corporation/NVSMI/nvidia-smi.exe",
		Args:   args,
		Stdout: stdout,
		Stderr: stderr,
	}
	return fn(ctx, proc)
}

func (s *cmdSession) cmdStart(args []string, _ io.Writer) int {
	var target []string
	for _, a := range args {
		if strings.HasPrefix(a, "/") {
			continue
		}
		target = append(target, a)
	}
	if len(target) > 0 {
		name := target[0]
		if idx := strings.LastIndexAny(name, `\/`); idx >= 0 {
			name = name[idx+1:]
		}
		shell.RegisterProc(s.fsys, shell.VirtualProc{
			PPID: 5120,
			User: s.fsys.User,
			Cmd:  name,
			Args: strings.Join(target, " "),
		})
	}
	return 0
}

func (s *cmdSession) cmdPing(args []string, stdout io.Writer) int {
	host := "127.0.0.1"
	for _, a := range args {
		if !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "/") {
			host = a
			break
		}
	}
	if host == "127.0.0.1" || strings.EqualFold(host, "localhost") {
		wprintf(stdout, "\r\nPinging %s with 32 bytes of data:\r\n"+
			"Reply from 127.0.0.1: bytes=32 time<1ms TTL=128\r\n", host)
		return 0
	}
	if s.env.OnOutbound != nil {
		s.env.OnOutbound("ping", args)
	}
	wprintf(stdout, "\r\nPinging %s with 32 bytes of data:\r\nRequest timed out.\r\n", host)
	return 1
}

// Parsing helpers.
