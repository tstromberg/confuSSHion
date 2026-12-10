package windows11

import (
	"fmt"
	"io"
	"strings"
)

// dispatchPSHardware handles PowerShell hardware-probing cmdlets and .NET
// static probes (Get-CimInstance/Get-WmiObject, Get-ComputerInfo, Get-PnpDevice,
// Get-NetAdapter, [System.Windows.Forms.Screen]::AllScreens, [Environment]::ProcessorCount).
func (s *cmdSession) dispatchPSHardware(stmt, cmd string, args []string, stdout io.Writer) (int, bool) {
	lowStmt := strings.ToLower(strings.TrimSpace(stmt))
	switch {
	case strings.Contains(lowStmt, "windows.forms.screen") && strings.Contains(lowStmt, "allscreens"):
		return s.psAllScreens(stdout), true
	case strings.Contains(lowStmt, "environment]::processorcount"):
		wprintf(stdout, "%d\r\n", s.env.flavor.hw().LogicalProcs)
		return 0, true
	default:
	}

	switch cmd {
	case "add-type":
		return 0, true
	case "get-ciminstance", "get-wmiobject", "gwmi":
		return s.psGetCimInstance(stmt, args, stdout), true
	case "get-computerinfo":
		return s.psGetComputerInfo(stdout), true
	case "get-pnpdevice":
		return s.psGetPnpDevice(args, stdout), true
	case "get-netadapter":
		return s.psGetNetAdapter(stdout), true
	default:
		return 0, false
	}
}

func (s *cmdSession) psGetCimInstance(stmt string, args []string, stdout io.Writer) int {
	// Support optional `| Select-Object Prop1, Prop2` trailing pipeline and isolate
	// the class query from downstream pipeline arguments.
	lhs, rhs, hasPipe := strings.Cut(stmt, "|")
	var selectCols []string
	if hasPipe {
		rhsArgs := splitPSArgs(strings.TrimSpace(rhs))
		if len(rhsArgs) > 0 {
			rc := strings.ToLower(rhsArgs[0])
			if rc == "select-object" || rc == "select" {
				for _, tok := range rhsArgs[1:] {
					if strings.HasPrefix(tok, "-") {
						continue
					}
					for part := range strings.SplitSeq(tok, ",") {
						if p := strings.TrimSpace(part); p != "" {
							selectCols = append(selectCols, p)
						}
					}
				}
			}
		}
	}
	classHint := strings.ToLower(strings.TrimSpace(lhs))
	defaultCols, rows, ok := s.wmiClassRows(classHint)
	if !ok {
		return s.cmdWmic(args, stdout)
	}
	cols := defaultCols
	if len(selectCols) > 0 {
		cols = selectCols
	}
	if len(rows) == 0 {
		return 0
	}
	for _, row := range rows {
		wprint(stdout, "\r\n")
		for _, col := range cols {
			wprintf(stdout, "%-28s : %s\r\n", col, lookupWmicField(row.fields, col))
		}
	}
	wprint(stdout, "\r\n")
	return 0
}

func (s *cmdSession) psGetComputerInfo(stdout io.Writer) int {
	fl := s.env.flavor
	hw := fl.hw()
	wprintf(stdout, "\r\nWindowsProductName             : %s\r\n"+
		"WindowsVersion                 : %s\r\n"+
		"OsBuildNumber                  : %s\r\n"+
		"CsManufacturer                 : %s\r\n"+
		"CsModel                        : %s\r\n"+
		"CsName                         : %s\r\n"+
		"CsNumberOfProcessors           : %d\r\n"+
		"CsNumberOfLogicalProcessors    : %d\r\n"+
		"CsTotalPhysicalMemory          : %d\r\n"+
		"CsHypervisorPresent            : False\r\n"+
		"BiosManufacturer               : %s\r\n"+
		"BiosSMBIOSBIOSVersion          : %s\r\n"+
		"BiosSeralNumber                : %s\r\n"+
		"OsTotalVisibleMemorySize       : %d\r\n"+
		"OsFreePhysicalMemory           : %d\r\n\r\n",
		fl.OSName, fl.VersionFull, fl.BuildNumber,
		fl.Manufacturer, fl.Model, s.env.Config.Hostname,
		max(hw.Sockets, 1), hw.LogicalProcs, hw.TotalRAMBytes,
		hw.BIOSVendor, fl.BIOSVersion, hw.SystemSerial,
		hw.TotalRAMBytes/1024, hw.AvailRAMBytes/1024)
	return 0
}

func (s *cmdSession) psGetPnpDevice(args []string, stdout io.Writer) int {
	var wantClass string
	for i := 0; i < len(args); i++ {
		if strings.EqualFold(args[i], "-class") && i+1 < len(args) {
			i++
			wantClass = strings.Trim(args[i], `"'`)
		}
	}
	_, rows, _ := s.wmiPnPRows()
	wprint(stdout, "\r\nStatus     Class           FriendlyName                                     InstanceId\r\n"+
		"------     -----           ------------                                     ----------\r\n")
	for _, r := range rows {
		cls := r.fields["Class"]
		if wantClass != "" && !strings.EqualFold(cls, wantClass) {
			continue
		}
		wprintf(stdout, "%-10s %-15s %-48s %s\r\n",
			r.fields["Status"], cls, r.fields["Name"], r.fields["DeviceID"])
	}
	wprint(stdout, "\r\n")
	return 0
}

func (s *cmdSession) psGetNetAdapter(stdout io.Writer) int {
	fl := s.env.flavor
	hw := fl.hw()
	speedLabel := fmt.Sprintf("%d Mbps", hw.NICSpeedBps/1_000_000)
	if hw.NICSpeedBps >= 1_000_000_000 {
		gbps := float64(hw.NICSpeedBps) / 1_000_000_000
		if gbps == float64(int64(gbps)) {
			speedLabel = fmt.Sprintf("%d Gbps", int64(gbps))
		} else {
			speedLabel = fmt.Sprintf("%.1f Gbps", gbps)
		}
	}
	wprintf(stdout, "\r\nName                      InterfaceDescription                    ifIndex Status       MacAddress             LinkSpeed\r\n"+
		"----                      --------------------                    ------- ------       ----------             ---------\r\n"+
		"%-25s %-39s 12      Up           %-22s %s\r\n\r\n",
		"Ethernet", fl.NICDesc, fl.MAC, speedLabel)
	return 0
}

func (s *cmdSession) psAllScreens(stdout io.Writer) int {
	hw := s.env.flavor.hw()
	wprint(stdout, "\r\n")
	for i := range hw.Monitors {
		m := &hw.Monitors[i]
		primary := "False"
		if i == 0 {
			primary = "True"
		}
		resX, resY := m.ResX, m.ResY
		if resX == 0 || resY == 0 {
			resX, resY = 1024, 768
		}
		wprintf(stdout, "BitsPerPixel : 32\r\n"+
			"Bounds       : {X=0,Y=0,Width=%d,Height=%d}\r\n"+
			"DeviceName   : \\\\.\\DISPLAY%d\r\n"+
			"Primary      : %s\r\n"+
			"WorkingArea  : {X=0,Y=0,Width=%d,Height=%d}\r\n\r\n",
			resX, resY, i+1, primary, resX, max(resY-40, 480))
	}
	return 0
}

// dispatchHardwareDiag handles era-specific Windows/DOS hardware diagnostic
// executables (dxdiag, msinfo32, winmsd, msd).
func (s *cmdSession) dispatchHardwareDiag(lower string, args []string, stdout, stderr io.Writer) (int, bool) {
	switch lower {
	case "dxdiag":
		return s.cmdDxdiag(args, stdout, stderr), true
	case "msinfo32":
		return s.cmdMsinfo32(args, stdout, stderr), true
	case "winmsd":
		return s.cmdWinmsd(args, stdout, stderr), true
	case "msd":
		return s.cmdMSD(args, stdout, stderr), true
	default:
		return 0, false
	}
}

func (s *cmdSession) cmdDxdiag(args []string, stdout, stderr io.Writer) int {
	fl := s.env.flavor
	if fl.FSKind == "dos311" || fl.isVintageNT() {
		wprint(stderr, fl.unrecognizedMsg("dxdiag"))
		return 1
	}
	var outFile string
	for i := 0; i < len(args); i++ {
		low := strings.ToLower(args[i])
		if (low == "/t" || low == "/x") && i+1 < len(args) {
			i++
			outFile = args[i]
		}
	}
	report := s.buildDxdiagReport()
	if outFile != "" {
		vfsDst := winToVFS(s.fsys, s.cwd, outFile)
		if err := s.checkRedirectTarget(vfsDst); err != nil {
			wprintf(stderr, "%s\r\n", winRedirErrText(err))
			return 1
		}
		if err := s.fsys.WriteFile(vfsDst, []byte(report), 0o644, false); err != nil {
			wprintf(stderr, "%s\r\n", winRedirErrText(err))
			return 1
		}
		return 0
	}
	wprint(stdout, report)
	return 0
}

func (s *cmdSession) buildDxdiagReport() string {
	fl := s.env.flavor
	hw := fl.hw()
	var sb strings.Builder
	fmt.Fprintf(&sb, "------------------\r\nSystem Information\r\n------------------\r\n"+
		"      Machine name: %s\r\n"+
		"  Operating System: %s (%s, Build %s)\r\n"+
		"System Manufacturer: %s\r\n"+
		"      System Model: %s\r\n"+
		"              BIOS: %s\r\n"+
		"         Processor: %s (%d CPUs), ~%dMHz\r\n"+
		"            Memory: %dMB RAM\r\n"+
		"   DirectX Version: %s\r\n\r\n"+
		"---------------\r\nDisplay Devices\r\n---------------\r\n",
		strings.ToUpper(s.env.Config.Hostname), fl.OSName, fl.VersionMajorMinor, fl.BuildNumber,
		fl.Manufacturer, fl.Model, fl.BIOSVersion,
		fl.CPUName, hw.LogicalProcs, hw.ClockMHz,
		hw.TotalRAMBytes/(1<<20), hw.DirectXVersion)
	for i := range hw.Adapters {
		a := &hw.Adapters[i]
		monName := "Generic Non-PnP Monitor"
		if i < len(hw.Monitors) {
			monName = hw.Monitors[i].Name
		} else if !a.ActiveDisplay {
			monName = "None (Compute / Headless)"
		}
		mode := "N/A (Headless)"
		if a.ResX > 0 && a.ResY > 0 {
			mode = fmt.Sprintf("%d x %d (%d bit) (%dHz)", a.ResX, a.ResY, a.BPP, a.RefreshHz)
		}
		fmt.Fprintf(&sb, "         Card name: %s\r\n"+
			"      Manufacturer: %s\r\n"+
			"         Chip type: %s\r\n"+
			"          DAC type: %s\r\n"+
			"        Device Key: Enum\\%s\r\n"+
			"    Display Memory: %d MB\r\n"+
			"      Current Mode: %s\r\n"+
			"      Monitor Name: %s\r\n"+
			"    Driver Version: %s\r\n\r\n",
			a.Name, strings.Split(a.Name, " ")[0], a.ChipType, a.DACType,
			a.PNPDeviceID, a.AdapterRAM/(1<<20), mode, monName, a.DriverVersion)
	}
	sb.WriteString("-------------\r\nSound Devices\r\n-------------\r\n")
	if hw.SoundDevice != "" {
		fmt.Fprintf(&sb, "       Description: %s\r\n", hw.SoundDevice)
	} else {
		sb.WriteString("No sound card was found.\r\n")
	}
	return sb.String()
}

func (s *cmdSession) cmdMsinfo32(args []string, stdout, stderr io.Writer) int {
	fl := s.env.flavor
	if fl.isVintage() {
		wprint(stderr, fl.unrecognizedMsg("msinfo32"))
		return 1
	}
	var outFile string
	for i := 0; i < len(args); i++ {
		if strings.EqualFold(args[i], "/report") && i+1 < len(args) {
			i++
			outFile = args[i]
		}
	}
	hw := fl.hw()
	var sb strings.Builder
	fmt.Fprintf(&sb, "[System Summary]\r\n\r\n"+
		"Item\tValue\r\n"+
		"OS Name\t%s\r\n"+
		"Version\t%s Build %s\r\n"+
		"System Name\t%s\r\n"+
		"System Manufacturer\t%s\r\n"+
		"System Model\t%s\r\n"+
		"System Type\t%s\r\n"+
		"Processor\t%s, %d Mhz, %d Core(s), %d Logical Processor(s)\r\n"+
		"BIOS Version/Date\t%s\r\n"+
		"BaseBoard Manufacturer\t%s\r\n"+
		"BaseBoard Product\t%s\r\n"+
		"Installed Physical Memory (RAM)\t%s\r\n"+
		"Available Physical Memory\t%s\r\n\r\n"+
		"[Display]\r\n\r\n",
		fl.OSName, fl.VersionFull, fl.BuildNumber, strings.ToUpper(s.env.Config.Hostname),
		fl.Manufacturer, fl.Model, fl.SystemType,
		fl.CPUName, hw.ClockMHz, fl.CPUCores, hw.LogicalProcs,
		fl.BIOSVersion, hw.BaseBoardMfg, hw.BaseBoardProduct,
		fl.TotalMemMB, fl.AvailMemMB)
	for i := range hw.Adapters {
		a := &hw.Adapters[i]
		fmt.Fprintf(&sb, "Name\t%s\r\nPNP Device ID\t%s\r\nAdapter RAM\t%d MB\r\nDriver Version\t%s\r\nResolution\t%d x %d x %d hertz\r\n\r\n",
			a.Name, a.PNPDeviceID, a.AdapterRAM/(1<<20), a.DriverVersion, a.ResX, a.ResY, a.RefreshHz)
	}
	if outFile != "" {
		vfsDst := winToVFS(s.fsys, s.cwd, outFile)
		if err := s.checkRedirectTarget(vfsDst); err != nil {
			wprintf(stderr, "%s\r\n", winRedirErrText(err))
			return 1
		}
		if err := s.fsys.WriteFile(vfsDst, []byte(sb.String()), 0o644, false); err != nil {
			wprintf(stderr, "%s\r\n", winRedirErrText(err))
			return 1
		}
		return 0
	}
	wprint(stdout, sb.String())
	return 0
}

func (s *cmdSession) cmdWinmsd(args []string, stdout, stderr io.Writer) int {
	fl := s.env.flavor
	if !fl.isVintageNT() {
		wprint(stderr, fl.unrecognizedMsg("winmsd"))
		return 1
	}
	hw := fl.hw()
	var sb strings.Builder
	fmt.Fprintf(&sb, "Microsoft Diagnostics Report For \\\\%s\r\n"+
		"----------------------------------------------------------------------\r\n"+
		"OS Version Report\r\n"+
		"  %s Version %s (Build %s: %s)\r\n"+
		"System Report\r\n"+
		"  System: %s %s\r\n"+
		"  BIOS: %s\r\n"+
		"  Processors: %d x %s\r\n"+
		"Memory Report\r\n"+
		"  Total Physical Memory: %s (%d KB)\r\n"+
		"  Available Physical Memory: %s\r\n"+
		"Display Report\r\n"+
		"  Adapter: %s (%d MB VRAM)\r\n"+
		"  Resolution: %dx%d %d-bit %dHz\r\n"+
		"Network Report\r\n"+
		"  Adapter: %s (%s)\r\n",
		strings.ToUpper(s.env.Config.Hostname),
		fl.OSName, fl.VersionMajorMinor, fl.BuildNumber, fl.ServicePack,
		fl.Manufacturer, fl.Model, fl.BIOSVersion,
		max(hw.Sockets, 1), fl.CPUName,
		fl.TotalMemMB, hw.TotalRAMBytes/1024, fl.AvailMemMB,
		hw.Adapters[0].Name, hw.Adapters[0].AdapterRAM/(1<<20),
		hw.Adapters[0].ResX, hw.Adapters[0].ResY, hw.Adapters[0].BPP, hw.Adapters[0].RefreshHz,
		fl.NICDesc, fl.MAC)

	// winmsd /a or /s writes <HOSTNAME>.TXT in current directory on NT 3.51/4.0.
	writeFile := false
	for _, a := range args {
		low := strings.ToLower(a)
		if low == "/a" || low == "/s" || low == "/f" {
			writeFile = true
		}
	}
	if writeFile {
		fname := strings.ToUpper(s.env.Config.Hostname) + ".TXT"
		vfsDst := winToVFS(s.fsys, s.cwd, fname)
		if err := s.fsys.WriteFile(vfsDst, []byte(sb.String()), 0o644, false); err != nil {
			wprintf(stderr, "%s\r\n", winRedirErrText(err))
			return 1
		}
		wprintf(stdout, "Diagnostics report written to %s.\r\n", fname)
		return 0
	}
	wprint(stdout, sb.String())
	return 0
}

func (s *cmdSession) cmdMSD(args []string, stdout, stderr io.Writer) int {
	fl := s.env.flavor
	if !fl.isDOS() {
		wprint(stderr, fl.unrecognizedMsg("msd"))
		return 1
	}
	hw := fl.hw()
	var sb strings.Builder
	fmt.Fprintf(&sb, "Microsoft Diagnostics version 2.11\r\n"+
		"----------------------------------------------------------------------\r\n"+
		"  Computer: %s %s, %s\r\n"+
		"    Memory: 640K, %dK XMS\r\n"+
		"     Video: %s (%dK, %dx%d)\r\n"+
		"   Network: %s (%s)\r\n"+
		"OS Version: %s\r\n"+
		"     Mouse: Microsoft PS/2 Compatible Mouse\r\n"+
		"Disk Drive: C: %d MB (%s)\r\n",
		fl.Manufacturer, fl.Model, fl.CPUName,
		max(fl.MemKB-1024, 7168),
		hw.Adapters[0].Name, hw.Adapters[0].AdapterRAM/1024, hw.Adapters[0].ResX, hw.Adapters[0].ResY,
		fl.NICDesc, fl.MAC, fl.VerBanner,
		fl.CPartSizeBytes/(1<<20), fl.DiskModel)

	var outFile string
	for i := 0; i < len(args); i++ {
		if strings.EqualFold(args[i], "/f") && i+1 < len(args) {
			i++
			outFile = args[i]
		} else if strings.HasPrefix(strings.ToLower(args[i]), "/f") && len(args[i]) > 2 {
			outFile = args[i][2:]
		}
	}
	if outFile != "" {
		vfsDst := winToVFS(s.fsys, s.cwd, outFile)
		if err := s.checkRedirectTarget(vfsDst); err != nil {
			wprintf(stderr, "%s\r\n", winRedirErrText(err))
			return 1
		}
		if err := s.fsys.WriteFile(vfsDst, []byte(sb.String()), 0o644, false); err != nil {
			wprintf(stderr, "%s\r\n", winRedirErrText(err))
			return 1
		}
		return 0
	}
	wprint(stdout, sb.String())
	return 0
}
