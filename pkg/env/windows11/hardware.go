package windows11

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

type wmicRow struct {
	fields map[string]string
}

func renderWmicTable(stdout io.Writer, defaultCols, requested []string, rows []wmicRow) {
	if len(rows) == 0 {
		wprint(stdout, "No Instance(s) Available.\r\n")
		return
	}
	cols := defaultCols
	if len(requested) > 0 {
		cols = requested
	}
	widths := make([]int, len(cols))
	vals := make([][]string, len(rows))
	for c, col := range cols {
		widths[c] = len(col)
	}
	for r, row := range rows {
		vals[r] = make([]string, len(cols))
		for c, col := range cols {
			v := lookupWmicField(row.fields, col)
			vals[r][c] = v
			if len(v) > widths[c] {
				widths[c] = len(v)
			}
		}
	}
	for c, hdr := range cols {
		wprintf(stdout, "%-*s  ", widths[c], hdr)
	}
	wprint(stdout, "\r\n")
	for _, rowVals := range vals {
		for c, v := range rowVals {
			wprintf(stdout, "%-*s  ", widths[c], v)
		}
		wprint(stdout, "\r\n")
	}
}

func renderWmicList(stdout io.Writer, defaultCols, requested []string, rows []wmicRow) {
	if len(rows) == 0 {
		wprint(stdout, "No Instance(s) Available.\r\n")
		return
	}
	cols := defaultCols
	if len(requested) > 0 {
		cols = requested
	}
	for _, row := range rows {
		wprint(stdout, "\r\n")
		for _, col := range cols {
			wprintf(stdout, "%s=%s\r\n", col, lookupWmicField(row.fields, col))
		}
	}
	wprint(stdout, "\r\n")
}

func lookupWmicField(fields map[string]string, col string) string {
	for k, v := range fields {
		if strings.EqualFold(k, col) {
			return v
		}
	}
	return ""
}

func parseWmicGetCols(args []string) (cols []string, listFormat bool) {
	for _, a := range args {
		low := strings.ToLower(a)
		if low == "/value" || low == "/format:list" || low == "full" {
			listFormat = true
		}
	}
	for i := range args {
		if !strings.EqualFold(args[i], "get") {
			continue
		}
		for _, tok := range args[i+1:] {
			if strings.HasPrefix(tok, "/") {
				continue
			}
			for part := range strings.SplitSeq(tok, ",") {
				p := strings.TrimSpace(part)
				if p != "" {
					cols = append(cols, p)
				}
			}
		}
		return cols, listFormat
	}
	return nil, listFormat
}

func wmicClassPrefix(args []string) string {
	var head []string
	for _, a := range args {
		low := strings.ToLower(a)
		if low == "get" || low == "list" {
			break
		}
		if strings.HasPrefix(low, "/") {
			continue
		}
		head = append(head, low)
	}
	return strings.Join(head, " ")
}

func (s *cmdSession) cmdWmic(args []string, stdout io.Writer) int {
	classHint := wmicClassPrefix(args)
	getCols, listFmt := parseWmicGetCols(args)
	defaultCols, rows, ok := s.wmiClassRows(classHint)
	if !ok {
		defaultCols = []string{"Domain", "Name"}
		rows = []wmicRow{{fields: map[string]string{
			"Domain": s.env.Config.Domain,
			"Name":   s.env.Config.Hostname,
		}}}
	}
	if listFmt {
		renderWmicList(stdout, defaultCols, getCols, rows)
		return 0
	}
	renderWmicTable(stdout, defaultCols, getCols, rows)
	return 0
}

func (s *cmdSession) wmiClassRows(joined string) ([]string, []wmicRow, bool) {
	switch {
	case strings.Contains(joined, "videocontroller"):
		return s.wmiVideoRows()
	case strings.Contains(joined, "wmimonitor") || strings.Contains(joined, "desktopmonitor"):
		return s.wmiMonitorRows(joined)
	case strings.Contains(joined, "memorychip") || strings.Contains(joined, "physicalmemoryarray") ||
		strings.Contains(joined, "memphysical") || strings.Contains(joined, "physicalmemory"):
		return s.wmiMemoryRows(joined)
	case strings.Contains(joined, "computersystemproduct") || strings.Contains(joined, "csproduct"):
		return s.wmiCSProductRows()
	case strings.Contains(joined, "computersystem"):
		return s.wmiComputerSystemRows()
	case strings.Contains(joined, "baseboard"):
		return s.wmiBaseBoardRows()
	case strings.Contains(joined, "bios"):
		return s.wmiBIOSRows()
	case hasWordToken(joined, "process") || strings.Contains(joined, "win32_process"):
		return s.wmiProcessRows()

	case strings.Contains(joined, "cpu") || strings.Contains(joined, "processor"):
		return s.wmiCPURows()
	case strings.Contains(joined, "networkadapter") || strings.Contains(joined, "nicconfig") ||
		hasWordToken(joined, "nic"):
		return s.wmiNICRows()
	case strings.Contains(joined, "sounddev") || strings.Contains(joined, "sounddevice"):
		return s.wmiSoundRows()
	case strings.Contains(joined, "pnpentity") || strings.Contains(joined, "pnpsigneddriver"):
		return s.wmiPnPRows()
	case strings.Contains(joined, "operatingsystem") || strings.Contains(joined, " os") || joined == "os":
		return s.wmiOSRows()
	case strings.Contains(joined, "netuse") || strings.Contains(joined, "mappedlogicaldisk"):
		return s.wmiNetUseRows()
	case strings.Contains(joined, "diskdrive"):
		return s.wmiDiskDriveRows()
	case strings.Contains(joined, "partition"):
		return s.wmiPartitionRows()
	case strings.Contains(joined, "volume"):
		return s.wmiVolumeRows()
	case strings.Contains(joined, "logicaldisk"):
		return s.wmiLogicalDiskRows()
	default:
		return nil, nil, false
	}
}

func hasWordToken(joined, word string) bool {
	for tok := range strings.FieldsSeq(joined) {
		if tok == word {
			return true
		}
	}
	return false
}

func (s *cmdSession) wmiVideoRows() ([]string, []wmicRow, bool) {
	hw := s.env.flavor.hw()
	rows := make([]wmicRow, 0, len(hw.Adapters))
	for i := range hw.Adapters {
		a := &hw.Adapters[i]
		// Real WMI Win32_VideoController.AdapterRAM is a uint32 capped at 4293918720 (~4 GiB).
		wmiRAM := min(a.AdapterRAM, int64(4293918720))
		modeDesc := ""
		if a.ResX > 0 && a.ResY > 0 {
			modeDesc = fmt.Sprintf("%d x %d x 4294967296 colors", a.ResX, a.ResY)
		}
		rows = append(rows, wmicRow{fields: map[string]string{
			"AdapterCompatibility":        strings.Split(a.Name, " ")[0],
			"AdapterDACType":              a.DACType,
			"AdapterRAM":                  strconv.FormatInt(wmiRAM, 10),
			"Caption":                     a.Name,
			"CurrentBitsPerPixel":         strconv.Itoa(a.BPP),
			"CurrentHorizontalResolution": strconv.Itoa(a.ResX),
			"CurrentRefreshRate":          strconv.Itoa(a.RefreshHz),
			"CurrentVerticalResolution":   strconv.Itoa(a.ResY),
			"Description":                 a.Name,
			"DeviceID":                    fmt.Sprintf("VideoController%d", i+1),
			"DriverDate":                  a.DriverDate,
			"DriverVersion":               a.DriverVersion,
			"Name":                        a.Name,
			"PNPDeviceID":                 a.PNPDeviceID,
			"Status":                      "OK",
			"VideoModeDescription":        modeDesc,
			"VideoProcessor":              a.ChipType,
		}})
	}
	return []string{"Name", "AdapterRAM", "CurrentHorizontalResolution", "CurrentVerticalResolution", "DriverVersion", "Status"}, rows, true
}

func (s *cmdSession) wmiMonitorRows(joined string) ([]string, []wmicRow, bool) {
	hw := s.env.flavor.hw()
	if strings.Contains(joined, "wmimonitorbasicdisplayparams") {
		rows := make([]wmicRow, 0, len(hw.Monitors))
		for i := range hw.Monitors {
			m := &hw.Monitors[i]
			rows = append(rows, wmicRow{fields: map[string]string{
				"Active":                   "True",
				"InstanceName":             m.PNPDeviceID + "_0",
				"MaxHorizontalImageSize":   strconv.Itoa(m.WidthCM),
				"MaxVerticalImageSize":     strconv.Itoa(m.HeightCM),
				"VideoInputType":           "1",
				"SupportedDisplayFeatures": "Digital",
				"UserFriendlyName":         m.Name,
			}})
		}
		return []string{"InstanceName", "Active", "MaxHorizontalImageSize", "MaxVerticalImageSize"}, rows, true
	}
	if strings.Contains(joined, "wmimonitorid") {
		rows := make([]wmicRow, 0, len(hw.Monitors))
		for i := range hw.Monitors {
			m := &hw.Monitors[i]
			rows = append(rows, wmicRow{fields: map[string]string{
				"Active":           "True",
				"InstanceName":     m.PNPDeviceID + "_0",
				"ManufacturerName": m.Manufacturer,
				"ProductCodeID":    m.ProductCode,
				"SerialNumberID":   m.Serial,
				"UserFriendlyName": m.Name,
			}})
		}
		return []string{"InstanceName", "ManufacturerName", "UserFriendlyName", "SerialNumberID", "Active"}, rows, true
	}
	rows := make([]wmicRow, 0, len(hw.Monitors))
	for i := range hw.Monitors {
		m := &hw.Monitors[i]
		rows = append(rows, wmicRow{fields: map[string]string{
			"Availability":        "3",
			"Caption":             m.Name,
			"DeviceID":            fmt.Sprintf("DesktopMonitor%d", i+1),
			"MonitorManufacturer": m.Manufacturer,
			"MonitorType":         m.Name,
			"Name":                m.Name,
			"PNPDeviceID":         m.PNPDeviceID,
			"ScreenHeight":        strconv.Itoa(m.ResY),
			"ScreenWidth":         strconv.Itoa(m.ResX),
			"Status":              "OK",
		}})
	}
	return []string{"DeviceID", "Name", "ScreenWidth", "ScreenHeight", "Status"}, rows, true
}

func (s *cmdSession) wmiProcessRows() ([]string, []wmicRow, bool) {
	procs := s.winProcs()
	rows := make([]wmicRow, 0, len(procs))
	for _, p := range procs {
		pid := strconv.Itoa(p.pid)
		rows = append(rows, wmicRow{fields: map[string]string{
			"Name": p.name, "ProcessId": pid, "Handle": pid,
			"ParentProcessId": strconv.Itoa(p.ppid), "CommandLine": p.args,
		}})
	}
	return []string{"Name", "ProcessId", "ParentProcessId"}, rows, true
}

func (s *cmdSession) wmiCPURows() ([]string, []wmicRow, bool) {
	fl := s.env.flavor
	hw := fl.hw()
	archCode := "9" // x64
	if fl.Arch == "i386" {
		archCode = "0"
	}
	sockets := max(hw.Sockets, 1)
	coresPerSocket := max(fl.CPUCores/sockets, 1)
	logicalPerSocket := max(hw.LogicalProcs/sockets, coresPerSocket)
	rows := make([]wmicRow, 0, sockets)
	_, _, busy := s.fsys.Workload().Snapshot()
	for i := range sockets {
		rows = append(rows, wmicRow{fields: map[string]string{
			"AddressWidth": func() string {
				if fl.Arch == "i386" {
					return "32"
				}
				return "64"
			}(),
			"Architecture":              archCode,
			"Caption":                   fl.CPUDesc,
			"CurrentClockSpeed":         strconv.Itoa(hw.ClockMHz),
			"DeviceID":                  fmt.Sprintf("CPU%d", i),
			"L2CacheSize":               strconv.Itoa(hw.L2CacheKB),
			"L3CacheSize":               strconv.Itoa(hw.L3CacheKB),
			"LoadPercentage":            strconv.Itoa(max(4, int(busy*100))),
			"Manufacturer":              "GenuineIntel",
			"MaxClockSpeed":             strconv.Itoa(hw.ClockMHz),
			"Name":                      fl.CPUName,
			"NumberOfCores":             strconv.Itoa(coresPerSocket),
			"NumberOfLogicalProcessors": strconv.Itoa(logicalPerSocket),
			"ProcessorId":               hw.ProcessorID,
			"SocketDesignation":         hw.SocketName,
			"Status":                    "OK",
		}})
	}
	return []string{"Name", "NumberOfCores", "NumberOfLogicalProcessors", "MaxClockSpeed"}, rows, true
}

func (s *cmdSession) wmiMemoryRows(joined string) ([]string, []wmicRow, bool) {
	hw := s.env.flavor.hw()
	if strings.Contains(joined, "memphysical") || strings.Contains(joined, "physicalmemoryarray") {
		rows := []wmicRow{{fields: map[string]string{
			"MaxCapacity":   strconv.FormatInt((hw.TotalRAMBytes*2)/1024, 10),
			"MemoryDevices": strconv.Itoa(max(len(hw.DIMMs)*2, 4)),
			"Tag":           "Physical Memory Array 0",
			"Use":           "3",
		}}}
		return []string{"MaxCapacity", "MemoryDevices", "Tag"}, rows, true
	}
	rows := make([]wmicRow, 0, len(hw.DIMMs))
	for i, d := range hw.DIMMs {
		rows = append(rows, wmicRow{fields: map[string]string{
			"BankLabel":            fmt.Sprintf("BANK %d", i),
			"Capacity":             strconv.FormatInt(d.CapacityBytes, 10),
			"ConfiguredClockSpeed": strconv.Itoa(d.SpeedMHz),
			"DeviceLocator":        d.Locator,
			"FormFactor":           "8",
			"Manufacturer":         d.Manufacturer,
			"MemoryType":           d.MemoryType,
			"PartNumber":           d.PartNumber,
			"SerialNumber":         d.SerialNumber,
			"SMBIOSMemoryType":     strconv.Itoa(d.SMBIOSType),
			"Speed":                strconv.Itoa(d.SpeedMHz),
			"Tag":                  fmt.Sprintf("Physical Memory %d", i),
		}})
	}
	return []string{"DeviceLocator", "Capacity", "Speed", "Manufacturer", "PartNumber"}, rows, true
}

func (s *cmdSession) wmiComputerSystemRows() ([]string, []wmicRow, bool) {
	fl := s.env.flavor
	hw := fl.hw()
	rows := []wmicRow{{fields: map[string]string{
		"Caption":                   s.env.Config.Hostname,
		"DNSHostName":               s.env.Config.Hostname,
		"Domain":                    s.env.Config.Domain,
		"HypervisorPresent":         "FALSE",
		"Manufacturer":              fl.Manufacturer,
		"Model":                     fl.Model,
		"Name":                      s.env.Config.Hostname,
		"NumberOfLogicalProcessors": strconv.Itoa(hw.LogicalProcs),
		"NumberOfProcessors":        strconv.Itoa(max(hw.Sockets, 1)),
		"PartOfDomain":              "FALSE",
		"SystemType":                fl.SystemType,
		"TotalPhysicalMemory":       strconv.FormatInt(hw.TotalRAMBytes, 10),
		"UserName":                  strings.ToUpper(s.env.Config.Hostname) + `\` + s.fsys.User,
	}}}
	return []string{"Domain", "Manufacturer", "Model", "Name", "NumberOfProcessors", "TotalPhysicalMemory"}, rows, true
}

func (s *cmdSession) wmiBIOSRows() ([]string, []wmicRow, bool) {
	fl := s.env.flavor
	hw := fl.hw()
	rows := []wmicRow{{fields: map[string]string{
		"Caption":           fl.BIOSVersion,
		"Manufacturer":      hw.BIOSVendor,
		"Name":              fl.BIOSVersion,
		"ReleaseDate":       hw.BIOSReleaseDate,
		"SerialNumber":      hw.SystemSerial,
		"SMBIOSBIOSVersion": fl.BIOSVersion,
		"Status":            "OK",
		"Version":           fl.BIOSVersion,
	}}}
	return []string{"Manufacturer", "SMBIOSBIOSVersion", "SerialNumber", "ReleaseDate"}, rows, true
}

func (s *cmdSession) wmiBaseBoardRows() ([]string, []wmicRow, bool) {
	hw := s.env.flavor.hw()
	rows := []wmicRow{{fields: map[string]string{
		"Manufacturer": hw.BaseBoardMfg,
		"Product":      hw.BaseBoardProduct,
		"SerialNumber": hw.BaseBoardSerial,
		"Status":       "OK",
		"Tag":          "Base Board",
		"Version":      "1.0",
	}}}
	return []string{"Manufacturer", "Product", "SerialNumber", "Version"}, rows, true
}

func (s *cmdSession) wmiCSProductRows() ([]string, []wmicRow, bool) {
	fl := s.env.flavor
	hw := fl.hw()
	rows := []wmicRow{{fields: map[string]string{
		"Caption":           "Computer System Product",
		"IdentifyingNumber": hw.SystemSerial,
		"Name":              fl.Model,
		"UUID":              hw.SystemUUID,
		"Vendor":            fl.Manufacturer,
		"Version":           "1.0",
	}}}
	return []string{"Vendor", "Name", "IdentifyingNumber", "UUID"}, rows, true
}

func (s *cmdSession) wmiNICRows() ([]string, []wmicRow, bool) {
	fl := s.env.flavor
	hw := fl.hw()
	connID := "Ethernet"
	if fl.UseXPApache {
		connID = "Local Area Connection"
	}
	macColons := strings.ReplaceAll(fl.MAC, "-", ":")
	rows := []wmicRow{{fields: map[string]string{
		"AdapterType":         "Ethernet 802.3",
		"Caption":             "[00000001] " + fl.NICDesc,
		"Description":         fl.NICDesc,
		"DeviceID":            "1",
		"IPEnabled":           "TRUE",
		"IPAddress":           fmt.Sprintf("{%q}", s.env.Config.IPv4),
		"MACAddress":          macColons,
		"Manufacturer":        strings.Split(fl.NICDesc, " ")[0],
		"Name":                fl.NICDesc,
		"NetConnectionID":     connID,
		"NetConnectionStatus": "2",
		"PhysicalAdapter":     "TRUE",
		"PNPDeviceID":         hw.NICPNPDeviceID,
		"Speed":               strconv.FormatInt(hw.NICSpeedBps, 10),
	}}}
	return []string{"Name", "MACAddress", "NetConnectionID", "Speed", "NetConnectionStatus"}, rows, true
}

func (s *cmdSession) wmiSoundRows() ([]string, []wmicRow, bool) {
	hw := s.env.flavor.hw()
	if hw.SoundDevice == "" {
		return []string{"Name", "Status"}, nil, true
	}
	rows := []wmicRow{{fields: map[string]string{
		"Caption":      hw.SoundDevice,
		"Manufacturer": strings.Split(hw.SoundDevice, " ")[0],
		"Name":         hw.SoundDevice,
		"ProductName":  hw.SoundDevice,
		"Status":       "OK",
	}}}
	return []string{"Name", "Manufacturer", "Status"}, rows, true
}

func (s *cmdSession) wmiPnPRows() ([]string, []wmicRow, bool) {
	fl := s.env.flavor
	hw := fl.hw()
	var rows []wmicRow
	for i := range hw.Adapters {
		a := &hw.Adapters[i]
		rows = append(rows, wmicRow{fields: map[string]string{
			"Class": "Display", "Name": a.Name, "DeviceID": a.PNPDeviceID, "Status": "OK",
		}})
	}
	for i := range hw.Monitors {
		m := &hw.Monitors[i]
		rows = append(rows, wmicRow{fields: map[string]string{
			"Class": "Monitor", "Name": m.Name, "DeviceID": m.PNPDeviceID, "Status": "OK",
		}})
	}
	rows = append(rows,
		wmicRow{fields: map[string]string{
			"Class": "Processor", "Name": fl.CPUName, "DeviceID": `ACPI\GENUINEINTEL_-_INTEL64\0`, "Status": "OK",
		}},
		wmicRow{fields: map[string]string{
			"Class": "Net", "Name": fl.NICDesc, "DeviceID": hw.NICPNPDeviceID, "Status": "OK",
		}},
		wmicRow{fields: map[string]string{
			"Class": "DiskDrive", "Name": fl.DiskModel, "DeviceID": fl.DiskPath, "Status": "OK",
		}},
	)
	if hw.SoundDevice != "" {
		rows = append(rows, wmicRow{fields: map[string]string{
			"Class": "Media", "Name": hw.SoundDevice, "DeviceID": `HDAUDIO\FUNC_01&VEN_10EC\4&1A2B3C&0&0001`, "Status": "OK",
		}})
	}
	return []string{"Status", "Class", "Name", "DeviceID"}, rows, true
}

func (s *cmdSession) wmiOSRows() ([]string, []wmicRow, bool) {
	fl := s.env.flavor
	hw := fl.hw()
	osArch := "64-bit"
	if fl.Arch == "i386" {
		osArch = "32-bit"
	}
	totVirtKB := (hw.TotalRAMBytes + hw.PageFileBytes) / 1024
	freeVirtKB := (hw.AvailRAMBytes + hw.PageFileBytes) / 1024
	rows := []wmicRow{{fields: map[string]string{
		"BuildNumber":            fl.BuildNumber,
		"Caption":                fl.OSName,
		"CSName":                 s.env.Config.Hostname,
		"FreePhysicalMemory":     strconv.FormatInt(hw.AvailRAMBytes/1024, 10),
		"FreeVirtualMemory":      strconv.FormatInt(freeVirtKB, 10),
		"InstallDate":            fl.InstallDate,
		"LastBootUpTime":         s.env.BootTime.Format("20060102150405.000000+000"),
		"OSArchitecture":         osArch,
		"SerialNumber":           fl.ProductID,
		"SystemDirectory":        fl.WinDir + `\system32`,
		"TotalVirtualMemorySize": strconv.FormatInt(totVirtKB, 10),
		"TotalVisibleMemorySize": strconv.FormatInt(hw.TotalRAMBytes/1024, 10),
		"Version":                fl.VersionFull,
		"WindowsDirectory":       fl.WinDir,
	}}}
	return []string{"Caption", "Version", "OSArchitecture", "TotalVisibleMemorySize", "FreePhysicalMemory"}, rows, true
}

func (s *cmdSession) wmiNetUseRows() ([]string, []wmicRow, bool) {
	dav, ok := s.webDAV()
	if !ok {
		return []string{"LocalName", "RemotePath", "UserName", "Status"}, nil, true
	}
	rows := []wmicRow{{fields: map[string]string{
		"LocalName":  "Z:",
		"RemotePath": dav.WinUNC,
		"UserName":   dav.User,
		"Status":     "OK",
	}}}
	return []string{"LocalName", "RemotePath", "UserName", "Status"}, rows, true
}

func (s *cmdSession) wmiDiskDriveRows() ([]string, []wmicRow, bool) {
	fl := s.env.flavor
	partCount := "3"
	if fl.PartitionStyle == "MBR" {
		partCount = "1"
	}
	ifaceType := "SCSI"
	if fl.DiskType == "SATA" {
		ifaceType = "IDE"
	}
	rows := []wmicRow{{fields: map[string]string{
		"Caption":       fl.DiskModel,
		"DeviceID":      `\\.\PHYSICALDRIVE0`,
		"InterfaceType": ifaceType,
		"MediaType":     "Fixed hard disk media",
		"Model":         fl.DiskModel,
		"Name":          `\\.\PHYSICALDRIVE0`,
		"Partitions":    partCount,
		"SerialNumber":  fl.DiskSerial,
		"Size":          strconv.FormatInt(fl.DiskSizeBytes, 10),
		"Status":        "OK",
	}}}
	return []string{"DeviceID", "InterfaceType", "Model", "Partitions", "Size", "Status"}, rows, true
}

func (s *cmdSession) wmiPartitionRows() ([]string, []wmicRow, bool) {
	fl := s.env.flavor
	if fl.PartitionStyle == "MBR" {
		rows := []wmicRow{{fields: map[string]string{
			"BootPartition":  "TRUE",
			"Caption":        "Disk #0, Partition #0",
			"DeviceID":       "Disk #0, Partition #0",
			"DiskIndex":      "0",
			"Index":          "0",
			"Name":           "Disk #0, Partition #0",
			"Size":           strconv.FormatInt(fl.CPartSizeBytes, 10),
			"StartingOffset": "32256",
			"Type":           "Installable File System",
		}}}
		return []string{"BootPartition", "DeviceID", "DiskIndex", "Index", "Size", "Type"}, rows, true
	}
	recOff := cOffsetBytes + fl.CPartSizeBytes
	rows := []wmicRow{
		{fields: map[string]string{
			"BootPartition": "TRUE", "Caption": "Disk #0, Partition #0", "DeviceID": "Disk #0, Partition #0",
			"DiskIndex": "0", "Index": "0", "Name": "Disk #0, Partition #0",
			"Size": strconv.FormatInt(efiPartBytes, 10), "StartingOffset": strconv.FormatInt(efiOffsetBytes, 10), "Type": "GPT: System",
		}},
		{fields: map[string]string{
			"BootPartition": "FALSE", "Caption": "Disk #0, Partition #1", "DeviceID": "Disk #0, Partition #1",
			"DiskIndex": "0", "Index": "1", "Name": "Disk #0, Partition #1",
			"Size": strconv.FormatInt(fl.CPartSizeBytes, 10), "StartingOffset": strconv.FormatInt(cOffsetBytes, 10), "Type": "GPT: Basic Data",
		}},
		{fields: map[string]string{
			"BootPartition": "FALSE", "Caption": "Disk #0, Partition #2", "DeviceID": "Disk #0, Partition #2",
			"DiskIndex": "0", "Index": "2", "Name": "Disk #0, Partition #2",
			"Size": strconv.FormatInt(recPartBytes, 10), "StartingOffset": strconv.FormatInt(recOff, 10), "Type": "GPT: Unknown",
		}},
	}
	return []string{"BootPartition", "DeviceID", "DiskIndex", "Index", "Size", "Type"}, rows, true
}

func (s *cmdSession) wmiVolumeRows() ([]string, []wmicRow, bool) {
	fl := s.env.flavor
	rows := []wmicRow{{fields: map[string]string{
		"Capacity": strconv.FormatInt(fl.CPartSizeBytes, 10), "Caption": `C:\`, "DeviceID": fl.CVolumeGUID,
		"DriveLetter": "C:", "DriveType": "3", "FileSystem": "NTFS",
		"FreeSpace": strconv.FormatInt(fl.CFreeBytes, 10), "Label": "", "Name": `C:\`,
	}}}
	if fl.PartitionStyle == "GPT" {
		rows = append(rows,
			wmicRow{fields: map[string]string{
				"Capacity": strconv.FormatInt(efiPartBytes, 10), "Caption": efiVolumeGUID, "DeviceID": efiVolumeGUID,
				"DriveLetter": "", "DriveType": "3", "FileSystem": "FAT32",
				"FreeSpace": strconv.FormatInt(efiFreeBytes, 10), "Label": "SYSTEM", "Name": efiVolumeGUID,
			}},
			wmicRow{fields: map[string]string{
				"Capacity": strconv.FormatInt(recPartBytes, 10), "Caption": recVolumeGUID, "DeviceID": recVolumeGUID,
				"DriveLetter": "", "DriveType": "3", "FileSystem": "NTFS",
				"FreeSpace": strconv.FormatInt(recFreeBytes, 10), "Label": "Recovery", "Name": recVolumeGUID,
			}},
		)
	}
	return []string{"Capacity", "DriveLetter", "FileSystem", "FreeSpace", "Label", "DeviceID"}, rows, true
}

func (s *cmdSession) wmiLogicalDiskRows() ([]string, []wmicRow, bool) {
	fl := s.env.flavor
	rows := []wmicRow{{fields: map[string]string{
		"Caption": "C:", "Description": "Local Fixed Disk", "DeviceID": "C:", "DriveType": "3",
		"FileSystem": "NTFS", "FreeSpace": strconv.FormatInt(fl.CFreeBytes, 10), "Name": "C:",
		"ProviderName": "", "Size": strconv.FormatInt(fl.CPartSizeBytes, 10), "VolumeName": "",
		"VolumeSerialNumber": fl.VolSerialNoDash,
	}}}
	if dav, ok := s.webDAV(); ok {
		rows = append(rows, wmicRow{fields: map[string]string{
			"Caption": "Z:", "Description": "Network Connection", "DeviceID": "Z:", "DriveType": "4",
			"FileSystem": "WebClient", "FreeSpace": strconv.FormatInt(zFreeBytes, 10), "Name": "Z:",
			"ProviderName": dav.WinUNC, "Size": strconv.FormatInt(zTotalBytes, 10),
			"VolumeName": "DocVault Storage", "VolumeSerialNumber": "7A2E9F04",
		}})
	}
	return []string{"DeviceID", "DriveType", "FileSystem", "FreeSpace", "ProviderName", "Size", "VolumeName"}, rows, true
}

// queryHardwareReg synthesizes read-only Windows hardware registry keys under
// HKLM\HARDWARE\DESCRIPTION, HKLM\HARDWARE\DEVICEMAP\VIDEO, and
// HKLM\SYSTEM\CurrentControlSet\{Control\Class,Enum\DISPLAY,Enum\PCI}.
func (s *cmdSession) queryHardwareReg(key, valName string) []winRegEntry {
	norm := normalizeRegKey(key)
	low := strings.ToLower(norm)
	fl := s.env.flavor
	hw := fl.hw()

	var all []winRegEntry
	switch {
	case strings.HasPrefix(low, `hkey_local_machine\hardware\description\system\centralprocessor`):
		cpuKey := `HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System\CentralProcessor\0`
		all = []winRegEntry{
			{Key: cpuKey, Value: "Identifier", Type: "REG_SZ", Data: fl.CPUDesc},
			{Key: cpuKey, Value: "ProcessorNameString", Type: "REG_SZ", Data: fl.CPUName},
			{Key: cpuKey, Value: "VendorIdentifier", Type: "REG_SZ", Data: "GenuineIntel"},
			{Key: cpuKey, Value: "~MHz", Type: "REG_DWORD", Data: fmt.Sprintf("0x%x", hw.ClockMHz)},
		}
	case strings.HasPrefix(low, `hkey_local_machine\hardware\description\system\bios`):
		biosKey := `HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System\BIOS`
		all = []winRegEntry{
			{Key: biosKey, Value: "BaseBoardManufacturer", Type: "REG_SZ", Data: hw.BaseBoardMfg},
			{Key: biosKey, Value: "BaseBoardProduct", Type: "REG_SZ", Data: hw.BaseBoardProduct},
			{Key: biosKey, Value: "BIOSVendor", Type: "REG_SZ", Data: hw.BIOSVendor},
			{Key: biosKey, Value: "BIOSVersion", Type: "REG_SZ", Data: fl.BIOSVersion},
			{Key: biosKey, Value: "SystemManufacturer", Type: "REG_SZ", Data: fl.Manufacturer},
			{Key: biosKey, Value: "SystemProductName", Type: "REG_SZ", Data: fl.Model},
		}
	case strings.HasPrefix(low, `hkey_local_machine\hardware\devicemap\video`):
		vidKey := `HKEY_LOCAL_MACHINE\HARDWARE\DEVICEMAP\VIDEO`
		for i := range hw.Adapters {
			all = append(all, winRegEntry{
				Key:   vidKey,
				Value: fmt.Sprintf(`\Device\Video%d`, i),
				Type:  "REG_SZ",
				Data:  fmt.Sprintf(`\Registry\Machine\System\CurrentControlSet\Control\Video\{4D36E968-E325-11CE-BFC1-08002BE10318}\000%d`, i),
			})
		}
	case strings.Contains(low, `{4d36e968-e325-11ce-bfc1-08002be10318}`):
		for i := range hw.Adapters {
			a := &hw.Adapters[i]
			sub := fmt.Sprintf(`HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\%04d`, i)
			if strings.HasSuffix(low, fmt.Sprintf(`\%04d`, i)) ||
				strings.HasSuffix(low, `{4d36e968-e325-11ce-bfc1-08002be10318}`) {
				all = append(all,
					winRegEntry{Key: sub, Value: "DriverDesc", Type: "REG_SZ", Data: a.Name},
					winRegEntry{Key: sub, Value: "DriverVersion", Type: "REG_SZ", Data: a.DriverVersion},
					winRegEntry{Key: sub, Value: "HardwareInformation.AdapterString", Type: "REG_SZ", Data: a.ChipType},
					winRegEntry{Key: sub, Value: "HardwareInformation.qwMemorySize", Type: "REG_QWORD", Data: fmt.Sprintf("0x%x", a.AdapterRAM)},
				)
			}
		}
	case strings.HasPrefix(low, `hkey_local_machine\system\currentcontrolset\enum\display`):
		for i := range hw.Monitors {
			m := &hw.Monitors[i]
			sub := `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Enum\` + m.PNPDeviceID
			all = append(all,
				winRegEntry{Key: sub, Value: "DeviceDesc", Type: "REG_SZ", Data: m.Name},
				winRegEntry{Key: sub, Value: "Mfg", Type: "REG_SZ", Data: m.Manufacturer},
				winRegEntry{Key: sub, Value: "Class", Type: "REG_SZ", Data: "Monitor"},
			)
		}
	case strings.HasPrefix(low, `hkey_local_machine\system\currentcontrolset\enum\pci`):
		for i := range hw.Adapters {
			a := &hw.Adapters[i]
			if strings.HasPrefix(a.PNPDeviceID, `PCI\`) {
				sub := `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Enum\` + a.PNPDeviceID
				all = append(all,
					winRegEntry{Key: sub, Value: "DeviceDesc", Type: "REG_SZ", Data: a.Name},
					winRegEntry{Key: sub, Value: "Class", Type: "REG_SZ", Data: "Display"},
				)
			}
		}
		if strings.HasPrefix(hw.NICPNPDeviceID, `PCI\`) {
			sub := `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Enum\` + hw.NICPNPDeviceID
			all = append(all,
				winRegEntry{Key: sub, Value: "DeviceDesc", Type: "REG_SZ", Data: fl.NICDesc},
				winRegEntry{Key: sub, Value: "Class", Type: "REG_SZ", Data: "Net"},
			)
		}
	default:
		return nil
	}
	if valName == "" {
		return all
	}
	var filtered []winRegEntry
	for _, e := range all {
		if strings.EqualFold(e.Value, valName) {
			filtered = append(filtered, e)
		}
	}
	return filtered
}
