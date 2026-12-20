package solaris11

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// GPUProcess describes a resident GPU compute process shown in nvidia-smi.
type GPUProcess struct {
	Name   string
	PID    int
	MemMiB int
}

// GPUConfig describes a simulated NVIDIA GPU exposed by NewNvidiaSMICommand.
type GPUConfig struct {
	Name           string // e.g. "NVIDIA L4" or "NVIDIA RTX PRO 6000 Blackwell Workstation Edition"
	UUID           string // e.g. "GPU-8a2c4f1e-9b0a-4d1c-9e42-3a6b5f81d204"
	PCIID          string // e.g. "00000000:01:00.0"
	PCIDeviceID    string // e.g. "0x2BB110DE"
	DriverVersion  string // e.g. "570.124.06" or "620.73.04"
	CUDAVersion    string // e.g. "12.8" or "13.5"
	Architecture   string // e.g. "Blackwell", "Ada Lovelace"
	VBIOSVersion   string // e.g. "98.02.81.00.07"
	ComputeCap     string // e.g. "12.0", "8.9"
	Serial         string // e.g. "1794725110078"
	PState         string // e.g. "P1" (defaults to "P0")
	DriverModel    string // Windows only: "WDDM" or "TCC" (replaces Linux Persistence-M column)
	ECCMode        string // Optional override: e.g. "Off" (GeForce) or "0" (datacenter ECC)
	MemoryMiB      int    // e.g. 97887
	PowerCapW      int    // e.g. 500
	FanPct         int    // >=0 shows "64%", <0 shows "N/A"
	IdleTempC      int    // defaults to 34
	IdlePowerW     int    // defaults to 14
	IdleMemUsedMiB int    // defaults to 12
	IdleUtilPct    int    // defaults to 0
	IdleMemUtilPct int    // defaults to utilPct/2
	IdleProcesses  []GPUProcess
	ReservedMiB    int // memory the driver keeps, neither used nor free
	PersistenceOn  bool
	DisplayActive  bool
	HasFan         bool
}

// NewNvidiaSMICommand returns a native nvidia-smi command handler that renders
// realistic NVIDIA GPU tables, -L, --query-gpu, and -q outputs, dynamically
// reflecting any running background shell jobs as GPU compute processes.
func NewNvidiaSMICommand(cfg GPUConfig) shell.Command {
	if cfg.Name == "" {
		cfg.Name = "NVIDIA L4"
	}
	if cfg.UUID == "" {
		cfg.UUID = "GPU-8a2c4f1e-9b0a-4d1c-9e42-3a6b5f81d204"
	}
	if cfg.PCIID == "" {
		cfg.PCIID = "00000000:01:00.0"
	}
	if cfg.DriverVersion == "" {
		cfg.DriverVersion = "570.124.06"
	}
	if cfg.CUDAVersion == "" {
		cfg.CUDAVersion = "12.8"
	}
	if cfg.MemoryMiB <= 0 {
		cfg.MemoryMiB = 24576
	}
	if cfg.PowerCapW <= 0 {
		cfg.PowerCapW = 72
	}
	if cfg.PState == "" {
		cfg.PState = "P0"
	}
	return func(_ context.Context, p *shell.Proc) int {
		return runNvidiaSMI(p, cfg)
	}
}

func runNvidiaSMI(proc *shell.Proc, cfg GPUConfig) int {
	listOnly := false
	detailed := false
	queryFields, queryApps, formatSpec := "", "", ""
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-L" || arg == "--list-gpus":
			listOnly = true
		case arg == "-q" || arg == "--query":
			detailed = true
		case strings.HasPrefix(arg, "--query-gpu="):
			queryFields = strings.TrimPrefix(arg, "--query-gpu=")
		case arg == "--query-gpu" && i+1 < len(proc.Args):
			i++
			queryFields = proc.Args[i]
		case strings.HasPrefix(arg, "--query-compute-apps="):
			queryApps = strings.TrimPrefix(arg, "--query-compute-apps=")
		case strings.HasPrefix(arg, "--format="):
			formatSpec = strings.TrimPrefix(arg, "--format=")
		case arg == "--format" && i+1 < len(proc.Args):
			i++
			formatSpec = proc.Args[i]
		default:
		}
	}

	jobs := proc.Sh.Jobs()
	vprocs := shell.ListProcs(proc.Sh.FS)
	type gpuProc struct {
		cmd    string
		pid    int
		memMiB int
	}
	seenPID := make(map[int]bool)
	var active []gpuProc
	for _, ip := range cfg.IdleProcesses {
		seenPID[ip.PID] = true
		active = append(active, gpuProc{pid: ip.PID, cmd: ip.Name, memMiB: ip.MemMiB})
	}
	var userJobs int
	for _, vp := range vprocs {
		if !seenPID[vp.PID] {
			seenPID[vp.PID] = true
			active = append(active, gpuProc{pid: vp.PID, cmd: vp.Args})
			userJobs++
		}
	}
	for _, job := range jobs {
		if !seenPID[job.PID] {
			seenPID[job.PID] = true
			active = append(active, gpuProc{pid: job.PID, cmd: job.Cmd})
			userJobs++
		}
	}
	utilPct := cfg.IdleUtilPct
	memUtilPct := cfg.IdleMemUtilPct
	memUsed := cfg.IdleMemUsedMiB
	if memUsed == 0 {
		memUsed = 12
	}
	tempC := cfg.IdleTempC
	if tempC == 0 {
		tempC = 34
	}
	powerW := cfg.IdlePowerW
	if powerW == 0 {
		powerW = 14
	}
	if userJobs > 0 {
		utilPct = max(utilPct, 97)
		memUsed = max(memUsed, max(cfg.MemoryMiB*3/4, 4096))
		tempC = max(tempC, 68)
		powerW = max(powerW, max(cfg.PowerCapW-4, 40))
	}
	if memUtilPct == 0 && utilPct > 0 {
		memUtilPct = utilPct / 2
	}

	if listOnly {
		proc.Printf("GPU 0: %s (UUID: %s)\n", cfg.Name, cfg.UUID)
		return 0
	}
	if queryFields != "" {
		return printNvidiaQuery(proc, cfg, queryFields, formatSpec, utilPct, memUtilPct, memUsed, tempC, powerW)
	}
	if queryApps != "" {
		var cols []string
		for f := range strings.SplitSeq(queryApps, ",") {
			cols = append(cols, strings.TrimSpace(f))
		}
		unit := " MiB"
		if strings.Contains(formatSpec, "nounits") {
			unit = ""
		}
		if !strings.Contains(formatSpec, "noheader") {
			head := slices.Clone(cols)
			for i, c := range head {
				if c == "used_memory" || c == "used_gpu_memory" {
					head[i] = "used_gpu_memory [MiB]"
				}
			}
			proc.Printf("%s\n", strings.Join(head, ", "))
		}
		for _, a := range active {
			vals := make([]string, len(cols))
			for i, c := range cols {
				switch c {
				case "pid":
					vals[i] = strconv.Itoa(a.pid)
				case "process_name", "name":
					vals[i] = a.cmd
				case "used_memory", "used_gpu_memory":
					mib := a.memMiB
					if mib <= 0 {
						mib = memUsed
					}
					vals[i] = strconv.Itoa(mib) + unit
				case "gpu_uuid":
					vals[i] = cfg.UUID
				case "gpu_name":
					vals[i] = cfg.Name
				default:
					vals[i] = "[N/A]"
				}
			}
			proc.Printf("%s\n", strings.Join(vals, ", "))
		}
		return 0
	}
	isDriver600Plus := len(cfg.DriverVersion) > 0 && cfg.DriverVersion[0] >= '6'
	if detailed {
		proc.Printf("\n==============NVSMI LOG==============\n\n")
		proc.Printf("Timestamp                                 : %s\n", time.Now().UTC().Format(time.ANSIC))
		proc.Printf("Driver Version                            : %s\n", cfg.DriverVersion)
		proc.Printf("CUDA Version                              : %s\n", cfg.CUDAVersion)
		if isDriver600Plus {
			proc.Printf("KMD Version                               : %s\n", cfg.DriverVersion)
			proc.Printf("CUDA UMD Version                          : %s\n", cfg.CUDAVersion)
		}
		proc.Printf("\nAttached GPUs                             : 1\n")
		proc.Printf("GPU %s\n", cfg.PCIID)
		proc.Printf("    Product Name                          : %s\n", cfg.Name)
		if cfg.Architecture != "" {
			proc.Printf("    Product Architecture                  : %s\n", cfg.Architecture)
		}
		if cfg.DriverModel != "" {
			proc.Printf("    Driver Model\n")
			proc.Printf("        Current                           : %s\n", cfg.DriverModel)
			proc.Printf("        Pending                           : %s\n", cfg.DriverModel)
		} else if cfg.PersistenceOn {
			proc.Printf("    Persistence Mode                      : Enabled\n")
		} else {
			proc.Printf("    Persistence Mode                      : Disabled\n")
		}
		if cfg.Serial != "" {
			proc.Printf("    Serial Number                         : %s\n", cfg.Serial)
		}
		proc.Printf("    GPU UUID                              : %s\n", cfg.UUID)
		if cfg.VBIOSVersion != "" {
			proc.Printf("    VBIOS Version                         : %s\n", cfg.VBIOSVersion)
		}
		if cfg.PCIDeviceID != "" {
			proc.Printf("    PCI\n")
			proc.Printf("        Device Id                         : %s\n", cfg.PCIDeviceID)
			proc.Printf("        Bus Id                            : %s\n", cfg.PCIID)
		}
		proc.Printf("    FB Memory Usage\n")
		proc.Printf("        Total                             : %d MiB\n", cfg.MemoryMiB)
		proc.Printf("        Used                              : %d MiB\n", memUsed)
		proc.Printf("        Free                              : %d MiB\n", max(cfg.MemoryMiB-memUsed-cfg.ReservedMiB, 0))
		proc.Printf("    Utilization\n")
		proc.Printf("        Gpu                               : %d %%\n", utilPct)
		proc.Printf("        Memory                            : %d %%\n", memUtilPct)
		return 0
	}

	displayName := cfg.Name
	if len(displayName) > 27 {
		displayName = displayName[:24] + "..."
	}
	modeHdr := "Persistence-M"
	modeVal := "Off"
	if cfg.PersistenceOn {
		modeVal = "On "
	}
	if cfg.DriverModel != "" {
		modeHdr = "TCC/WDDM"
		modeVal = cfg.DriverModel
	}
	dispA := "Off"
	if cfg.DisplayActive {
		dispA = " On"
	}
	fanStr := "N/A"
	if cfg.HasFan {
		fanStr = strconv.Itoa(cfg.FanPct) + "%"
	}
	eccVal := "0"
	if isDriver600Plus {
		eccVal = "Off"
	}
	if cfg.ECCMode != "" {
		eccVal = cfg.ECCMode
	}

	proc.Printf("%s       \n", time.Now().UTC().Format(time.ANSIC))
	proc.Printf("+-----------------------------------------------------------------------------------------+\n")
	if isDriver600Plus {
		proc.Printf("| NVIDIA-SMI %-14s         KMD Version: %-13s CUDA UMD Version: %-8s |\n",
			cfg.DriverVersion, cfg.DriverVersion, cfg.CUDAVersion)
	} else {
		proc.Printf("| NVIDIA-SMI %-22s Driver Version: %-14s CUDA Version: %-8s |\n",
			cfg.DriverVersion, cfg.DriverVersion, cfg.CUDAVersion)
	}
	proc.Printf("+-----------------------------------------+------------------------+----------------------+\n")
	proc.Printf("| GPU  Name                 %13s | Bus-Id          Disp.A | Volatile Uncorr. ECC |\n", modeHdr)
	proc.Printf("| Fan  Temp   Perf          Pwr:Usage/Cap |           Memory-Usage | GPU-Util  Compute M. |\n")
	proc.Printf("|                                         |                        |               MIG M. |\n")
	proc.Printf("|=========================================+========================+======================|\n")
	proc.Printf("|   0  %-27s  %5s |   %s %s |                  %3s |\n", displayName, modeVal, cfg.PCIID, dispA, eccVal)
	proc.Printf("| %3s   %2dC    %-2s            %3dW /  %3dW | %7dMiB / %6dMiB |    %3d%%      Default |\n",
		fanStr, tempC, cfg.PState, powerW, cfg.PowerCapW, memUsed, cfg.MemoryMiB, utilPct)
	proc.Printf("|                                         |                        |                  N/A |\n")
	proc.Printf("+-----------------------------------------+------------------------+----------------------+\n\n")
	proc.Printf("+-----------------------------------------------------------------------------------------+\n")
	proc.Printf("| Processes:                                                                              |\n")
	pidW, nameW := 7, 41
	if isDriver600Plus { // room for seven-digit process IDs
		pidW, nameW = 13, 35
	}
	proc.Printf("|  GPU   GI   CI %*s   Type   %-*s  GPU Memory |\n", pidW+3, "PID", nameW-1, "Process name")
	proc.Printf("|        ID   ID                                                               Usage      |\n")
	proc.Printf("|=========================================================================================|\n")
	if len(active) == 0 {
		proc.Printf("|  No running processes found                                                             |\n")
	} else {
		for _, job := range active {
			name := job.cmd
			if len(name) > nameW {
				name = name[:nameW]
			}
			pmem := job.memMiB
			if pmem <= 0 {
				pmem = memUsed
			}
			proc.Printf("|    0   N/A  N/A   %*d      C   %-*s  %6dMiB |\n", pidW, job.pid, nameW, name, pmem)
		}
	}
	proc.Printf("+-----------------------------------------------------------------------------------------+\n")
	return 0
}

func printNvidiaQuery(p *shell.Proc, cfg GPUConfig, fields, formatSpec string, utilPct, memUtilPct, memUsed, tempC, powerW int) int {
	noHeader := strings.Contains(formatSpec, "noheader")
	noUnits := strings.Contains(formatSpec, "nounits")
	var cols []string
	for raw := range strings.SplitSeq(fields, ",") {
		if f := strings.TrimSpace(raw); f != "" {
			cols = append(cols, f)
		}
	}
	if !noHeader {
		p.Printf("%s\n", strings.Join(cols, ", "))
	}
	unit := func(val int, suffix string) string {
		if noUnits {
			return strconv.Itoa(val)
		}
		return strconv.Itoa(val) + " " + suffix
	}
	vals := make([]string, 0, len(cols))
	for _, col := range cols {
		switch col {
		case "index":
			vals = append(vals, "0")
		case "name", "gpu_name":
			vals = append(vals, cfg.Name)
		case "uuid", "gpu_uuid":
			vals = append(vals, cfg.UUID)
		case "pci.bus_id":
			vals = append(vals, cfg.PCIID)
		case "pci.device_id":
			if cfg.PCIDeviceID != "" {
				vals = append(vals, cfg.PCIDeviceID)
			} else {
				vals = append(vals, "[N/A]")
			}
		case "driver_version":
			vals = append(vals, cfg.DriverVersion)
		case "vbios_version":
			if cfg.VBIOSVersion != "" {
				vals = append(vals, cfg.VBIOSVersion)
			} else {
				vals = append(vals, "[N/A]")
			}
		case "compute_cap":
			if cfg.ComputeCap != "" {
				vals = append(vals, cfg.ComputeCap)
			} else {
				vals = append(vals, "[N/A]")
			}
		case "serial":
			if cfg.Serial != "" {
				vals = append(vals, cfg.Serial)
			} else {
				vals = append(vals, "[N/A]")
			}
		case "pstate":
			vals = append(vals, cfg.PState)
		case "persistence_mode":
			if cfg.PersistenceOn {
				vals = append(vals, "Enabled")
			} else {
				vals = append(vals, "Disabled")
			}
		case "fan.speed":
			if cfg.HasFan {
				vals = append(vals, unit(cfg.FanPct, "%"))
			} else {
				vals = append(vals, "[N/A]")
			}
		case "memory.total":
			vals = append(vals, unit(cfg.MemoryMiB, "MiB"))
		case "memory.used":
			vals = append(vals, unit(memUsed, "MiB"))
		case "memory.free":
			vals = append(vals, unit(max(cfg.MemoryMiB-memUsed-cfg.ReservedMiB, 0), "MiB"))
		case "utilization.gpu":
			vals = append(vals, unit(utilPct, "%"))
		case "utilization.memory":
			vals = append(vals, unit(memUtilPct, "%"))
		case "temperature.gpu":
			vals = append(vals, strconv.Itoa(tempC))
		case "power.draw", "power.draw.instant", "power.draw.average":
			vals = append(vals, strings.Replace(unit(powerW, "W"), strconv.Itoa(powerW), fmt.Sprintf("%d.%02d", powerW, time.Now().Unix()%89), 1))
		case "power.limit", "enforced.power.limit":
			vals = append(vals, strings.Replace(unit(cfg.PowerCapW, "W"), strconv.Itoa(cfg.PowerCapW), strconv.Itoa(cfg.PowerCapW)+".00", 1))
		case "timestamp":
			vals = append(vals, time.Now().UTC().Format("2006/01/02 15:04:05.000"))
		case "ecc.mode.current":
			if cfg.ECCMode == "Off" {
				vals = append(vals, "Disabled")
			} else {
				vals = append(vals, "[N/A]")
			}
		case "count":
			vals = append(vals, "1")
		default:
			vals = append(vals, "[N/A]")
		}
	}
	p.Printf("%s\n", strings.Join(vals, ", "))
	return 0
}

func runSubCommand(ctx context.Context, p *shell.Proc, args []string) int {
	if len(args) == 0 {
		return 0
	}
	quoted := make([]string, 0, len(args))
	for _, a := range args {
		quoted = append(quoted, shellQuote(a))
	}
	sub := shell.New(p.Sh.FS, p.PID, p.Sh.Dir, p.Env)
	sub.Cmds = p.Sh.Cmds
	sub.Unknown = p.Sh.Unknown
	sub.OnUnsupported = p.Sh.OnUnsupported
	sub.Stdin, sub.Stdout, sub.Stderr = p.Stdin, p.Stdout, p.Stderr
	return sub.RunCommand(ctx, strings.Join(quoted, " "))
}

func registerDetachedProc(p *shell.Proc, subArgs []string) {
	if len(subArgs) == 0 {
		return
	}
	cmdLine := strings.Join(subArgs, " ")
	if cmdName := shell.ExtractCmdName(cmdLine); shell.IsLingeringCommand(cmdName) {
		shell.RegisterProc(p.Sh.FS, shell.VirtualProc{
			PPID: 1,
			User: p.Sh.FS.User,
			Cmd:  cmdName,
			Args: cmdLine,
		})
	}
}

func cmdSetsid(ctx context.Context, p *shell.Proc) int {
	i := 1
	for i < len(p.Args) && strings.HasPrefix(p.Args[i], "-") {
		if p.Args[i] == "--" {
			i++
			break
		}
		i++
	}
	if i >= len(p.Args) {
		p.Errorf("setsid: not enough arguments")
		return 1
	}
	registerDetachedProc(p, p.Args[i:])
	return runSubCommand(ctx, p, p.Args[i:])
}

func cmdNice(ctx context.Context, p *shell.Proc) int {
	i := 1
	for i < len(p.Args) && strings.HasPrefix(p.Args[i], "-") {
		arg := p.Args[i]
		if arg == "--" {
			i++
			break
		}
		if (arg == "-n" || arg == "--adjustment") && i+1 < len(p.Args) {
			i += 2
			continue
		}
		i++
	}
	if i >= len(p.Args) {
		p.Printf("0\n")
		return 0
	}
	return runSubCommand(ctx, p, p.Args[i:])
}

func cmdIonice(ctx context.Context, p *shell.Proc) int {
	i := 1
	for i < len(p.Args) && strings.HasPrefix(p.Args[i], "-") {
		arg := p.Args[i]
		if arg == "--" {
			i++
			break
		}
		if (arg == "-c" || arg == "-n" || arg == "-p" || arg == "-P" || arg == "-u") && i+1 < len(p.Args) {
			i += 2
			continue
		}
		i++
	}
	if i >= len(p.Args) {
		p.Printf("none: prio 4\n")
		return 0
	}
	return runSubCommand(ctx, p, p.Args[i:])
}

func cmdTimeout(ctx context.Context, p *shell.Proc) int {
	i := 1
	for i < len(p.Args) && strings.HasPrefix(p.Args[i], "-") {
		arg := p.Args[i]
		if arg == "--" {
			i++
			break
		}
		if (arg == "-k" || arg == "-s" || arg == "--kill-after" || arg == "--signal") && i+1 < len(p.Args) {
			i += 2
			continue
		}
		i++
	}
	if i+1 >= len(p.Args) {
		p.Errorf("timeout: missing operand")
		return 125
	}
	// Skip duration argument (p.Args[i]) and execute the wrapped command.
	return runSubCommand(ctx, p, p.Args[i+1:])
}

func cmdScreen(ctx context.Context, p *shell.Proc) int {
	list := false
	execIdx := -1
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		switch {
		case arg == "-ls" || arg == "-list":
			list = true
		case (arg == "-S" || arg == "-X" || arg == "-L" || arg == "-c" || arg == "-t") && i+1 < len(p.Args):
			i++
		case arg == "-dmS" && i+1 < len(p.Args):
			i++
		case strings.HasPrefix(arg, "-"):
		default:
			execIdx = i
		}
		if execIdx >= 0 {
			break
		}
	}
	if list {
		jobs := p.Sh.Jobs()
		if len(jobs) == 0 {
			p.Printf("No Sockets found in /run/screen/S-%s.\n", p.Sh.FS.User)
			return 1
		}
		p.Printf("There are screens on:\n")
		for _, job := range jobs {
			p.Printf("\t%d.%s\t(Detached)\n", job.PID, path.Base(job.Cmd))
		}
		p.Printf("%d Sockets in /run/screen/S-%s.\n", len(jobs), p.Sh.FS.User)
		return 0
	}
	if execIdx >= 0 {
		registerDetachedProc(p, p.Args[execIdx:])
		return runSubCommand(ctx, p, p.Args[execIdx:])
	}
	return 0
}

func cmdTmux(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("open terminal failed: not a terminal")
		return 1
	}
	switch p.Args[1] {
	case "ls", "list-sessions":
		jobs := p.Sh.Jobs()
		if len(jobs) == 0 {
			p.Errorf("no server running on /tmp/tmux-0/default")
			return 1
		}
		for i, job := range jobs {
			p.Printf("%d: 1 windows (created %s) [%s]\n", i, time.Now().UTC().Format(time.ANSIC), path.Base(job.Cmd))
		}
		return 0
	case "new", "new-session":
		i := 2
		for i < len(p.Args) && strings.HasPrefix(p.Args[i], "-") {
			arg := p.Args[i]
			if arg == "--" {
				i++
				break
			}
			if (arg == "-s" || arg == "-n" || arg == "-c" || arg == "-t") && i+1 < len(p.Args) {
				i += 2
				continue
			}
			i++
		}
		if i < len(p.Args) {
			registerDetachedProc(p, p.Args[i:])
			return runSubCommand(ctx, p, p.Args[i:])
		}
		return 0
	default:
		return 0
	}
}

// cmdUnzip extracts zip archives into the in-memory VFS with strict traversal
// and size guards so dropped `.zip` miners/toolkits unpack and get captured.
func cmdUnzip(_ context.Context, proc *shell.Proc) int {
	quiet := false
	listOnly := false
	toStdout := false
	destDir := proc.Sh.Dir
	var archive string
	var members []string // patterns choosing what to list or extract
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-d" && i+1 < len(proc.Args):
			i++
			destDir = proc.Abs(proc.Args[i])
		case arg == "-l":
			listOnly = true
		case arg == "-p":
			toStdout = true
		case arg == "-q" || arg == "-qq":
			quiet = true
		case strings.HasPrefix(arg, "-"):
			if strings.Contains(arg, "q") {
				quiet = true
			}
			if strings.Contains(arg, "l") {
				listOnly = true
			}
		case archive == "":
			archive = arg
		default:
			members = append(members, arg)
		}
	}
	chosen := zipMembers(members)
	if archive == "" {
		proc.Errorf("UnZip 6.00 of 20 April 2009\nUsage: unzip [-lpoq] file.zip [-d exdir]")
		return 1
	}
	zr, err := openZip(proc.Sh.FS, proc.Abs(archive))
	if errors.Is(err, errNoArchive) {
		proc.Errorf("unzip:  cannot find or open %s, %s.zip or %s.ZIP.", archive, archive, archive)
		return 9
	}
	if err != nil {
		proc.Errorf("unzip:  End-of-central-directory signature not found.")
		return 9
	}
	if !quiet && !toStdout {
		proc.Printf("Archive:  %s\n", archive)
	}
	if listOnly {
		listZip(proc, zr, chosen)
		return 0
	}

	var totalExtracted int64
	extractedCount := 0
	for _, f := range zr.File {
		if !chosen(f.Name) {
			continue
		}
		if extractedCount >= vfs.MaxNodes {
			proc.Errorf("unzip: maximum file count exceeded")
			return 1
		}
		rel := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(f.Name, "\\", "/")), "/")
		if rel == "" || rel == "." {
			continue
		}
		target := path.Join(destDir, rel)
		if f.FileInfo().IsDir() {
			if !toStdout {
				_ = mkdirAll(proc.Sh.FS, target, 0o755) //nolint:errcheck // best-effort dir
			}
			continue
		}
		rc, openErr := f.Open()
		if openErr != nil {
			continue
		}
		remaining := int64(vfs.MaxBytes) - totalExtracted
		if remaining <= 0 {
			_ = rc.Close() //nolint:errcheck // best-effort close
			proc.Errorf("unzip: archive exceeds size limit")
			return 1
		}
		body, readErr := io.ReadAll(io.LimitReader(rc, remaining+1))
		_ = rc.Close() //nolint:errcheck // best-effort close
		if readErr != nil || int64(len(body)) > remaining {
			proc.Errorf("unzip: failed to extract %s", f.Name)
			return 1
		}
		totalExtracted += int64(len(body))
		extractedCount++
		if toStdout {
			writeBytes(proc.Stdout, body)
			continue
		}
		if err := mkdirAll(proc.Sh.FS, path.Dir(target), 0o755); err != nil {
			proc.Errorf("unzip: cannot create dir for %s: %s", f.Name, vfsErrMsg(err))
			return 1
		}
		mode := f.Mode().Perm()
		if mode == 0 {
			mode = 0o644
		}
		if err := proc.Sh.FS.WriteFile(target, body, mode, false); err != nil {
			proc.Errorf("unzip: cannot write %s: %s", f.Name, vfsErrMsg(err))
			return 1
		}
		if !quiet {
			proc.Printf("  inflating: %s\n", rel)
		}
	}
	return 0
}

var errNoArchive = errors.New("cannot open archive")

// zipMembers reports whether unzip's member operands choose a name. As in
// Info-ZIP, a wildcard matches across directories: META-INF/* is all of it.
func zipMembers(members []string) func(string) bool {
	patterns := make([]*regexp.Regexp, 0, len(members))
	for _, m := range members {
		if re := globToRegex(m, false); re != nil {
			patterns = append(patterns, re)
		}
	}
	return func(name string) bool {
		if len(members) == 0 {
			return true
		}
		for _, re := range patterns {
			if re.MatchString(name) {
				return true
			}
		}
		return false
	}
}

// listZip prints unzip -l's listing of the chosen members.
func listZip(proc *shell.Proc, zr *zip.Reader, chosen func(string) bool) {
	proc.Printf("  Length      Date    Time    Name\n---------  ---------- -----   ----\n")
	var total uint64
	count := 0
	for _, f := range zr.File {
		if !chosen(f.Name) {
			continue
		}
		count++
		total += f.UncompressedSize64
		proc.Printf("%9d  %s   %s\n", f.UncompressedSize64, f.Modified.UTC().Format("2006-01-02 15:04"), f.Name)
	}
	proc.Printf("---------                     -------\n%9d                     %d files\n", total, count)
}

// openZip opens the archive at p. A large file a persona synthesized, such as
// a jar, is read in place, since only its central directory is needed to
// list it; anything else must fit within vfs.MaxBytes.
func openZip(fsys *vfs.FS, p string) (*zip.Reader, error) {
	st, err := fsys.Stat(p)
	if err != nil || st.Mode.IsDir() {
		return nil, errNoArchive
	}
	if _, err := fsys.ReadFileLimit(p, 1); err != nil { // the read permission check
		return nil, errNoArchive
	}
	if st.Source != nil && st.Data == nil {
		return zip.NewReader(io.NewSectionReader(st.Source, 0, st.Size), st.Size)
	}
	raw, err := fsys.ReadFileLimit(p, vfs.MaxBytes+1)
	if err != nil {
		return nil, errNoArchive
	}
	if len(raw) > vfs.MaxBytes {
		return nil, zip.ErrFormat
	}
	return zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
}

func cmdScanpci(_ context.Context, p *shell.Proc) int {
	p.Printf("\npci bus 0x0000 cardnum 0x00 function 0x00: vendor 0x108e device 0xabcd\n")
	p.Printf(" Oracle Corporation SPARC T4-1 PCIe Root Complex\n")
	p.Printf("\npci bus 0x0001 cardnum 0x00 function 0x00: vendor 0x8086 device 0x1521\n")
	p.Printf(" Intel Corporation I350 Gigabit Network Connection\n")
	p.Printf("\npci bus 0x0002 cardnum 0x00 function 0x00: vendor 0x1000 device 0x0072\n")
	p.Printf(" LSI Logic / Symbios Logic SAS2008 PCI-Express Fusion-MPT SAS-2\n")
	return 0
}

const defaultSolarisIPFRules = "pass in quick on lo0 all\n" +
	"pass out quick on lo0 all\n" +
	"pass in quick proto tcp from any to any port = 22 flags S keep state\n" +
	"pass out quick proto tcp all flags S keep state\n" +
	"pass out quick proto udp all keep state\n" +
	"block in log all\n"

func cmdIpfstat(_ context.Context, proc *shell.Proc) int {
	if !proc.Sh.FS.Superuser() {
		proc.Errorf("open(IPSTATE_NAME): Permission denied")
		return 1
	}
	showIn, showOut := false, false
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			if strings.Contains(arg, "i") {
				showIn = true
			}
			if strings.Contains(arg, "o") {
				showOut = true
			}
		}
	}
	if showIn || showOut {
		rules, ok := proc.Sh.FS.Meta("fw:ipf:rules")
		if !ok {
			if raw, err := proc.Sh.FS.ReadFile("/etc/ipf/ipf.conf"); err == nil {
				rules = string(raw)
			} else {
				rules = defaultSolarisIPFRules
			}
		}
		for line := range strings.Lines(rules) {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			isIn := strings.Contains(trimmed, " in ")
			isOut := strings.Contains(trimmed, " out ")
			if (showIn && isIn) || (showOut && isOut) || (!isIn && !isOut) {
				proc.Printf("%s\n", trimmed)
			}
		}
		return 0
	}
	proc.Printf("input packets:\t\tblocked 4182 passed 389124 nomatch 0 counted 0 short 0\n")
	proc.Printf("output packets:\t\tblocked 0 passed 294810 nomatch 0 counted 0 short 0\n")
	proc.Printf("input packets logged:\tblocked 4182 passed 0\n")
	proc.Printf("output packets logged:\tblocked 0 passed 0\n")
	proc.Printf("packets logged:\t\tinput 4182 output 0\n")
	return 0
}

func cmdIpf(_ context.Context, proc *shell.Proc) int {
	if slices.Contains(proc.Args[1:], "-V") {
		proc.Printf("ipf: IP Filter: v4.1.9 (592)\nKernel: IP Filter: v4.1.9\nRunning: yes\n")
		return 0
	}
	if !proc.Sh.FS.Superuser() {
		proc.Errorf("open device: Permission denied")
		return 1
	}
	args := proc.Args[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case strings.HasPrefix(arg, "-F"):
			proc.Sh.FS.SetMeta("fw:ipf:rules", "")
			return 0
		case arg == "-f" && i+1 < len(args):
			i++
			data, err := proc.Sh.FS.ReadFile(proc.Abs(args[i]))
			if err != nil {
				proc.Errorf("ipf: %s: No such file or directory", args[i])
				return 1
			}
			proc.Sh.FS.SetMeta("fw:ipf:rules", string(data))
			return 0
		default:
		}
	}
	return 0
}
