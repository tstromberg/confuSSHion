package solaris11

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// GPUConfig describes a simulated NVIDIA GPU exposed by NewNvidiaSMICommand.
type GPUConfig struct {
	Name          string // e.g. "NVIDIA L4" or "NVIDIA GeForce RTX 4090"
	UUID          string // e.g. "GPU-8a2c4f1e-9b0a-4d1c-9e42-3a6b5f81d204"
	PCIID         string // e.g. "00000000:01:00.0"
	DriverVersion string // e.g. "570.124.06"
	CUDAVersion   string // e.g. "12.8"
	MemoryMiB     int    // e.g. 24576
	PowerCapW     int    // e.g. 72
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
	return func(_ context.Context, p *shell.Proc) int {
		return runNvidiaSMI(p, cfg)
	}
}

func runNvidiaSMI(proc *shell.Proc, cfg GPUConfig) int {
	listOnly := false
	detailed := false
	queryFields := ""
	formatSpec := ""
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
		cmd string
		pid int
	}
	seenPID := make(map[int]bool)
	var active []gpuProc
	for _, vp := range vprocs {
		seenPID[vp.PID] = true
		active = append(active, gpuProc{pid: vp.PID, cmd: vp.Args})
	}
	for _, job := range jobs {
		if !seenPID[job.PID] {
			active = append(active, gpuProc{pid: job.PID, cmd: job.Cmd})
		}
	}
	busy := len(active) > 0
	utilPct := 0
	memUsed := 12
	tempC := 34
	powerW := 14
	if busy {
		utilPct = 97
		memUsed = max(cfg.MemoryMiB*3/4, 4096)
		tempC = 68
		powerW = max(cfg.PowerCapW-4, 40)
	}

	if listOnly {
		proc.Printf("GPU 0: %s (UUID: %s)\n", cfg.Name, cfg.UUID)
		return 0
	}
	if queryFields != "" {
		return printNvidiaQuery(proc, cfg, queryFields, formatSpec, utilPct, memUsed, tempC, powerW)
	}
	if detailed {
		proc.Printf("==============NVSMI LOG==============\n\n")
		proc.Printf("Timestamp                                 : %s\n", time.Now().UTC().Format(time.ANSIC))
		proc.Printf("Driver Version                            : %s\n", cfg.DriverVersion)
		proc.Printf("CUDA Version                              : %s\n\n", cfg.CUDAVersion)
		proc.Printf("Attached GPUs                             : 1\n")
		proc.Printf("GPU %s\n", cfg.PCIID)
		proc.Printf("    Product Name                          : %s\n", cfg.Name)
		proc.Printf("    GPU UUID                              : %s\n", cfg.UUID)
		proc.Printf("    FB Memory Usage\n")
		proc.Printf("        Total                             : %d MiB\n", cfg.MemoryMiB)
		proc.Printf("        Used                              : %d MiB\n", memUsed)
		proc.Printf("        Free                              : %d MiB\n", cfg.MemoryMiB-memUsed)
		proc.Printf("    Utilization\n")
		proc.Printf("        Gpu                               : %d %%\n", utilPct)
		return 0
	}

	proc.Printf("%s\n", time.Now().UTC().Format(time.ANSIC))
	proc.Printf("+-----------------------------------------------------------------------------------------+\n")
	proc.Printf("| NVIDIA-SMI %-14s Driver Version: %-14s CUDA Version: %-14s |\n",
		cfg.DriverVersion, cfg.DriverVersion, cfg.CUDAVersion)
	proc.Printf("|-----------------------------------------+------------------------+----------------------+\n")
	proc.Printf("| GPU  Name                 Persistence-M | Bus-Id          Disp.A | Volatile Uncorr. ECC |\n")
	proc.Printf("| Fan  Temp   Perf          Pwr:Usage/Cap |           Memory-Usage | GPU-Util  Compute M. |\n")
	proc.Printf("|=========================================+========================+======================|\n")
	proc.Printf("|   0  %-28s   Off | %s Off |                    0 |\n", cfg.Name, cfg.PCIID)
	proc.Printf("| N/A   %2dC    P0             %3dW / %3dW |  %6dMiB / %6dMiB |     %3d%%      Default |\n",
		tempC, powerW, cfg.PowerCapW, memUsed, cfg.MemoryMiB, utilPct)
	proc.Printf("+-----------------------------------------+------------------------+----------------------+\n\n")
	proc.Printf("+-----------------------------------------------------------------------------------------+\n")
	proc.Printf("| Processes:                                                                              |\n")
	proc.Printf("|  GPU   GI   CI        PID   Type   Process name                              GPU Memory |\n")
	proc.Printf("|=========================================================================================|\n")
	if len(active) == 0 {
		proc.Printf("|  No running processes found                                                             |\n")
	} else {
		for _, job := range active {
			name := job.cmd
			if len(name) > 40 {
				name = name[:40]
			}
			proc.Printf("|    0   N/A  N/A   %7d      C   %-40s  %6dMiB |\n", job.pid, name, memUsed)
		}
	}
	proc.Printf("+-----------------------------------------------------------------------------------------+\n")
	return 0
}

func printNvidiaQuery(p *shell.Proc, cfg GPUConfig, fields, formatSpec string, utilPct, memUsed, tempC, powerW int) int {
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
		case "driver_version":
			vals = append(vals, cfg.DriverVersion)
		case "memory.total":
			vals = append(vals, unit(cfg.MemoryMiB, "MiB"))
		case "memory.used":
			vals = append(vals, unit(memUsed, "MiB"))
		case "memory.free":
			vals = append(vals, unit(cfg.MemoryMiB-memUsed, "MiB"))
		case "utilization.gpu":
			vals = append(vals, unit(utilPct, "%"))
		case "utilization.memory":
			vals = append(vals, unit(utilPct/2, "%"))
		case "temperature.gpu":
			vals = append(vals, strconv.Itoa(tempC))
		case "power.draw":
			vals = append(vals, unit(powerW, "W"))
		case "power.limit":
			vals = append(vals, unit(cfg.PowerCapW, "W"))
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
		}
	}
	if archive == "" {
		proc.Errorf("UnZip 6.00 of 20 April 2009\nUsage: unzip [-lpoq] file.zip [-d exdir]")
		return 1
	}
	raw, err := proc.Sh.FS.ReadFile(proc.Abs(archive))
	if err != nil {
		proc.Errorf("unzip:  cannot find or open %s, %s.zip or %s.ZIP.", archive, archive, archive)
		return 9
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		proc.Errorf("unzip:  End-of-central-directory signature not found.")
		return 9
	}
	if !quiet && !toStdout {
		proc.Printf("Archive:  %s\n", archive)
	}
	if listOnly {
		proc.Printf("  Length      Date    Time    Name\n---------  ---------- -----   ----\n")
		var total uint64
		for _, f := range zr.File {
			total += f.UncompressedSize64
			proc.Printf("%9d  %s   %s\n", f.UncompressedSize64, f.Modified.UTC().Format("2006-01-02 15:04"), f.Name)
		}
		proc.Printf("---------                     -------\n%9d                     %d files\n", total, len(zr.File))
		return 0
	}

	var totalExtracted int64
	extractedCount := 0
	for _, f := range zr.File {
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
	if proc.Sh.FS.User != "root" {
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
	if proc.Sh.FS.User != "root" {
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
