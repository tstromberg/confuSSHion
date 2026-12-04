package debianriscv

import (
	"context"
	"path"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

type sysctlOpts struct {
	loadPath   string
	args       []string
	valuesOnly bool
	ignoreErr  bool
	quiet      bool
	all        bool
	loadFile   bool
	writeMode  bool
}

func parseSysctlArgs(argv []string) sysctlOpts {
	var opts sysctlOpts
	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		if strings.HasPrefix(arg, "--") {
			switch {
			case arg == "--values":
				opts.valuesOnly = true
			case arg == "--ignore":
				opts.ignoreErr = true
			case arg == "--quiet":
				opts.quiet = true
			case arg == "--all":
				opts.all = true
			case arg == "--write":
				opts.writeMode = true
			case arg == "--load" || arg == "--system":
				opts.loadFile = true
			case strings.HasPrefix(arg, "--load="):
				opts.loadFile = true
				opts.loadPath = strings.TrimPrefix(arg, "--load=")
			default:
			}
			continue
		}
		if len(arg) > 1 && arg[0] == '-' {
			i = applySysctlShortFlags(&opts, arg, argv, i)
			continue
		}
		opts.args = append(opts.args, arg)
	}
	return opts
}

func applySysctlShortFlags(opts *sysctlOpts, arg string, argv []string, idx int) int {
	for j := 1; j < len(arg); j++ {
		switch arg[j] {
		case 'n':
			opts.valuesOnly = true
		case 'e':
			opts.ignoreErr = true
		case 'q':
			opts.quiet = true
		case 'a', 'A':
			opts.all = true
		case 'w':
			opts.writeMode = true
		case 'p':
			opts.loadFile = true
			if j+1 < len(arg) {
				opts.loadPath = arg[j+1:]
				return idx
			}
			if idx+1 < len(argv) && !strings.HasPrefix(argv[idx+1], "-") {
				idx++
				opts.loadPath = argv[idx]
			}
		default:
		}
	}
	return idx
}

// sysctlKeyToProc converts a dotted or slashed sysctl key into a clean path
// under /proc/sys, rejecting any traversal outside /proc/sys.
func sysctlKeyToProc(raw string) (key, procPath string, ok bool) {
	key = strings.TrimSpace(raw)
	key = strings.ReplaceAll(key, "/", ".")
	key = strings.Trim(key, ".")
	if key == "" || strings.Contains(key, "..") {
		return "", "", false
	}
	rel := strings.ReplaceAll(key, ".", "/")
	procPath = path.Clean("/proc/sys/" + rel)
	if !strings.HasPrefix(procPath, "/proc/sys/") {
		return "", "", false
	}
	return key, procPath, true
}

func (*Env) cmdSysctl(_ context.Context, proc *shell.Proc) int {
	opts := parseSysctlArgs(proc.Args)
	if opts.all {
		return sysctlDumpAll(proc, opts)
	}
	if opts.loadFile {
		cfgPath := opts.loadPath
		if cfgPath == "" {
			cfgPath = "/etc/sysctl.conf"
		}
		return sysctlLoadFile(proc, cfgPath, opts)
	}
	if len(opts.args) == 0 {
		proc.Errorf("sysctl: no variable specified")
		return 1
	}
	status := 0
	for _, spec := range opts.args {
		if k, v, isWrite := strings.Cut(spec, "="); isWrite {
			if code := sysctlWrite(proc, k, v, opts); code != 0 {
				status = code
			}
			continue
		}
		if opts.writeMode {
			proc.Errorf("sysctl: setting key %q: invalid format", spec)
			status = 1
			continue
		}
		if code := sysctlRead(proc, spec, opts); code != 0 {
			status = code
		}
	}
	return status
}

func sysctlDumpAll(proc *shell.Proc, opts sysctlOpts) int {
	var pairs [][2]string
	var walk func(dir, prefix string)
	walk = func(dir, prefix string) {
		names, err := proc.Sh.FS.ReadDir(dir)
		if err != nil {
			return
		}
		slices.Sort(names)
		for _, name := range names {
			full := path.Join(dir, name)
			key := name
			if prefix != "" {
				key = prefix + "." + name
			}
			node, sErr := proc.Sh.FS.Stat(full)
			if sErr != nil {
				continue
			}
			if node.Mode.IsDir() {
				walk(full, key)
				continue
			}
			data, rErr := proc.Sh.FS.ReadFile(full)
			if rErr != nil {
				continue
			}
			val := strings.TrimRight(string(data), "\r\n")
			pairs = append(pairs, [2]string{key, val})
		}
	}
	walk("/proc/sys", "")
	for _, kv := range pairs {
		if opts.valuesOnly {
			proc.Printf("%s\n", kv[1])
		} else {
			proc.Printf("%s = %s\n", kv[0], kv[1])
		}
	}
	return 0
}

func sysctlRead(proc *shell.Proc, rawKey string, opts sysctlOpts) int {
	key, full, ok := sysctlKeyToProc(rawKey)
	if !ok {
		if !opts.ignoreErr {
			proc.Errorf("sysctl: cannot stat /proc/sys/%s: No such file or directory", rawKey)
			return 255
		}
		return 0
	}
	node, err := proc.Sh.FS.Stat(full)
	if err != nil {
		if !opts.ignoreErr {
			proc.Errorf("sysctl: cannot stat %s: No such file or directory", full)
			return 255
		}
		return 0
	}
	if node.Mode.IsDir() {
		return sysctlDumpSubtree(proc, full, key, opts)
	}
	data, err := proc.Sh.FS.ReadFile(full)
	if err != nil {
		if !opts.ignoreErr {
			proc.Errorf("sysctl: reading key %q: %v", key, err)
			return 255
		}
		return 0
	}
	val := strings.TrimRight(string(data), "\r\n")
	if opts.valuesOnly {
		proc.Printf("%s\n", val)
	} else {
		proc.Printf("%s = %s\n", key, val)
	}
	return 0
}

func sysctlDumpSubtree(proc *shell.Proc, dir, prefix string, opts sysctlOpts) int {
	names, err := proc.Sh.FS.ReadDir(dir)
	if err != nil {
		return 0
	}
	slices.Sort(names)
	for _, name := range names {
		full := path.Join(dir, name)
		key := prefix + "." + name
		node, sErr := proc.Sh.FS.Stat(full)
		if sErr != nil {
			continue
		}
		if node.Mode.IsDir() {
			sysctlDumpSubtree(proc, full, key, opts)
			continue
		}
		data, rErr := proc.Sh.FS.ReadFile(full)
		if rErr != nil {
			continue
		}
		val := strings.TrimRight(string(data), "\r\n")
		if opts.valuesOnly {
			proc.Printf("%s\n", val)
		} else {
			proc.Printf("%s = %s\n", key, val)
		}
	}
	return 0
}

func sysctlWrite(proc *shell.Proc, rawKey, rawVal string, opts sysctlOpts) int {
	key, full, ok := sysctlKeyToProc(rawKey)
	if !ok {
		if !opts.ignoreErr {
			proc.Errorf("sysctl: cannot stat /proc/sys/%s: No such file or directory", rawKey)
			return 255
		}
		return 0
	}
	if proc.Sh.FS.User != "root" {
		proc.Errorf("sysctl: permission denied on key %q", key)
		return 255
	}
	val := strings.TrimSpace(rawVal)
	parent := path.Dir(full)
	var cur strings.Builder
	for seg := range strings.SplitSeq(strings.TrimPrefix(parent, "/"), "/") {
		if seg == "" {
			continue
		}
		cur.WriteByte('/')
		cur.WriteString(seg)
		dirPath := cur.String()
		if _, err := proc.Sh.FS.Stat(dirPath); err != nil {
			if mkErr := proc.Sh.FS.Mkdir(dirPath, 0o755); mkErr != nil {
				proc.Errorf("sysctl: setting key %q: %v", key, mkErr)
				return 255
			}
		}
	}
	if err := proc.Sh.FS.WriteFile(full, []byte(val+"\n"), 0o644, false); err != nil {
		proc.Errorf("sysctl: setting key %q: %v", key, err)
		return 255
	}
	if !opts.quiet {
		if opts.valuesOnly {
			proc.Printf("%s\n", val)
		} else {
			proc.Printf("%s = %s\n", key, val)
		}
	}
	return 0
}

func sysctlLoadFile(proc *shell.Proc, cfgPath string, opts sysctlOpts) int {
	raw, err := proc.Sh.FS.ReadFile(proc.Abs(cfgPath))
	if err != nil {
		if !opts.ignoreErr {
			proc.Errorf("sysctl: cannot open %q: No such file or directory", cfgPath)
			return 255
		}
		return 0
	}
	status := 0
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if code := sysctlWrite(proc, k, v, opts); code != 0 {
			status = code
		}
	}
	return status
}

func (*Env) cmdLspci(_ context.Context, proc *shell.Proc) int {
	numeric := false
	verbose := false
	kernel := false
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			if strings.Contains(arg, "n") {
				numeric = true
			}
			if strings.Contains(arg, "v") {
				verbose = true
			}
			if strings.Contains(arg, "k") {
				kernel = true
			}
		}
	}
	type pciDev struct {
		slot   string
		cls    string
		clsID  string
		desc   string
		vendID string
		driver string
	}
	devs := []pciDev{
		{
			slot:   "0000:00:00.0",
			cls:    "PCI bridge",
			clsID:  "0604",
			desc:   "PLDA PCI Express Root Port (rev 02)",
			vendID: "1556:1111",
			driver: "pcieport",
		},
		{
			slot:   "0000:01:00.0",
			cls:    "Non-Volatile memory controller",
			clsID:  "0108",
			desc:   "Samsung Electronics Co Ltd NVMe SSD Controller SM981/PM981/PM983",
			vendID: "144d:a808",
			driver: "nvme",
		},
	}
	for _, dev := range devs {
		if numeric {
			proc.Printf("%s %s [%s]: %s [%s]\n", dev.slot, dev.cls, dev.clsID, dev.desc, dev.vendID)
		} else {
			proc.Printf("%s %s: %s\n", dev.slot, dev.cls, dev.desc)
		}
		if verbose || kernel {
			proc.Printf("\tKernel driver in use: %s\n", dev.driver)
			proc.Printf("\tKernel modules: %s\n", dev.driver)
		}
	}
	return 0
}

func (*Env) cmdLsmod(_ context.Context, proc *shell.Proc) int {
	proc.Printf("%-20s %8s  %s\n", "Module", "Size", "Used by")
	raw, err := proc.Sh.FS.ReadFile("/proc/modules")
	if err != nil {
		return 0
	}
	for line := range strings.Lines(string(raw)) {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		used := strings.TrimSuffix(fields[3], ",")
		if used == "-" {
			used = ""
		}
		if used != "" {
			proc.Printf("%-20s %8s  %s %s\n", fields[0], fields[1], fields[2], used)
		} else {
			proc.Printf("%-20s %8s  %s\n", fields[0], fields[1], fields[2])
		}
	}
	return 0
}

func (*Env) cmdModprobe(_ context.Context, proc *shell.Proc) int {
	var modules []string
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		modules = append(modules, arg)
	}
	if len(modules) == 0 {
		proc.Errorf("modprobe: missing module name")
		return 1
	}
	if proc.Sh.FS.User != "root" {
		proc.Errorf("modprobe: ERROR: could not insert '%s': Operation not permitted", modules[0])
		return 1
	}
	// Accept common miner/system modules quietly so follow-up commands proceed.
	return 0
}

func (*Env) cmdDmidecode(_ context.Context, proc *shell.Proc) int {
	if proc.Sh.FS.User != "root" {
		proc.Errorf("/sys/firmware/dmi/tables/smbios_entry_point: Permission denied")
		return 1
	}
	proc.Printf("# dmidecode 3.6\n")
	proc.Printf("Scanning /dev/mem for entry point.\n")
	proc.Printf("# No SMBIOS nor DMI entry point found, sorry.\n")
	return 0
}
