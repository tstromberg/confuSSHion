package shell

import (
	"encoding/json"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"k8s.io/klog/v2"
)

const (
	procListMetaKey = "proc:list"
	procNextPIDKey  = "proc:next_pid"
	maxVirtualProcs = 64
	initialVirtPID  = 2100
)

// VirtualProc represents a simulated long-running process (background job,
// detached launcher, or started service) persisted per-IP in the VFS overlay
// so it stays visible across SSH exec channels and reconnects.
type VirtualProc struct {
	CPU     time.Duration `json:"-"`
	CPUPct  float64       `json:"-"`
	RSSKB   int           `json:"-"`
	State   string        `json:"-"`
	User    string        `json:"user"`
	Cmd     string        `json:"cmd"`
	Args    string        `json:"args"`
	Unit    string        `json:"unit,omitempty"`
	Started int64         `json:"started"`
	Ends    int64         `json:"ends,omitempty"` // in Unix milliseconds, if known
	PID     int           `json:"pid"`
	PPID    int           `json:"ppid"`
}

var instantOneShotCmds = map[string]bool{
	"exit": true, "return": true, "break": true, "continue": true, "wait": true, "kill": true,
	"echo": true, "printf": true, "true": true, "false": true, ":": true,
	"pwd": true, "whoami": true, "id": true, "uname": true, "hostname": true,
	"date": true, "cat": true, "ls": true, "rm": true, "mkdir": true,
	"chmod": true, "chown": true, "touch": true, "mv": true, "cp": true,
}

// IsLingeringCommand reports whether cmdName represents a command that would
// plausibly remain running in the background (miners, scripts, daemons, sleep,
// custom binaries) rather than an instant one-shot builtin/utility.
func IsLingeringCommand(cmdName string) bool {
	base := path.Base(strings.TrimSpace(cmdName))
	if base == "" || base == "." || base == "/" {
		return false
	}
	return !instantOneShotCmds[base]
}

// ExtractCmdName parses the primary executable basename from a shell command
// line, taking the final clause of `&&`/`||`/`;` chains and skipping common
// wrapper prefixes and inline VAR=val assignments.
func ExtractCmdName(cmdline string) string {
	clause := trailingCommandClause(cmdline)
	fields := strings.Fields(clause)
	wrappers := map[string]bool{
		"nohup": true, "setsid": true, "sudo": true, "doas": true, "pfexec": true,
		"nice": true, "ionice": true, "timeout": true, "env": true, "stdbuf": true,
	}
	for _, field := range fields {
		tok := strings.Trim(field, `"'`)
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "=") && !strings.HasPrefix(tok, "/") && !strings.HasPrefix(tok, ".") {
			continue
		}
		base := path.Base(tok)
		if wrappers[base] {
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		if _, err := strconv.ParseFloat(strings.TrimRight(tok, "smhd"), 64); err == nil {
			continue // such as nice's increment or timeout's limit
		}
		return base
	}
	return ""
}

// trailingCommandClause returns the final non-empty command in a `&&`, `||`, or
// `;` list so `cd /tmp && nohup ./miner &` resolves to `nohup ./miner`.
func trailingCommandClause(cmdline string) string {
	best := strings.TrimSpace(cmdline)
	for _, sep := range []string{"&&", "||", ";"} {
		if idx := strings.LastIndex(best, sep); idx >= 0 {
			if tail := strings.TrimSpace(best[idx+len(sep):]); tail != "" {
				best = tail
			}
		}
	}
	return best
}

// ListProcs returns all active simulated processes recorded in fsys's overlay.
func ListProcs(fsys *vfs.FS) []VirtualProc {
	procs := listOverlayProcs(fsys)
	workers, _, _ := fsys.Workload().Snapshot()
	for _, p := range workers {
		procs = append(procs, workloadProc(p))
	}
	return procs
}

func workloadProc(p vfs.WorkloadProcess) VirtualProc {
	state := "S"
	switch {
	case p.Stopped:
		state = "T"
	case p.CPUPct > 0:
		state = "R"
	}
	return VirtualProc{
		PID: p.PID, PPID: p.PPID, User: p.User, Cmd: p.Cmd, Args: p.Args,
		Started: p.Started.Unix(), CPU: p.CPU, CPUPct: p.CPUPct, RSSKB: p.RSSKB, State: state,
	}
}

func listOverlayProcs(fsys *vfs.FS) []VirtualProc {
	if fsys == nil {
		return nil
	}
	raw, ok := fsys.Meta(procListMetaKey)
	if !ok || raw == "" {
		return nil
	}
	var procs []VirtualProc
	if err := json.Unmarshal([]byte(raw), &procs); err != nil {
		return nil
	}
	now := time.Now().UnixMilli()
	return slices.DeleteFunc(procs, func(vp VirtualProc) bool { return vp.Ends != 0 && vp.Ends <= now })
}

// endProc has the process pid end at t.
func endProc(fsys *vfs.FS, pid int, t time.Time) {
	procs := listOverlayProcs(fsys)
	for i := range procs {
		if procs[i].PID == pid {
			procs[i].Ends = t.UnixMilli()
			saveProcs(fsys, procs)
			return
		}
	}
}

// RegisterProc adds or updates a simulated process in fsys's overlay and logs
// the event so operators can verify launched commands and services.
func RegisterProc(fsys *vfs.FS, vp VirtualProc) VirtualProc {
	if fsys == nil {
		return vp
	}
	procs := listOverlayProcs(fsys)
	if vp.PID <= 0 {
		vp.PID = nextVirtPID(fsys, procs)
	}
	if vp.PPID <= 0 {
		vp.PPID = 1
	}
	if vp.User == "" {
		vp.User = fsys.User
	}
	if vp.User == "" {
		vp.User = "root"
	}
	if vp.Cmd == "" {
		vp.Cmd = ExtractCmdName(vp.Args)
	}
	if vp.Args == "" {
		vp.Args = vp.Cmd
	}
	if vp.Started == 0 {
		vp.Started = time.Now().UTC().Unix()
	}

	replaced := false
	for i := range procs {
		if (vp.Unit != "" && procs[i].Unit == vp.Unit) ||
			(vp.Unit == "" && procs[i].Unit == "" && procs[i].User == vp.User && procs[i].Args == vp.Args) {
			procs[i] = vp
			replaced = true
			break
		}
	}
	if !replaced {
		if len(procs) >= maxVirtualProcs {
			procs = procs[len(procs)-maxVirtualProcs+1:]
		}
		procs = append(procs, vp)
	}
	saveProcs(fsys, procs)
	klog.Infof("virtual proc started pid=%d user=%q cmd=%q args=%q unit=%q",
		vp.PID, vp.User, vp.Cmd, vp.Args, vp.Unit)
	return vp
}

// KillProcs removes all simulated processes matching match from fsys's overlay,
// logging each stopped process, and returns the removed entries.
func KillProcs(fsys *vfs.FS, match func(VirtualProc) bool) []VirtualProc {
	if fsys == nil || match == nil {
		return nil
	}
	procs := listOverlayProcs(fsys)
	kept := make([]VirtualProc, 0, len(procs))
	var killed []VirtualProc
	for _, vp := range procs {
		if match(vp) {
			killed = append(killed, vp)
			klog.Infof("virtual proc stopped pid=%d user=%q cmd=%q args=%q unit=%q",
				vp.PID, vp.User, vp.Cmd, vp.Args, vp.Unit)
			continue
		}
		kept = append(kept, vp)
	}
	if len(killed) > 0 {
		saveProcs(fsys, kept)
	}
	workers, _, _ := fsys.Workload().Snapshot()
	for _, p := range workers {
		vp := workloadProc(p)
		if !match(vp) {
			continue
		}
		if found, failure := fsys.Workload().Signal(vp.PID, "TERM", fsys.User, fsys.Superuser()); found && failure == "" {
			killed = append(killed, vp)
		}
	}
	return killed
}

// StopUnitProc removes any simulated process associated with the named systemd
// unit from fsys's overlay.
func StopUnitProc(fsys *vfs.FS, unit string) []VirtualProc {
	return KillProcs(fsys, func(vp VirtualProc) bool {
		return vp.Unit == unit
	})
}

func nextVirtPID(fsys *vfs.FS, existing []VirtualProc) int {
	next := initialVirtPID
	if raw, ok := fsys.Meta(procNextPIDKey); ok {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > next {
			next = parsed
		}
	}
	for _, vp := range existing {
		if vp.PID >= next {
			next = vp.PID + 1
		}
	}
	fsys.SetMeta(procNextPIDKey, strconv.Itoa(next+1))
	return next
}

func saveProcs(fsys *vfs.FS, procs []VirtualProc) {
	raw, err := json.Marshal(procs)
	if err != nil {
		return
	}
	fsys.SetMeta(procListMetaKey, string(raw))
}
