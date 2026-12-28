package vfs

import (
	"bytes"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
)

// ProcSelf describes the active Linux process for /proc/self resolution.
// When set on FS (typically by a shell running an external command), Linux
// /proc/self and /proc/<PID> reflect this process's own identity rather than
// the base image's static shell files.
type ProcSelf struct {
	Parent  *ProcSelf
	Comm    string // kernel task comm (up to 15 bytes, no trailing newline)
	Cmdline string // NUL-delimited argv with trailing NUL
	Environ string // NUL-delimited initial environment
	Exe     string // resolved executable path, e.g. "/bin/busybox" or "/usr/bin/cat"
	PID     int
	PPID    int
}

func (f *FS) activeProcPID() int {
	if f.ProcSelf != nil && f.ProcSelf.PID > 0 {
		return f.ProcSelf.PID
	}
	return f.ShellPID
}

func (f *FS) findProcSelf(pid int) (*ProcSelf, bool) {
	for cur := f.ProcSelf; cur != nil; cur = cur.Parent {
		if cur.PID == pid {
			return cur, true
		}
	}
	return nil, false
}

func (f *FS) isShellProcPID(pid int) bool {
	if pid <= 1 {
		return false
	}
	if f.ShellPID == pid {
		return true
	}
	return f.ProcSelf != nil && f.ProcSelf.PPID == pid
}

func (f *FS) procOwner() (user, group string) {
	user, group = f.User, f.Group
	if user == "" {
		user = "root"
	}
	if group == "" {
		group = "root"
	}
	return user, group
}

func (f *FS) baseSelfExe() string {
	if f.Base == nil {
		return ""
	}
	if n := f.Base.nodes["/proc/self/exe"]; n != nil && n.Mode&fs.ModeSymlink != 0 {
		return n.Target
	}
	return ""
}

// procNode synthesizes dynamic Linux /proc/self and /proc/<PID> nodes for the
// active process (and shell PID) when f.ProcSelf or f.ShellPID is set.
// Caller must hold f.Over.mu.
func (f *FS) procNode(p string) *Node {
	if !strings.HasPrefix(p, "/proc/") || f.Base.nodes["/proc/self"] == nil {
		return nil
	}
	baseSelf := f.Base.nodes["/proc/self"]
	if p == "/proc/self" {
		pid := f.activeProcPID()
		if pid <= 0 {
			return nil
		}
		pidStr := strconv.Itoa(pid)
		return &Node{
			Mode:   fs.ModeSymlink | fs.ModePerm,
			Owner:  "root",
			Group:  "root",
			MTime:  baseSelf.MTime,
			Target: pidStr,
			Size:   int64(len(pidStr)),
		}
	}

	after := strings.TrimPrefix(p, "/proc/")
	seg, rest, hasRest := strings.Cut(after, "/")
	pid, err := strconv.Atoi(seg)
	if err != nil || pid <= 1 {
		return nil
	}

	if ps, ok := f.findProcSelf(pid); ok {
		return f.procSelfNode(ps, rest, hasRest)
	}
	if f.isShellProcPID(pid) {
		return f.shellProcNode(p, seg, pid, rest, hasRest)
	}
	if f.Base.nodes["/proc/"+seg] != nil {
		return nil
	}
	if w, ok := f.workloadProc(pid); ok {
		return f.workloadProcNode(w, rest, hasRest)
	}
	return nil
}

func (f *FS) procSelfNode(ps *ProcSelf, rest string, hasRest bool) *Node {
	baseSelf := f.Base.nodes["/proc/self"]
	owner, group := f.procOwner()
	if !hasRest {
		c := *baseSelf
		c.Owner, c.Group = owner, group
		return &c
	}
	base := f.Base.nodes["/proc/self/"+rest]
	if base == nil {
		return nil
	}
	switch rest {
	case "cmdline":
		return cloneProcFile(base, owner, group, []byte(ps.Cmdline))
	case "comm":
		return cloneProcFile(base, owner, group, []byte(ps.Comm+"\n"))
	case "environ":
		return procEnvironFile(base, owner, group, ps.Environ)
	case "exe":
		if ps.Exe == "" {
			return base
		}
		return &Node{
			Mode:   fs.ModeSymlink | fs.ModePerm,
			Owner:  owner,
			Group:  group,
			MTime:  base.MTime,
			Target: ps.Exe,
			Size:   int64(len(ps.Exe)),
		}
	case "status":
		return cloneProcFile(base, owner, group, patchProcStatus(base.Data, ps.Comm, ps.PID, ps.PPID))
	case "stat":
		return cloneProcFile(base, owner, group, patchProcStat(base.Data, ps.Comm, ps.PID, ps.PPID))
	case "maps":
		if ps.Exe == "" {
			return base
		}
		return cloneProcFile(base, owner, group, patchProcMaps(base.Data, f.baseSelfExe(), ps.Exe))
	default:
		return base
	}
}

func (f *FS) shellProcNode(fullPath, seg string, pid int, rest string, hasRest bool) *Node {
	// Never shadow an unrelated base daemon PID; only synthesize when /proc/<pid>
	// is absent from the base tree or is the base tree's own shell placeholder.
	if baseDir := f.Base.nodes["/proc/"+seg]; baseDir != nil {
		if f.Base.nodes[fullPath] != nil {
			return nil
		}
		baseSelfCmd := f.Base.nodes["/proc/self/cmdline"]
		pidCmd := f.Base.nodes["/proc/"+seg+"/cmdline"]
		if baseSelfCmd == nil || pidCmd == nil || !bytes.Equal(baseSelfCmd.Data, pidCmd.Data) {
			return nil
		}
	}

	baseSelf := f.Base.nodes["/proc/self"]
	owner, group := f.procOwner()
	if !hasRest {
		c := *baseSelf
		c.Owner, c.Group = owner, group
		return &c
	}
	base := f.Base.nodes["/proc/self/"+rest]
	if base == nil {
		return nil
	}
	switch rest {
	case "environ":
		return procEnvironFile(base, owner, group, f.ShellEnviron)
	case "status":
		return cloneProcFile(base, owner, group, patchProcStatus(base.Data, "", pid, f.ShellParentPID))
	case "stat":
		return cloneProcFile(base, owner, group, patchProcStat(base.Data, "", pid, f.ShellParentPID))
	default:
		return base
	}
}

func procEnvironFile(base *Node, owner, group, environ string) *Node {
	n := cloneProcFile(base, owner, group, []byte(environ))
	n.Size = 0 // procfs exposes contents without reporting their length via stat.
	return n
}

func cloneProcFile(base *Node, owner, group string, data []byte) *Node {
	return &Node{
		Mode:  base.Mode,
		Owner: owner,
		Group: group,
		MTime: base.MTime,
		Data:  data,
		Size:  int64(len(data)),
	}
}

// procExtraKids returns synthetic directory entries for /proc or /proc/<PID>.
// Caller must hold f.Over.mu.
func (f *FS) procExtraKids(p string) []string {
	if f.Base.nodes["/proc/self"] == nil {
		return nil
	}
	if p == "/proc" {
		var extra []string
		for cur := f.ProcSelf; cur != nil; cur = cur.Parent {
			if cur.PID > 1 {
				extra = append(extra, strconv.Itoa(cur.PID))
			}
		}
		if f.ShellPID > 1 {
			extra = append(extra, strconv.Itoa(f.ShellPID))
		}
		workers, _, _ := f.Workload().Snapshot()
		for _, worker := range workers {
			extra = append(extra, strconv.Itoa(worker.PID))
		}
		return extra
	}
	after, ok := strings.CutPrefix(p, "/proc/")
	if !ok {
		return nil
	}
	seg, rest, hasRest := strings.Cut(after, "/")
	pid, err := strconv.Atoi(seg)
	if err != nil || pid <= 1 {
		return nil
	}
	if _, active := f.findProcSelf(pid); !active && !f.isShellProcPID(pid) {
		if _, ok := f.workloadProc(pid); ok && !hasRest && f.Base.nodes["/proc/"+seg] == nil {
			if f.Base.nodes["/proc/self/maps"] != nil {
				return []string{"cmdline", "comm", "exe", "maps", "stat", "status"}
			}
			return []string{"cmdline", "comm", "exe", "stat", "status"}
		}
		return nil
	}
	if !hasRest {
		return f.Base.kids["/proc/self"]
	}
	return f.Base.kids[path.Join("/proc/self", rest)]
}

func appendUnique(dst, extra []string) []string {
	for _, name := range extra {
		if !slices.Contains(dst, name) {
			dst = append(dst, name)
		}
	}
	return dst
}

func patchProcStatus(raw []byte, comm string, pid, ppid int) []byte {
	if len(raw) == 0 {
		return raw
	}
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		switch {
		case comm != "" && strings.HasPrefix(line, "Name:\t"):
			lines[i] = "Name:\t" + comm
		case pid > 0 && strings.HasPrefix(line, "Tgid:\t"):
			lines[i] = "Tgid:\t" + strconv.Itoa(pid)
		case pid > 0 && strings.HasPrefix(line, "Pid:\t"):
			lines[i] = "Pid:\t" + strconv.Itoa(pid)
		case ppid > 0 && strings.HasPrefix(line, "PPid:\t"):
			lines[i] = "PPid:\t" + strconv.Itoa(ppid)
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

func patchProcStat(raw []byte, comm string, pid, ppid int) []byte {
	s := string(raw)
	openParen := strings.IndexByte(s, '(')
	closeParen := strings.LastIndexByte(s, ')')
	if openParen < 0 || closeParen <= openParen {
		return raw
	}
	pidPart := strings.TrimSpace(s[:openParen])
	if pid > 0 {
		pidPart = strconv.Itoa(pid)
	}
	commPart := s[openParen+1 : closeParen]
	if comm != "" {
		commPart = comm
	}
	tail := strings.TrimPrefix(s[closeParen+1:], " ")
	hadNL := strings.HasSuffix(tail, "\n")
	fields := strings.Fields(tail)
	if len(fields) >= 6 {
		if ppid > 0 {
			fields[1] = strconv.Itoa(ppid)
		}
		if pid > 0 {
			fields[2] = strconv.Itoa(pid)
			fields[5] = strconv.Itoa(pid)
		}
	}
	out := pidPart + " (" + commPart + ") " + strings.Join(fields, " ")
	if hadNL {
		out += "\n"
	}
	return []byte(out)
}

func patchProcMaps(raw []byte, oldExe, newExe string) []byte {
	if oldExe == "" || newExe == "" || oldExe == newExe {
		return raw
	}
	return bytes.ReplaceAll(raw, []byte(oldExe), []byte(newExe))
}

func (f *FS) workloadProc(pid int) (WorkloadProcess, bool) {
	workers, _, _ := f.Workload().Snapshot()
	for _, w := range workers {
		if w.PID == pid {
			return w, true
		}
	}
	return WorkloadProcess{}, false
}

func (f *FS) workloadProcNode(w WorkloadProcess, name string, hasName bool) *Node {
	n := &Node{Owner: w.User, Group: w.User, MTime: w.Started, Mode: 0o444, Internal: true}
	if !hasName {
		n.Mode = fs.ModeDir | 0o555
		return n
	}
	comm := w.Cmd[:min(len(w.Cmd), 15)]
	state, stateText := "S", "sleeping"
	switch {
	case w.Stopped:
		state, stateText = "T", "stopped"
	case w.CPUPct > 0:
		state, stateText = "R", "running"
	}
	switch name {
	case "cmdline":
		n.Data = []byte(strings.Join(strings.Fields(w.Args), "\x00") + "\x00")
	case "comm":
		n.Data = []byte(comm + "\n")
	case "exe":
		target := f.workloadExePath(w)
		return &Node{
			Mode:     fs.ModeSymlink | fs.ModePerm,
			Owner:    w.User,
			Group:    w.User,
			MTime:    w.Started,
			Target:   target,
			Size:     int64(len(target)),
			Internal: true,
		}
	case "maps":
		base := f.Base.nodes["/proc/self/maps"]
		if base == nil {
			return nil
		}
		n.Data = patchProcMaps(base.Data, f.baseSelfExe(), f.workloadExePath(w))
	case "status":
		n.Data = fmt.Appendf(nil, "Name:\t%s\nState:\t%s (%s)\nTgid:\t%d\nPid:\t%d\nPPid:\t%d\nVmSize:\t%d kB\nVmRSS:\t%d kB\nThreads:\t%d\n",
			comm, state, stateText, w.PID, w.PID, w.PPID, w.RSSKB*2, w.RSSKB, w.Threads)
	case "stat":
		fields := make([]string, 50)
		for i := range fields {
			fields[i] = "0"
		}
		fields[0], fields[1] = state, strconv.Itoa(w.PPID)
		fields[2], fields[3], fields[5] = strconv.Itoa(w.PID), strconv.Itoa(w.PID), "-1"
		fields[11], fields[15], fields[17] = strconv.FormatInt(w.CPU.Milliseconds()/10, 10), "20", strconv.Itoa(w.Threads)
		fields[20], fields[21] = strconv.Itoa(w.RSSKB*2048), strconv.Itoa(w.RSSKB/4)
		n.Data = fmt.Appendf(nil, "%d (%s) %s\n", w.PID, comm, strings.Join(fields, " "))
	default:
		return nil
	}
	n.Size = int64(len(n.Data))
	return n
}

func (f *FS) workloadExePath(w WorkloadProcess) string {
	arg0, _, _ := strings.Cut(strings.TrimSpace(w.Args), " ")
	if strings.HasPrefix(arg0, "/") {
		return path.Clean(arg0)
	}
	name := w.Cmd
	if name == "" {
		name = path.Base(arg0)
	}
	for _, dir := range []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
		candidate := dir + "/" + name
		if f.Base != nil && f.Base.nodes[candidate] != nil {
			return candidate
		}
	}
	return "/usr/bin/" + name
}
