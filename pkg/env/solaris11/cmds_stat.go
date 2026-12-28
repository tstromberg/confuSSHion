package solaris11

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func (e *Env) cmdStat(_ context.Context, proc *shell.Proc) int {
	deref := false
	format := ""
	var files []string
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-L" || arg == "--dereference":
			deref = true
		case (arg == "-c" || arg == "--format") && i+1 < len(proc.Args):
			i++
			format = proc.Args[i]
		case strings.HasPrefix(arg, "-c") && len(arg) > 2:
			format = arg[2:]
		case strings.HasPrefix(arg, "--format="):
			format = strings.TrimPrefix(arg, "--format=")
		case strings.HasPrefix(arg, "-"):
		default:
			files = append(files, arg)
		}
	}
	if len(files) == 0 {
		proc.Errorf("stat: missing operand")
		return 1
	}
	status := 0
	for _, name := range files {
		abs := proc.Abs(name)
		var node vfs.Node
		var err error
		if deref {
			node, err = proc.Sh.FS.Stat(abs)
		} else {
			node, err = proc.Sh.FS.Lstat(abs)
		}
		if err != nil {
			proc.Errorf("stat: cannot stat '%s': %s", name, vfsErrMsg(err))
			status = 1
			continue
		}
		if format != "" {
			proc.Printf("%s\n", e.formatStat(proc.Sh.FS, format, name, node))
			continue
		}
		uid, gid := e.nodeIDs(proc.Sh.FS, node)
		proc.Printf("  File: '%s'\n", name)
		proc.Printf("  Size: %-15d Blocks: %-10d IO Block: 8192   %s\n", node.Size, (node.Size+511)/512, posixcmd.StatFileType(node.Mode))
		proc.Printf("Access: (%04o/%s)  Uid: (%5d/%8s)   Gid: (%5d/%8s)\n",
			unixcmd.Permissions(node.Mode), posixcmd.FormatMode(node.Mode), uid, posixcmd.DefaultRoot(node.Owner), gid, posixcmd.DefaultRoot(node.Group))
		proc.Printf("Modify: %s\n", node.MTime.UTC().Format("2006-01-02 15:04:05.000000000 +0000"))
	}
	return status
}

func (e *Env) formatStat(fsys *vfs.FS, spec, name string, node vfs.Node) string {
	uid, gid := e.nodeIDs(fsys, node)
	owner := posixcmd.DefaultRoot(node.Owner)
	group := posixcmd.DefaultRoot(node.Group)
	var out strings.Builder
	for i := 0; i < len(spec); i++ {
		if spec[i] != '%' || i+1 >= len(spec) {
			out.WriteByte(spec[i])
			continue
		}
		i++
		switch spec[i] {
		case 'u':
			out.WriteString(strconv.Itoa(uid))
		case 'g':
			out.WriteString(strconv.Itoa(gid))
		case 'U':
			out.WriteString(owner)
		case 'G':
			out.WriteString(group)
		case 's':
			out.WriteString(strconv.FormatInt(node.Size, 10))
		case 'a':
			fmt.Fprintf(&out, "%o", unixcmd.Permissions(node.Mode))
		case 'A':
			out.WriteString(posixcmd.FormatMode(node.Mode))
		case 'F':
			out.WriteString(posixcmd.StatFileType(node.Mode))
		case 'n':
			out.WriteString(name)
		case 'N':
			fmt.Fprintf(&out, "'%s'", name)
		case 'Y':
			out.WriteString(strconv.FormatInt(node.MTime.UTC().Unix(), 10))
		case 'y':
			out.WriteString(node.MTime.UTC().Format("2006-01-02 15:04:05.000000000 +0000"))
		case 'h':
			out.WriteString("1")
		case '%':
			out.WriteByte('%')
		default:
			out.WriteByte('%')
			out.WriteByte(spec[i])
		}
	}
	return out.String()
}

func (e *Env) nodeIDs(fsys *vfs.FS, node vfs.Node) (uid, gid int) {
	owner := posixcmd.DefaultRoot(node.Owner)
	if fsInfo, ok := shell.ResolveIDFromFS(fsys, owner); ok {
		uid = fsInfo.UID
		gid = fsInfo.GID
	} else if u, ok := e.LookupUser(owner); ok {
		uid = u.UID
		gid = u.GID
	}
	if node.Group != "" {
		if g, ok := posixcmd.ResolveGroupIDFromFS(fsys, node.Group); ok {
			gid = g
		} else {
			for _, u := range e.Users {
				if u.Group == node.Group {
					gid = u.GID
					break
				}
			}
		}
	}
	return uid, gid
}

// cmdPgrepPkill implements Solaris 11.2 /usr/bin/pgrep and /usr/bin/pkill.
func (e *Env) cmdPgrepPkill(_ context.Context, proc *shell.Proc) int {
	procs := make([]posixcmd.ProcessInfo, len(e.Processes))
	for i := range e.Processes {
		procs[i] = posixcmd.ProcessInfo{
			PID:  e.Processes[i].PID,
			PPID: e.Processes[i].PPID,
			User: e.Processes[i].User,
			Cmd:  e.Processes[i].Cmd,
			Args: e.Processes[i].Args,
		}
	}
	return posixcmd.RunPgrepPkill(proc, procs)
}
