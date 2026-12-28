package openvms

import (
	"context"
	"errors"
	"fmt"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
)

// matchVMSWildcard matches a filename against an OpenVMS wildcard pattern
// where '*' matches zero or more characters and '%' matches any single character.
func matchVMSWildcard(name, pattern string) bool {
	s := strings.ToUpper(name)
	p := strings.ToUpper(pattern)
	si, pi, starIdx, matchIdx := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && (p[pi] == '%' || p[pi] == s[si]):
			si++
			pi++
		case pi < len(p) && p[pi] == '*':
			starIdx = pi
			matchIdx = si
			pi++
		case starIdx != -1:
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// splitQualArgs separates DCL qualifiers (both from verbQual and args, including
// trailing qualifiers attached to positional parameters like "WELCOME.TXT/FULL")
// from positional arguments.
func splitQualArgs(verbQual string, args []string) (quals []string, pos []string) {
	addQuals := func(q string) {
		for part := range strings.SplitSeq(strings.ToUpper(q), "/") {
			if part != "" {
				quals = append(quals, part)
			}
		}
	}
	addQuals(verbQual)
	for _, a := range args {
		if strings.HasPrefix(a, "/") {
			addQuals(a)
			continue
		}
		if qIdx := strings.IndexByte(a, '/'); qIdx > 0 && !strings.HasPrefix(a, `"`) && !strings.Contains(a, "://") {
			addQuals(a[qIdx:])
			pos = append(pos, a[:qIdx])
			continue
		}
		pos = append(pos, a)
	}
	return quals, pos
}

func hasQual(quals []string, full string, minLen int) bool {
	for _, q := range quals {
		k, _, _ := strings.Cut(q, "=")
		if len(k) >= minLen && matchKeyword(k, full) {
			return true
		}
	}
	return false
}

func qualValue(quals []string, full string, minLen int) (string, bool) {
	for _, q := range quals {
		k, v, ok := strings.Cut(q, "=")
		if len(k) >= minLen && matchKeyword(k, full) {
			if ok {
				return v, true
			}
			return "", true
		}
	}
	return "", false
}

func (s *dclSession) cmdCreate(verbQual string, args []string, stdin io.Reader, stderr io.Writer) int {
	quals, pos := splitQualArgs(verbQual, args)
	isDir := hasQual(quals, "DIRECTORY", 3)
	if len(pos) == 0 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	vfsPath := vmsToVFS(s.cwd, pos[0], s.logicals)
	if isDir {
		if err := mkdirAll(s.fsys, vfsPath); err != nil {
			wprintf(stderr, "%%CREATE-E-DIRNOTCRE, %v\r\n", err)
			return 1
		}
		return 0
	}
	var data []byte
	if stdin != nil {
		data, _ = io.ReadAll(stdin) //nolint:errcheck // best-effort stdin read
	}
	if err := s.fsys.WriteFile(vfsPath, data, 0o644, false); err != nil {
		wprintf(stderr, "%%CREATE-E-OPENOUT, %v\r\n", err)
		return 1
	}
	return 0
}

func (s *dclSession) cmdDelete(verbQual string, args []string, stdout, stderr io.Writer) int {
	quals, targets := splitQualArgs(verbQual, args)
	logDel := hasQual(quals, "LOG", 3)
	if len(targets) == 0 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	code := 0
	for _, t := range targets {
		// Real OpenVMS DELETE requires an explicit version number (;1 or ;*).
		if !strings.Contains(t, ";") {
			wprintf(stderr, "%%DELETE-E-NOVER, version number required in %s\r\n", strings.ToUpper(t))
			code = 1
			continue
		}
		targetPath := vmsToVFS(s.cwd, t, s.logicals)
		base := path.Base(targetPath)
		if strings.ContainsAny(base, "*%") {
			dir := path.Dir(targetPath)
			entries, err := s.fsys.ReadDir(dir)
			if err != nil {
				wprintf(stderr, "%%DELETE-W-SEARCHFAIL, error searching for %s\r\n-RMS-E-FNF, file not found\r\n", strings.ToUpper(t))
				code = 1
				continue
			}
			matched := false
			for _, name := range entries {
				if matchVMSWildcard(name, base) {
					full := path.Join(dir, name)
					if err := s.fsys.Remove(full); err == nil {
						matched = true
						if logDel {
							wprintf(stdout, "%%DELETE-I-FILDEL, %s%s;1 deleted\r\n", vfsToVMS(dir), strings.ToUpper(name))
						}
					}
				}
			}
			if !matched {
				wprintf(stderr, "%%DELETE-W-SEARCHFAIL, error searching for %s\r\n-RMS-E-FNF, file not found\r\n", strings.ToUpper(t))
				code = 1
			}
			continue
		}
		if err := s.fsys.Remove(targetPath); err != nil {
			wprintf(stderr, "%%DELETE-W-SEARCHFAIL, error searching for %s\r\n-RMS-E-FNF, file not found\r\n", strings.ToUpper(t))
			code = 1
		} else if logDel {
			wprintf(stdout, "%%DELETE-I-FILDEL, %s%s;1 deleted\r\n", vfsToVMS(path.Dir(targetPath)), strings.ToUpper(base))
		}
	}
	return code
}

func (s *dclSession) cmdDirectory(verbQual string, args []string, stdout, stderr io.Writer) int {
	quals, pos := splitQualArgs(verbQual, args)
	full := hasQual(quals, "FULL", 1)
	showSize := hasQual(quals, "SIZE", 2)
	showDate := hasQual(quals, "DATE", 2)
	showOwner := hasQual(quals, "OWNER", 2)
	target := s.cwd
	for _, a := range pos {
		if strings.HasPrefix(a, "-") {
			wprintf(stderr, "%%DCL-W-PARMDEL, invalid parameter delimiter - check use of special characters\r\n \\%s\\\r\n", a)
			return 1
		}
		target = vmsToVFS(s.cwd, a, s.logicals)
		break
	}
	var names []string
	baseDir := target
	baseName := path.Base(target)
	if strings.ContainsAny(baseName, "*%") {
		baseDir = path.Dir(target)
		allNames, err := s.fsys.ReadDir(baseDir)
		if err != nil {
			wprint(stderr, "%DIRECT-W-NOFILES, no files found\r\n")
			return 1
		}
		slices.Sort(allNames)
		for _, n := range allNames {
			ent, statErr := s.fsys.Stat(path.Join(baseDir, n))
			if statErr != nil {
				continue
			}
			cand := n
			if ent.Mode.IsDir() {
				cand = n + ".DIR"
			}
			if matchVMSWildcard(cand, baseName) || matchVMSWildcard(n, baseName) {
				names = append(names, n)
			}
		}
	} else if info, statErr := s.fsys.Stat(target); statErr == nil && !info.Mode.IsDir() {
		baseDir = path.Dir(target)
		names = []string{path.Base(target)}
	} else {
		var err error
		names, err = s.fsys.ReadDir(target)
		if err != nil {
			wprint(stderr, "%DIRECT-W-NOFILES, no files found\r\n")
			return 1
		}
		slices.Sort(names)
	}
	if len(names) == 0 {
		wprint(stderr, "%DIRECT-W-NOFILES, no files found\r\n")
		return 1
	}
	wprintf(stdout, "\r\nDirectory %s\r\n\r\n", vfsToVMS(baseDir))
	var totalBlocks int64
	for _, name := range names {
		fullPath := path.Join(baseDir, name)
		ent, statErr := s.fsys.Stat(fullPath)
		if statErr != nil {
			continue
		}
		disp := strings.ToUpper(name) + ";1"
		if ent.Mode.IsDir() {
			disp = strings.ToUpper(name) + ".DIR;1"
		}
		blocks := max((ent.Size+511)/512, 1)
		totalBlocks += blocks
		owner := strings.ToUpper(strings.TrimSpace(ent.Owner))
		if owner == "" {
			owner = "SYSTEM"
		}
		if full {
			fid := 100 + env.RealisticSize(fullPath)%8900
			wprintf(stdout, "%-28s  File ID:  (%d,1,0)\r\n"+
				"Size:           %d/%d         Owner:    [%s]\r\n"+
				"Created:    %s\r\n"+
				"Revised:    %s (1)\r\n"+
				"File organization:  Sequential\r\n"+
				"File protection:    System:RWED, Owner:RWED, Group:RE, World:\r\n\r\n",
				disp, fid, blocks, blocks, owner, formatVMSTime(ent.MTime), formatVMSTime(ent.MTime))
		} else if showSize || showDate || showOwner {
			var line strings.Builder
			fmt.Fprintf(&line, "%-24s", disp)
			if showSize {
				fmt.Fprintf(&line, " %6d", blocks)
			}
			if showDate {
				fmt.Fprintf(&line, "  %s", formatVMSTime(ent.MTime))
			}
			if showOwner {
				fmt.Fprintf(&line, "  [%s]", owner)
			}
			wprintf(stdout, "%s\r\n", line.String())
		} else {
			wprintf(stdout, "%s\r\n", disp)
		}
	}
	unit := "files"
	if len(names) == 1 {
		unit = "file"
	}
	if full || showSize {
		wprintf(stdout, "\r\nTotal of %d %s, %d/%d blocks.\r\n", len(names), unit, totalBlocks, totalBlocks)
	} else {
		wprintf(stdout, "\r\nTotal of %d %s.\r\n", len(names), unit)
	}
	return 0
}

func (s *dclSession) cmdType(verbQual string, args []string, stdout, stderr io.Writer) int {
	quals, pos := splitQualArgs(verbQual, args)
	if len(pos) == 0 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	tailVal, hasTail := qualValue(quals, "TAIL", 2)
	headVal, hasHead := qualValue(quals, "HEAD", 2)
	p := vmsToVFS(s.cwd, pos[0], s.logicals)
	data, err := s.fsys.ReadFile(p)
	if err != nil {
		wprintf(stderr, "%%TYPE-W-SEARCHFAIL, error searching for %s\r\n-RMS-E-FNF, file not found\r\n", pos[0])
		return 1
	}
	if hasTail || hasHead {
		n := 22
		rawN := tailVal
		if hasHead {
			rawN = headVal
		}
		if parsed, err := strconv.Atoi(rawN); err == nil && parsed > 0 {
			n = parsed
		}
		lines := strings.Split(strings.TrimRight(string(data), "\r\n"), "\n")
		if hasHead {
			if n < len(lines) {
				lines = lines[:n]
			}
		} else if n < len(lines) {
			lines = lines[len(lines)-n:]
		}
		for _, l := range lines {
			wprintf(stdout, "%s\r\n", strings.TrimRight(l, "\r"))
		}
		return 0
	}
	_, _ = stdout.Write(data) //nolint:errcheck // best-effort type
	return 0
}

func (s *dclSession) cmdSearch(verbQual string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	quals, pos := splitQualArgs(verbQual, args)
	if len(pos) < 2 {
		wprint(stderr, "%DCL-W-MISSING, missing search string\r\n")
		return 1
	}
	exact := hasQual(quals, "EXACT", 2)
	numbers := hasQual(quals, "NUMBERS", 3)
	srcArg := pos[0]
	pat := strings.Trim(pos[1], `"`)
	if !exact {
		pat = strings.ToUpper(pat)
	}
	var data []byte
	if strings.EqualFold(srcArg, "SYS$INPUT") {
		if stdin != nil {
			data, _ = io.ReadAll(stdin) //nolint:errcheck // best-effort pipe read
		}
	} else {
		var err error
		data, err = s.fsys.ReadFile(vmsToVFS(s.cwd, srcArg, s.logicals))
		if err != nil {
			wprintf(stderr, "%%SEARCH-E-OPENIN, error opening %s as input\r\n", srcArg)
			return 1
		}
	}
	found := false
	lineNo := 0
	for line := range strings.SplitSeq(string(data), "\n") {
		lineNo++
		clean := strings.TrimRight(line, "\r")
		hay := clean
		if !exact {
			hay = strings.ToUpper(clean)
		}
		if strings.Contains(hay, pat) {
			if numbers {
				wprintf(stdout, "%6d  %s\r\n", lineNo, clean)
			} else {
				wprintf(stdout, "%s\r\n", clean)
			}
			found = true
		}
	}
	if !found {
		wprint(stderr, "%SEARCH-I-NOMATCHES, no strings matched\r\n")
		return 1
	}
	return 0
}

func (s *dclSession) cmdCopy(verbQual string, args []string, stdout, stderr io.Writer) int {
	quals, pos := splitQualArgs(verbQual, args)
	if len(pos) < 2 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	src := vmsToVFS(s.cwd, pos[0], s.logicals)
	dst := vmsToVFS(s.cwd, pos[1], s.logicals)
	data, err := s.fsys.ReadFile(src)
	if err != nil {
		wprint(stderr, "%COPY-E-OPENIN, error opening input file\r\n")
		return 1
	}
	if err := s.fsys.WriteFile(dst, data, 0o644, false); err != nil {
		wprintf(stderr, "%%COPY-E-OPENOUT, %v\r\n", err)
		return 1
	}
	if hasQual(quals, "LOG", 3) {
		wprintf(stdout, "%%COPY-S-COPIED, %s%s;1 copied to %s%s;1 (%d records)\r\n",
			vfsToVMS(path.Dir(src)), strings.ToUpper(path.Base(src)),
			vfsToVMS(path.Dir(dst)), strings.ToUpper(path.Base(dst)),
			max(strings.Count(string(data), "\n"), 1))
	}
	return 0
}

func (s *dclSession) cmdRename(verbQual string, args []string, stdout, stderr io.Writer) int {
	quals, pos := splitQualArgs(verbQual, args)
	if len(pos) < 2 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	src := vmsToVFS(s.cwd, pos[0], s.logicals)
	dst := vmsToVFS(s.cwd, pos[1], s.logicals)
	data, err := s.fsys.ReadFile(src)
	if err != nil {
		wprintf(stderr, "%%RENAME-W-SEARCHFAIL, error searching for %s\r\n-RMS-E-FNF, file not found\r\n", strings.ToUpper(pos[0]))
		return 1
	}
	if err := s.fsys.WriteFile(dst, data, 0o644, false); err != nil {
		wprintf(stderr, "%%RENAME-E-RENERR, %v\r\n", err)
		return 1
	}
	_ = s.fsys.Remove(src) //nolint:errcheck // best-effort move
	if hasQual(quals, "LOG", 3) {
		wprintf(stdout, "%%RENAME-I-RENAMED, %s%s;1 renamed to %s%s;1\r\n",
			vfsToVMS(path.Dir(src)), strings.ToUpper(path.Base(src)),
			vfsToVMS(path.Dir(dst)), strings.ToUpper(path.Base(dst)))
	}
	return 0
}

func (s *dclSession) cmdAppend(verbQual string, args []string, stderr io.Writer) int {
	_, pos := splitQualArgs(verbQual, args)
	if len(pos) < 2 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	src := vmsToVFS(s.cwd, pos[0], s.logicals)
	dst := vmsToVFS(s.cwd, pos[1], s.logicals)
	srcData, err := s.fsys.ReadFile(src)
	if err != nil {
		wprint(stderr, "%APPEND-E-OPENIN, error opening input file\r\n")
		return 1
	}
	dstData, _ := s.fsys.ReadFile(dst)
	combined := append(append([]byte(nil), dstData...), srcData...)
	if err := s.fsys.WriteFile(dst, combined, 0o644, false); err != nil {
		wprintf(stderr, "%%APPEND-E-OPENOUT, %v\r\n", err)
		return 1
	}
	return 0
}

func (s *dclSession) cmdProduct(args []string, stdout, stderr io.Writer) int {
	if len(args) >= 2 && matchKeyword(strings.ToUpper(args[0]), "SHOW") && matchKeyword(strings.ToUpper(args[1]), "PRODUCT") {
		wprint(stdout, "------------------------------------ ----------- ---------\r\n"+
			"PRODUCT                              KIT TYPE    STATE\r\n"+
			"------------------------------------ ----------- ---------\r\n"+
			"VSI X86VMS CSWS V2.4-58              Full LP     Installed\r\n"+
			"VSI X86VMS OPENJDK17 V17.0-17        Full LP     Installed\r\n"+
			"VSI X86VMS OPENSSH V8.9-1H           Full LP     Installed\r\n"+
			"VSI X86VMS OPENVMS V9.2-3            Platform    Installed\r\n"+
			"VSI X86VMS PERL V5.38-2              Full LP     Installed\r\n"+
			"VSI X86VMS TCPIP V6.0-2              Full LP     Installed\r\n"+
			"VSI X86VMS VMS V9.2-3                Oper System Installed\r\n"+
			"------------------------------------ ----------- ---------\r\n\r\n"+
			"7 items found\r\n")
		return 0
	}
	wprint(stderr, "%PCSIUI-E-IVVERB, unrecognized PRODUCT command\r\n")
	return 1
}

func (s *dclSession) cmdRun(verbQual string, args []string, stdout, stderr io.Writer) int {
	_, pos := splitQualArgs(verbQual, args)
	if len(pos) == 0 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	spec := strings.ToUpper(pos[0])
	if !strings.Contains(spec, ".") {
		spec += ".EXE"
	}
	p := vmsToVFS(s.cwd, spec, s.logicals)
	if _, err := s.fsys.Stat(p); err != nil {
		wprintf(stderr, "%%DCL-E-ACTIMAGE, error activating image %s\r\n-CLI-E-IMAGEFNF, image file not found %s\r\n", spec, spec)
		return 1
	}
	base := strings.ToUpper(path.Base(p))
	switch base {
	case "AUTHORIZE.EXE":
		return s.cmdAuthorize(pos[1:], stdout, stderr)
	case "SHOW.EXE":
		return s.cmdShow(pos[1:], stdout, stderr)
	case "DIRECTORY.EXE":
		return s.cmdDirectory("", pos[1:], stdout, stderr)
	default:
		return 0
	}
}

func (*dclSession) cmdHelp(args []string, stdout io.Writer) int {
	if len(args) == 0 {
		wprint(stdout, "\r\nInformation available:\r\n\r\n"+
			"  APPEND     AUTHORIZE  COPY       CREATE     DEASSIGN   DEFINE\r\n"+
			"  DELETE     DIRECTORY  EXIT       HELP       LOGOUT     MONITOR\r\n"+
			"  PIPE       PRODUCT    PURGE      RENAME     RUN        SEARCH\r\n"+
			"  SET        SHOW       STOP       TCPIP      TYPE       WRITE\r\n\r\n")
		return 0
	}
	topic := strings.ToUpper(args[0])
	switch {
	case matchKeyword(topic, "DIRECTORY") && len(topic) >= 3:
		wprint(stdout, "\r\nDIRECTORY\r\n\r\n  Provides a list of files or information about a file or group of files.\r\n\r\n"+
			"  Format\r\n    DIRECTORY  [filespec[,...]]\r\n\r\n  Qualifiers: /FULL, /SIZE, /DATE, /OWNER\r\n\r\n")
	case matchKeyword(topic, "SHOW") && len(topic) >= 2:
		wprint(stdout, "\r\nSHOW\r\n\r\n  Displays information about the current status of the system, process, or devices.\r\n\r\n"+
			"  Topics: CLUSTER, CPU, DEFAULT, DEVICE, ENTRY, ERROR, INTRUSION, LICENSE,\r\n"+
			"          LOGICAL, MEMORY, NETWORK, PRIVILEGES, PROCESS, PROTECTION, QUEUE,\r\n"+
			"          QUOTA, STATUS, SYMBOL, SYSTEM, TERMINAL, TIME, TRANSLATION, USERS\r\n\r\n")
	case matchKeyword(topic, "SET") && len(topic) >= 3:
		wprint(stdout, "\r\nSET\r\n\r\n  Establishes or modifies system, process, or device characteristics.\r\n\r\n"+
			"  Topics: DEFAULT, NOON, ON, PROCESS, PROMPT, PROTECTION, TERMINAL, VERIFY\r\n\r\n")
	case matchKeyword(topic, "DELETE") && len(topic) >= 3:
		wprint(stdout, "\r\nDELETE\r\n\r\n  Deletes one or more files from a mass storage volume.\r\n  An explicit version number (for example, ;1 or ;*) is required.\r\n\r\n"+
			"  Format\r\n    DELETE  filespec[,...]\r\n\r\n")
	case matchKeyword(topic, "COPY") && len(topic) >= 3:
		wprint(stdout, "\r\nCOPY\r\n\r\n  Creates a new file from one or more existing files.\r\n\r\n"+
			"  Format\r\n    COPY  input-filespec  output-filespec\r\n\r\n")
	case matchKeyword(topic, "TYPE") && len(topic) >= 2:
		wprint(stdout, "\r\nTYPE\r\n\r\n  Displays the contents of a file or group of files on the current output device.\r\n\r\n"+
			"  Format\r\n    TYPE  filespec\r\n\r\n  Qualifiers: /HEAD[=n], /TAIL[=n], /PAGE\r\n\r\n")
	case matchKeyword(topic, "TCPIP") && len(topic) >= 3:
		wprint(stdout, "\r\nTCPIP\r\n\r\n  Invokes the TCP/IP Services for OpenVMS management utility.\r\n\r\n"+
			"  Commands: NETSTAT, SHOW DEVICE_SOCKET, SHOW HOST, SHOW INTERFACE,\r\n"+
			"            SHOW NAME_SERVICE, SHOW ROUTE, SHOW SERVICE, SHOW VERSION\r\n\r\n")
	default:
		wprintf(stdout, "\r\nSorry, no documentation on %s\r\n\r\n", topic)
	}
	return 0
}

func (s *dclSession) uafUsers() []string {
	users := make([]string, 0, len(s.env.Users)+4)
	for _, u := range s.env.Users {
		upper := strings.ToUpper(u.Name)
		if upper != "" && !slices.Contains(users, upper) {
			users = append(users, upper)
		}
	}
	privFS := &vfs.FS{Base: s.fsys.Base, Over: s.fsys.Over, User: "root", Group: "root"}
	if raw, err := privFS.ReadFile("/SYS$SYSROOT/SYSEXE/SYSUAF.DAT"); err == nil {
		for line := range strings.Lines(string(raw)) {
			trimmed := strings.TrimSpace(line)
			if u, ok := strings.CutPrefix(trimmed, "USER="); ok && u != "" && !slices.Contains(users, u) {
				users = append(users, u)
			}
		}
	}
	return users
}

func (s *dclSession) cmdAuthorize(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stdout, "UAF> \r\n")
		return 0
	}
	sub := strings.ToUpper(args[0])
	switch {
	case matchKeyword(sub, "ADD"):
		if len(args) < 2 {
			wprint(stderr, "%UAF-E-MISSING, missing username\r\n")
			return 1
		}
		user := strings.ToUpper(args[1])
		raw, readErr := s.fsys.ReadFile("/SYS$SYSROOT/SYSEXE/SYSUAF.DAT")
		if readErr != nil {
			raw = nil
		}
		text := string(raw)
		if slices.Contains(s.uafUsers(), user) {
			wprintf(stderr, "%%UAF-E-ADDERR, unable to add %s value\r\n-RMS-E-DUP, duplicate key detected\r\n", user)
			return 1
		}
		var sb strings.Builder
		sb.WriteString(text)
		if text != "" && !strings.HasSuffix(text, "\n") {
			sb.WriteString("\r\n")
		}
		fmt.Fprintf(&sb, "USER=%s\r\n", user)
		if err := s.fsys.WriteFile("/SYS$SYSROOT/SYSEXE/SYSUAF.DAT", []byte(sb.String()), 0o600, false); err != nil {
			wprintf(stderr, "%%UAF-E-WRITEERR, %v\r\n", err)
			return 1
		}
		home := "/DSA0/USERS/" + user
		_ = mkdirAll(s.fsys, home) //nolint:errcheck // best-effort home dir
		if err := s.fsys.WriteFile(home+"/LOGIN.COM", []byte("$ SET PROMPT=\"$ \"\r\n$ EXIT\r\n"), 0o644, false); err != nil {
			wprintf(stderr, "%%UAF-W-LOGINERR, %v\r\n", err)
		}
		wprintf(stdout, "%%UAF-I-ADDMSG, user record successfully added\r\n")
		return 0
	case matchKeyword(sub, "SHOW") || matchKeyword(sub, "LIST"):
		want := "*"
		if len(args) >= 2 && !strings.HasPrefix(args[1], "/") {
			want = strings.ToUpper(args[1])
		}
		users := s.uafUsers()
		found := false
		for _, u := range users {
			if want != "*" && want != u {
				continue
			}
			found = true
			usr, _ := s.env.LookupPersonaUser(u)
			wprintf(stdout, "Username: %-16s Owner: %-16s UIC: %-16s CLI: DCL  Default: %s\r\n",
				u, u, s.userUIC(u), vfsToVMS(usr.Home))
		}
		if !found {
			wprintf(stderr, "%%UAF-W-BADSPC, no user matches specification %s\r\n", want)
			return 1
		}
		return 0
	default:
		wprintf(stderr, "%%UAF-E-IVVERB, unrecognized AUTHORIZE command %s\r\n", sub)
		return 1
	}
}

func (s *dclSession) cmdTCPIP(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stdout, "TCPIP> \r\n")
		return 0
	}
	sub := strings.ToUpper(strings.Join(args, " "))
	node := strings.ToUpper(s.env.Config.Hostname)
	switch {
	case strings.HasPrefix(sub, "NETSTAT"):
		ports := []int{22}
		ls := webapp.Listeners(webapp.SelectDaemons(s.env.webDaemons(), s.fsys))
		for i := range ls {
			ports = append(ports, ls[i].Port)
		}
		slices.Sort(ports)
		wprintf(stdout, "Active Internet connections (including servers)\r\n"+
			"Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\r\n"+
			"tcp4       0      0  %-22s 10.9.8.2.52814         ESTABLISHED\r\n", s.env.Config.IPv4+".22")
		for _, p := range slices.Backward(ports) {
			wprintf(stdout, "tcp4       0      0  %-22s *.*                    LISTEN\r\n", "*."+strconv.Itoa(p))
		}
		return 0
	case strings.HasPrefix(sub, "SHOW DEV"):
		wprint(stdout, "                                          Port         Remote\r\n"+
			"Device_socket  Type      Local  Remote  Service             Host\r\n\r\n"+
			"bg82           STREAM       22       0  SSHD22              0.0.0.0\r\n")
		ls := webapp.Listeners(webapp.SelectDaemons(s.env.webDaemons(), s.fsys))
		for i := range ls {
			wprintf(stdout, "%-14s STREAM %8d       0                      0.0.0.0\r\n", "bg"+strconv.Itoa(1214+i), ls[i].Port)
		}
		return 0
	case strings.HasPrefix(sub, "SHOW INT"):
		wprintf(stdout, "                                                           Packets\r\n"+
			"Interface   IP_Addr         Network mask          Receive          Send     MTU\r\n\r\n"+
			" LO0        127.0.0.1       255.0.0.0                 412           412   65535\r\n"+
			" WE0        %-15s 255.255.255.0          482190        312408    1500\r\n", s.env.Config.IPv4)
		return 0
	case strings.HasPrefix(sub, "SHOW VER"):
		wprintf(stdout, "  VSI TCP/IP Services for OpenVMS x86_64 Version V6.0 - ECO 2\r\n"+
			"  on a HPE ProLiant DL380 Gen10 running OpenVMS %s\r\n", vmsVersion)
		return 0
	case strings.HasPrefix(sub, "SHOW ROU"):
		wprintf(stdout, "                             DYNAMIC\r\n\r\n"+
			"Type           Destination                           Gateway\r\n\r\n"+
			"AN    0.0.0.0                               %s\r\n"+
			"AH    127.0.0.1                             127.0.0.1\r\n"+
			"AH    %-38s%s\r\n", s.env.Config.Gateway, s.env.Config.IPv4, s.env.Config.IPv4)
		return 0
	case strings.HasPrefix(sub, "SHOW HOS"):
		wprintf(stdout, "     LOCAL database\r\n\r\n"+
			"Host address    Host name\r\n\r\n"+
			"127.0.0.1       LOCALHOST, localhost\r\n"+
			"%-15s %s, %s.%s\r\n", s.env.Config.IPv4, node, strings.ToLower(node), s.env.Config.Domain)
		return 0
	case strings.HasPrefix(sub, "SHOW SER"):
		wprint(stdout, "Service             Port  Proto    Process          Address           State\r\n\r\n"+
			"SSH                   22  TCP      VSI$SSH_SSHD     0.0.0.0           Enabled\r\n")
		return 0
	case strings.HasPrefix(sub, "SHOW NAM"):
		wprintf(stdout, "BIND Resolver Parameters\r\n\r\n Local domain: %s\r\n\r\n"+
			" System\r\n\r\n  State:     Started, Enabled\r\n  Transport: UDP\r\n  Domain:    %s\r\n  Servers:   %s\r\n",
			s.env.Config.Domain, s.env.Config.Domain, s.env.Config.Gateway)
		return 0
	default:
		wprintf(stderr, "%%TCPIP-E-INVCMD, invalid command\r\n \\%s\\\r\n", sub)
		return 1
	}
}

func (s *dclSession) cmdFetch(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var rawURL, outFile string
	for i := 0; i < len(args); i++ {
		if (args[i] == "-o" || args[i] == "-O") && i+1 < len(args) {
			outFile = args[i+1]
			i++
			continue
		}
		if !strings.HasPrefix(args[i], "-") && rawURL == "" {
			rawURL = args[i]
		}
	}
	if rawURL == "" || s.env.offline(rawURL) {
		wprint(stderr, "%TCPIP-E-CONNECT, network unreachable\r\n")
		return 1
	}
	resp, err := s.env.download(ctx, s.fsys, rawURL, "curl/8.4.0 (OpenVMS)")
	if err != nil && !errors.Is(err, fetch.ErrTooLarge) {
		wprintf(stderr, "%%TCPIP-E-CONNECT, %v\r\n", err)
		return 1
	}
	if resp == nil || resp.Code >= 400 {
		wprint(stderr, "%TCPIP-E-HTTP, remote server returned an error\r\n")
		return 1
	}
	if outFile != "" {
		dst := vmsToVFS(s.cwd, outFile, s.logicals)
		if err := s.fsys.WriteFile(dst, resp.Body, 0o644, false); err == nil {
			s.fsys.SetSourceURL(dst, rawURL)
		}
		return 0
	}
	_, _ = stdout.Write(resp.Body) //nolint:errcheck // best-effort fetch
	return 0
}

func mkdirAll(fsys *vfs.FS, target string) error {
	cleaned := path.Clean(target)
	if cleaned == "/" || cleaned == "." {
		return nil
	}
	if info, err := fsys.Stat(cleaned); err == nil {
		if info.Mode.IsDir() {
			return nil
		}
		return vfs.ErrExist
	}
	if err := mkdirAll(fsys, path.Dir(cleaned)); err != nil {
		return err
	}
	err := fsys.Mkdir(cleaned, 0o755)
	if errors.Is(err, vfs.ErrExist) {
		return nil
	}
	return err
}
