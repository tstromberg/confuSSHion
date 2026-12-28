package shell

import (
	"crypto/sha256"
	"fmt"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

type groupRecord struct {
	name    string
	pw      string
	members []string
	gid     int
}

func readPasswdRecords(fsys *vfs.FS) []passwdRecord {
	raw, err := fsys.ReadFile("/etc/passwd")
	if err != nil {
		return nil
	}
	var out []passwdRecord
	for line := range strings.Lines(string(raw)) {
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		f := strings.Split(trimmed, ":")
		if len(f) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, passwdRecord{
			name:   f[0],
			pw:     f[1],
			uid:    uid,
			gid:    gid,
			gecos:  f[4],
			home:   f[5],
			shell:  f[6],
			exists: true,
		})
	}
	return out
}

func writePasswdRecords(fsys *vfs.FS, records []passwdRecord) error {
	var sb strings.Builder
	for _, r := range records {
		fmt.Fprintf(&sb, "%s:%s:%d:%d:%s:%s:%s\n", r.name, r.pw, r.uid, r.gid, r.gecos, r.home, r.shell)
	}
	return fsys.WriteFile("/etc/passwd", []byte(sb.String()), 0o644, false)
}

func readGroupLines(fsys *vfs.FS) []groupRecord {
	raw, err := fsys.ReadFile("/etc/group")
	if err != nil {
		return nil
	}
	var out []groupRecord
	for line := range strings.Lines(string(raw)) {
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		f := strings.Split(trimmed, ":")
		if len(f) < 3 {
			continue
		}
		gid, convErr := strconv.Atoi(f[2])
		if convErr != nil {
			continue
		}
		var members []string
		if len(f) >= 4 && f[3] != "" {
			members = splitCSV(f[3])
		}
		out = append(out, groupRecord{name: f[0], pw: f[1], gid: gid, members: members})
	}
	return out
}

func writeGroupLines(fsys *vfs.FS, groups []groupRecord) error {
	var sb strings.Builder
	for _, g := range groups {
		fmt.Fprintf(&sb, "%s:%s:%d:%s\n", g.name, g.pw, g.gid, strings.Join(g.members, ","))
	}
	return fsys.WriteFile("/etc/group", []byte(sb.String()), 0o644, false)
}

func findPasswdRecord(records []passwdRecord, name string) int {
	for i, r := range records {
		if r.name == name {
			return i
		}
	}
	return -1
}

func hasUID(records []passwdRecord, uid int) bool {
	for _, r := range records {
		if r.uid == uid {
			return true
		}
	}
	return false
}

func allocateUID(records []passwdRecord, cfg UserAdmConfig, opts userAddOpts) int {
	if opts.hasUID {
		return opts.uid
	}
	if opts.systemAcct {
		for uid := 999; uid >= 100; uid-- {
			if !hasUID(records, uid) {
				return uid
			}
		}
	}
	minUID := cfg.MinUID
	if minUID <= 0 {
		minUID = 1000
	}
	next := minUID
	for _, r := range records {
		if r.uid >= minUID && r.uid < 30000 && r.uid >= next {
			next = r.uid + 1
		}
	}
	return next
}

func allocateGID(groups []groupRecord, minGID int) int {
	next := minGID
	for _, g := range groups {
		if g.gid >= minGID && g.gid < 30000 && g.gid >= next {
			next = g.gid + 1
		}
	}
	return next
}

func findGroupGID(groups []groupRecord, nameOrGID string) (int, bool) {
	if gid, err := strconv.Atoi(nameOrGID); err == nil {
		for _, g := range groups {
			if g.gid == gid {
				return gid, true
			}
		}
		return gid, true
	}
	for _, g := range groups {
		if g.name == nameOrGID {
			return g.gid, true
		}
	}
	return 0, false
}

func resolveOrCreatePrimaryGroup(groups *[]groupRecord, cfg UserAdmConfig, opts userAddOpts, uid int) (gid int, errMsg string) {
	if opts.primaryGrp != "" {
		foundGID, ok := findGroupGID(*groups, opts.primaryGrp)
		if !ok {
			return 0, fmt.Sprintf("group '%s' does not exist", opts.primaryGrp)
		}
		return foundGID, ""
	}
	if cfg.DefaultGroup != "" {
		if foundGID, ok := findGroupGID(*groups, cfg.DefaultGroup); ok {
			addMemberToGroup(groups, cfg.DefaultGroup, opts.user)
			return foundGID, ""
		}
	}
	if foundGID, ok := findGroupGID(*groups, opts.user); ok {
		return foundGID, ""
	}
	gid = uid
	if gid < 100 || hasGID(*groups, gid) {
		gid = allocateGID(*groups, max(cfg.MinUID, 1000))
	}
	*groups = append(*groups, groupRecord{name: opts.user, pw: groupPasswd(cfg), gid: gid})
	return gid, ""
}

func hasGID(groups []groupRecord, gid int) bool {
	for _, g := range groups {
		if g.gid == gid {
			return true
		}
	}
	return false
}

func groupPasswd(cfg UserAdmConfig) string {
	if cfg.GroupPasswd != "" {
		return cfg.GroupPasswd
	}
	switch cfg.Style {
	case UserDBMasterPasswd, UserDBClassicPasswd:
		return "*"
	case UserDBAIX:
		return "!"
	default:
		return "x"
	}
}

func addMemberToGroup(groups *[]groupRecord, grpName, user string) bool {
	for i := range *groups {
		if (*groups)[i].name == grpName {
			if !slices.Contains((*groups)[i].members, user) {
				(*groups)[i].members = append((*groups)[i].members, user)
			}
			return true
		}
	}
	return false
}

func removeMemberFromGroup(groups *[]groupRecord, grpName, user string) {
	for i := range *groups {
		if (*groups)[i].name != grpName {
			continue
		}
		(*groups)[i].members = slices.DeleteFunc((*groups)[i].members, func(m string) bool { return m == user })
	}
}

func removeMemberFromAllGroups(groups *[]groupRecord, user string) {
	for i := range *groups {
		(*groups)[i].members = slices.DeleteFunc((*groups)[i].members, func(m string) bool { return m == user })
	}
}

func renameMemberInGroups(groups *[]groupRecord, oldName, newName string) {
	for i := range *groups {
		for j, m := range (*groups)[i].members {
			if m == oldName {
				(*groups)[i].members[j] = newName
			}
		}
	}
}

func passwdFieldForStyle(cfg UserAdmConfig, user, pass string) string {
	switch cfg.Style {
	case UserDBMasterPasswd:
		return "*"
	case UserDBAIX:
		return "!"
	case UserDBClassicPasswd:
		if pass == "" {
			return "*"
		}
		return formatDESHash(user, pass)
	default:
		return "x"
	}
}

func formatHash(cfg UserAdmConfig, user, pass string) string {
	if pass == "" {
		if cfg.Style == UserDBMasterPasswd {
			return "*"
		}
		return "!"
	}
	if strings.HasPrefix(pass, "$") || strings.HasPrefix(pass, "{ssha") {
		return pass
	}
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789./"
	sum := sha256.Sum256([]byte(user + ":" + pass))
	var tail strings.Builder
	for i := range 32 {
		tail.WriteByte(alpha[int(sum[i])%len(alpha)])
	}
	prefix := cfg.HashPrefix
	if prefix == "" {
		prefix = "$y$j9T$"
	}
	return prefix + tail.String()[:12] + "$" + tail.String()
}

func formatDESHash(user, pass string) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789./"
	sum := sha256.Sum256([]byte("des:" + user + ":" + pass))
	var b strings.Builder
	for i := range 13 {
		b.WriteByte(alpha[int(sum[i])%len(alpha)])
	}
	return b.String()
}

func syncAuthDBAdd(fsys *vfs.FS, cfg UserAdmConfig, rec passwdRecord, pass string) error {
	switch cfg.Style {
	case UserDBShadow:
		raw, readErr := fsys.ReadFile("/etc/shadow")
		if readErr != nil {
			raw = nil
		}
		day := int(time.Now().UTC().Unix() / 86400)
		line := fmt.Sprintf("%s:%s:%d:0:99999:7:::\n", rec.name, formatHash(cfg, rec.name, pass), day)
		return fsys.WriteFile("/etc/shadow", appendLineBytes(raw, line), 0o640, false)
	case UserDBMasterPasswd:
		raw, readErr := fsys.ReadFile("/etc/master.passwd")
		if readErr != nil {
			raw = nil
		}
		line := fmt.Sprintf("%s:%s:%d:%d:staff:0:0:%s:%s:%s\n",
			rec.name, formatHash(cfg, rec.name, pass), rec.uid, rec.gid, rec.gecos, rec.home, rec.shell)
		return fsys.WriteFile("/etc/master.passwd", appendLineBytes(raw, line), 0o600, false)
	case UserDBAIX:
		raw, readErr := fsys.ReadFile("/etc/security/passwd")
		if readErr != nil {
			raw = nil
		}
		stanza := fmt.Sprintf("\n%s:\n\tpassword = %s\n\tlastupdate = %d\n",
			rec.name, formatHash(cfg, rec.name, pass), time.Now().UTC().Unix())
		return fsys.WriteFile("/etc/security/passwd", appendLineBytes(raw, stanza), 0o600, false)
	default:
		return nil
	}
}

func authDBPathForStyle(style UserDBStyle) string {
	switch style {
	case UserDBShadow:
		return "/etc/shadow"
	case UserDBMasterPasswd:
		return "/etc/master.passwd"
	default:
		return ""
	}
}

func syncAuthDBMod(fsys *vfs.FS, cfg UserAdmConfig, user, newPass string, hasPass bool, lockMode string) error {
	dbPath := authDBPathForStyle(cfg.Style)
	if dbPath == "" {
		return nil
	}
	raw, err := fsys.ReadFile(dbPath)
	if err != nil {
		return err
	}
	var out []string
	for line := range strings.Lines(string(raw)) {
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}
		f := strings.Split(trimmed, ":")
		if len(f) >= 2 && f[0] == user {
			if hasPass {
				f[1] = formatHash(cfg, user, newPass)
			}
			switch lockMode {
			case "lock":
				if !strings.HasPrefix(f[1], "!") {
					f[1] = "!" + f[1]
				}
			case "unlock":
				f[1] = strings.TrimPrefix(f[1], "!")
			default:
			}
			trimmed = strings.Join(f, ":")
		}
		out = append(out, trimmed)
	}
	return fsys.WriteFile(dbPath, []byte(strings.Join(out, "\n")+"\n"), 0o600, false)
}

func syncAuthDBDel(fsys *vfs.FS, cfg UserAdmConfig, user string) error {
	dbPath := authDBPathForStyle(cfg.Style)
	if dbPath == "" {
		return nil
	}
	raw, err := fsys.ReadFile(dbPath)
	if err != nil {
		return err
	}
	var out []string
	for line := range strings.Lines(string(raw)) {
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}
		if name, _, ok := strings.Cut(trimmed, ":"); ok && name == user {
			continue
		}
		out = append(out, trimmed)
	}
	return fsys.WriteFile(dbPath, []byte(strings.Join(out, "\n")+"\n"), 0o600, false)
}

func ensureHomeDir(fsys *vfs.FS, dir string) {
	cleaned := path.Clean(dir)
	var parts []string
	for cur := cleaned; cur != "/" && cur != "."; cur = path.Dir(cur) {
		if _, err := fsys.Stat(cur); err == nil {
			break
		}
		parts = append(parts, cur)
	}
	for _, d := range slices.Backward(parts) {
		if err := fsys.Mkdir(d, 0o755); err != nil {
			break
		}
	}
}

func appendLineBytes(orig []byte, line string) []byte {
	var sb strings.Builder
	sb.Write(orig)
	if len(orig) > 0 && orig[len(orig)-1] != '\n' {
		sb.WriteByte('\n')
	}
	sb.WriteString(line)
	return []byte(sb.String())
}

func splitCSV(s string) []string {
	var out []string
	for item := range strings.SplitSeq(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}
