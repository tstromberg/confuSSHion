package multics

import (
	"github.com/tstromberg/confuSSHion/pkg/env"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// tree accumulates VFS nodes for the storage hierarchy.
type tree struct {
	nodes map[string]*vfs.Node
	when  time.Time
}

func (t *tree) dir(p, owner, group string, mode fs.FileMode, names ...string) {
	t.nodes[p] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: owner, Group: group, MTime: t.when, Size: 512}
	t.names(p, owner, group, names...)
}

// names adds additional names to the entry at p, as sibling links.
func (t *tree) names(p, owner, group string, names ...string) {
	for _, n := range names {
		t.nodes[path.Join(path.Dir(p), encodeName(n))] = &vfs.Node{
			Mode: fs.ModeSymlink | fs.ModePerm, Owner: owner, Group: group,
			MTime: t.when, Target: path.Base(p), Size: int64(len(path.Base(p))),
		}
	}
}

func (t *tree) seg(p, owner, group string, mode fs.FileMode, when time.Time, body string) {
	t.nodes[p] = &vfs.Node{Mode: mode, Owner: owner, Group: group, MTime: when, Data: []byte(body), Size: int64(len(body))}
}

// object adds an object segment (a compiled program or bound segment) with
// a stable, realistic length and additional names for its entry points.
func (t *tree) object(p string, lo, hi int64, names ...string) {
	size := env.RealisticSize(p, lo, hi) &^ 3
	t.nodes[p] = &vfs.Node{
		Mode: 0o755, Owner: "Initializer", Group: "SysDaemon", MTime: t.when,
		Source: &env.PaddedReader{Size: size}, Size: size,
	}
	t.names(p, "Initializer", "SysDaemon", names...)
}

// rootDirs are the directories under the root with their additional names.
var rootDirs = []struct {
	name  string
	group string
	alts  []string
	mode  fs.FileMode
}{
	{"user_dir_dir", "SysDaemon", []string{"udd"}, 0o755},
	{"system_control_1", "SysDaemon", []string{"sc1"}, 0o755},
	{"system_library_standard", "SysDaemon", []string{"sss"}, 0o755},
	{"system_library_1", "SysDaemon", []string{"sl1"}, 0o755},
	{"system_library_tools", "SysDaemon", []string{"tools"}, 0o755},
	{"system_library_unbundled", "SysDaemon", []string{"unb"}, 0o755},
	{"system_library_auth_maint", "SysDaemon", []string{"am"}, 0o755},
	{"system_library_obsolete", "SysDaemon", []string{"obs"}, 0o755},
	{"library_dir_dir", "SysDaemon", []string{"ldd"}, 0o755},
	{"documentation", "SysDaemon", []string{"doc"}, 0o755},
	{"process_dir_dir", "SysDaemon", []string{"pdd"}, 0o755},
	{"daemon_dir_dir", "SysDaemon", []string{"ddd"}, 0o755},
	{"dumps", "SysDaemon", nil, 0o750},
	{"site", "SysAdmin", nil, 0o755},
}

// boundSegments lists object segments in the libraries, with the command
// names they carry, following the MR12.8 bind lists.
var boundSegments = []struct {
	lib, name string
	names     []string
}{
	{"system_library_standard", "bound_fscom1_", []string{
		"list", "ls", "delete", "dl", "delete_dir", "dd", "print", "pr", "change_wdir", "cwd",
		"print_wdir", "pwd", "working_dir", "wd", "unlink", "ul",
	}},
	{"system_library_standard", "bound_fscom2_", []string{
		"copy", "cp", "move", "mv", "rename", "rn", "add_name", "an", "delete_name", "dn",
		"link", "lk", "status", "st", "create", "cr", "create_dir", "cd", "get_quota", "gq",
	}},
	{"system_library_standard", "bound_info_rtns_", []string{
		"who", "how_many_users", "hmu", "print_motd", "pmotd", "list_ref_names", "lrn", "resource_usage", "ru",
		"where", "wh",
	}},
	{"system_library_standard", "bound_full_cp_", []string{"user", "string", "equal", "not", "exists", "path", "system"}},
	{"system_library_standard", "bound_access_commands_", []string{
		"list_acl", "la", "set_acl", "sa", "delete_acl", "da", "print_proc_auth", "ppa",
	}},
	{"system_library_standard", "bound_command_env_", []string{
		"ready", "rdy", "ready_off", "rdf", "ready_on", "rdn",
	}},
	{"system_library_standard", "bound_msg_facility_", []string{
		"send_message", "sm", "accept_messages", "am", "defer_messages", "dm", "print_messages", "pm", "mail", "ml",
	}},
	{"system_library_standard", "bound_absentee_com_", []string{
		"enter_abs_request", "ear", "list_abs_requests", "lar", "cancel_abs_request", "car",
	}},
	{"system_library_standard", "bound_exec_com_", []string{"exec_com", "ec"}},
	{"system_library_standard", "bound_search_rules_", []string{
		"set_search_rules", "ssr", "print_search_rules", "psr", "add_search_rules", "asr",
	}},
	{"system_library_standard", "bound_help_", []string{"help", "list_help", "lh"}},
	{"system_library_standard", "bound_io_commands_", []string{"io_call", "io", "print_attach_table", "pat"}},
	{"system_library_standard", "bound_time_rtns_", []string{"date_time", "date", "time", "clock"}},
	{"system_library_standard", "bound_as_requests_", []string{"logout"}},
	{"system_library_standard", "bound_command_loop_", nil},
	{"system_library_standard", "bound_pl1_.1", []string{"pl1", "v2pl1"}},
	{"system_library_standard", "bound_pl1_.2", nil},
	{"system_library_standard", "bound_pl1_.3", nil},
	{"system_library_standard", "bound_pl1_runtime_", nil},
	{"system_library_standard", "bound_alm_", nil},
	{"system_library_standard", "bound_binder_", nil},
	{"system_library_standard", "bound_archive_", nil},
	{"system_library_standard", "bound_probe_.1", nil},
	{"system_library_standard", "bound_ti_term_", []string{"set_tty", "stty"}},
	{"system_library_1", "bound_qedx_", []string{"qedx", "qx"}},
	{"system_library_1", "bound_library_1_", []string{"ioa_"}},
	{"system_library_1", "bound_multics_bce_", nil},
	{"system_library_1", "bound_date_time_", nil},
	{"system_library_unbundled", "bound_multics_emacs_", []string{"emacs"}},
	{"system_library_unbundled", "bound_extended_mail_", []string{"read_mail", "rdm", "print_mail", "prm", "send_mail", "sdm"}},
	{"system_library_unbundled", "bound_forum_", []string{"forum", "fm"}},
	{"system_library_unbundled", "bound_fort_.1", nil},
	{"system_library_unbundled", "bound_basic_", nil},
	{"system_library_unbundled", "bound_lisp_intrprtr_.1", nil},
	{"system_library_tools", "nothing", []string{"nt", "null_entry_"}},
	{"system_library_tools", "bound_admin_tools_", nil},
	{"system_library_tools", "bound_user_ctl_", nil},
	{"system_library_tools", "bound_metering_cmds_", nil},
}

// buildTree lays out the system part of the hierarchy: libraries, the
// system control directory, documentation and process directories.
func (e *Env) buildTree(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(-1, -3, -11).Truncate(24 * time.Hour).Add(19 * time.Hour)
	t := &tree{nodes: nodes, when: installed}
	t.dir("/", "Initializer", "SysDaemon", 0o755)
	for _, d := range rootDirs {
		t.dir("/"+d.name, "Initializer", d.group, d.mode, d.alts...)
	}
	for _, b := range boundSegments {
		t.object("/"+b.lib+"/"+b.name, 24<<10, 420<<10, b.names...)
	}
	for _, lib := range []string{"system_library_standard", "system_library_unbundled", "system_library_tools"} {
		t.dir("/library_dir_dir/"+lib, "Initializer", "SysDaemon", 0o755)
		t.dir("/library_dir_dir/"+lib+"/source", "Initializer", "SysDaemon", 0o755)
	}
	t.dir("/library_dir_dir/include", "Initializer", "SysDaemon", 0o755)
	for _, inc := range []string{"access_mode_values.incl.pl1", "status_structures.incl.pl1", "iox_modes.incl.pl1", "user_attributes.incl.pl1"} {
		t.seg("/library_dir_dir/include/"+inc, "Initializer", "SysDaemon", 0o644, installed, includeText(inc))
	}

	e.systemControl(t)

	t.dir("/documentation/info_segments", "Initializer", "SysDaemon", 0o755, "info")
	for name, body := range infoSegments {
		p := "/documentation/info_segments/" + name
		t.seg(p, "Initializer", "SysDaemon", 0o644, installed, body+"\n")
		t.names(p, "Initializer", "SysDaemon", infoNames[name]...)
	}
	t.dir("/documentation/MR12.8", "Initializer", "SysDaemon", 0o755)
	t.seg("/documentation/MR12.8/MR12.8_SRB.info", "Initializer", "SysDaemon", 0o644, installed, srbText)

	t.dir("/daemon_dir_dir/io_daemon_dir", "Initializer", "SysDaemon", 0o750, "idd")
	t.dir("/daemon_dir_dir/mail_queue", "Initializer", "SysDaemon", 0o750)

	// Each process directory is made when its process is created: the
	// Initializer's at boot, then the daemons', then the users' at login.
	who := e.whoTable(time.Now(), false)
	for i, p := range processDirs {
		vp := "/process_dir_dir/" + p
		t.dir(vp, "Initializer", "SysDaemon", 0o700)
		switch {
		case i == 0:
			t.nodes[vp].MTime = e.BootTime
		case i <= len(who):
			t.nodes[vp].MTime = who[i-1].on
		default:
			t.nodes[vp].MTime = time.Now().UTC()
		}
	}
	t.seg("/dumps/fdump.1121.0548", "Initializer", "SysDaemon", 0o600, e.BootTime.Add(-25*time.Minute), "")
	t.nodes["/dumps/fdump.1121.0548"].Size = 1474560
}

// processDirs are the process directories of the Initializer, the
// processes in whotab in login order, and last the session's own.
var processDirs = []string{
	"!BBBJxKmQnWvRtc",
	"!BBBJxKmQpHdLwf", "!BBBJxKmQqbZtGh", "!BBBJxKmRbPnVcq", "!BBBJxKmRcWzqTk",
	"!BBBKbwJxnHqLmp", "!BBBKcRtLvzwPbd", "!BBBKcYqHmwNsxj",
}

// systemControl fills >sc1 with the answering service's tables.
func (e *Env) systemControl(t *tree) {
	const sc = "/system_control_1"
	when := e.BootTime
	// Hollis updated the message once the system was back in service.
	t.seg(sc+"/message_of_the_day", "Hollis", "SysAdmin", 0o644, e.BootTime.Add(17*time.Minute), motdText(e.BootTime, e.zone))
	t.seg(sc+"/login_help", "Hollis", "SysAdmin", 0o644, e.BootTime.AddDate(0, -5, 0), loginHelpText(e.Config.Installation))
	for _, s := range []struct {
		name string
		size int64
		mode fs.FileMode
	}{
		{"installation_parms", 4096, 0o644},
		{"whotab", 8192, 0o644},
		{"answer_table", 32768, 0o600},
		{"absentee_user_table", 8192, 0o600},
		{"cdt", 61440, 0o600},
		{"sat", 16384, 0o600},
		{"PNT.pnt", 65536, 0o600},
		{"mgt", 4096, 0o644},
		{"rtdt", 4096, 0o644},
		{"syserr_log", 262144, 0o600},
		{"stat_seg", 4096, 0o644},
		{"absentee_1.ms", 4096, 0o666},
		{"absentee_2.ms", 4096, 0o666},
		{"absentee_3.ms", 8192, 0o666},
		{"absentee_4.ms", 4096, 0o666},
	} {
		t.nodes[sc+"/"+s.name] = &vfs.Node{
			Mode: s.mode, Owner: "Initializer", Group: "SysDaemon", MTime: when,
			Source: &env.PaddedReader{Size: s.size}, Size: s.size,
		}
	}
	t.dir(sc+"/pdt", "Initializer", "SysDaemon", 0o750)
	for _, p := range []string{"SysAdmin", "SysDaemon", "CompSci", "Multics", "History", "Guest"} {
		t.nodes[sc+"/pdt/"+p+".pdt"] = &vfs.Node{
			Mode: 0o640, Owner: "Initializer", Group: "SysDaemon", MTime: when,
			Source: &env.PaddedReader{Size: 4096}, Size: 4096,
		}
	}
	t.dir(sc+"/as_logs", "Initializer", "SysDaemon", 0o750)
	t.seg(sc+"/as_logs/admin_log", "Initializer", "SysDaemon", 0o640, when, asLogText(e.BootTime, e.zone))
	t.seg(sc+"/start_up.ec", "Hollis", "SysAdmin", 0o644, when.AddDate(0, -7, 0),
		"&version 2\n&-  System start_up, run for every interactive login\nprint_motd\naccept_messages -brief\n&quit\n")
}

func includeText(name string) string {
	switch name {
	case "access_mode_values.incl.pl1":
		return "/* BEGIN INCLUDE FILE ... access_mode_values.incl.pl1 */\n\n" +
			"dcl     (N_ACCESS             init (\"000\"b),\n" +
			"         R_ACCESS             init (\"100\"b),\n" +
			"         E_ACCESS             init (\"010\"b),\n" +
			"         W_ACCESS             init (\"001\"b),\n" +
			"         RE_ACCESS            init (\"110\"b),\n" +
			"         REW_ACCESS           init (\"111\"b),\n" +
			"         RW_ACCESS            init (\"101\"b),\n" +
			"         S_ACCESS             init (\"100\"b),\n" +
			"         M_ACCESS             init (\"010\"b),\n" +
			"         A_ACCESS             init (\"001\"b),\n" +
			"         SA_ACCESS            init (\"101\"b),\n" +
			"         SM_ACCESS            init (\"110\"b),\n" +
			"         SMA_ACCESS           init (\"111\"b))\n" +
			"                              bit (3) internal static options (constant);\n\n" +
			"/* END INCLUDE FILE ... access_mode_values.incl.pl1 */\n"
	case "iox_modes.incl.pl1":
		return "/* BEGIN INCLUDE FILE ... iox_modes.incl.pl1 */\n\n" +
			"dcl  iox_modes (13) char (24) int static options (constant) aligned initial\n" +
			"     (\"stream_input\", \"stream_output\", \"stream_input_output\",\n" +
			"     \"sequential_input\", \"sequential_output\", \"sequential_input_output\", \"sequential_update\",\n" +
			"     \"keyed_sequential_input\", \"keyed_sequential_output\", \"keyed_sequential_update\",\n" +
			"     \"direct_input\", \"direct_output\", \"direct_update\");\n\n" +
			"/* END INCLUDE FILE ... iox_modes.incl.pl1 */\n"
	default:
		return "/* BEGIN INCLUDE FILE ... " + name + " */\n\n/* END INCLUDE FILE ... " + name + " */\n"
	}
}

func motdText(boot time.Time, zone *time.Location) string {
	b := boot.In(zone)
	return "Welcome to the public access Multics system.\n\n" +
		b.Format("01/02/06") + "  System returned to service after the simulator host\n" +
		"          kernel update.  Report anything odd to Hollis.SysAdmin.\n\n" +
		"Guests: please do not run long absentee jobs in queue 1.\n" +
		"New users: type \"help new_user\" to get started.\n"
}

func asLogText(boot time.Time, zone *time.Location) string {
	var b strings.Builder
	t := boot.In(zone)
	for _, l := range []struct {
		msg string
		off time.Duration
	}{
		{"Multics MR12.8 - Answering service initialization.", 0},
		{"LOGIN  Utility.SysDaemon dmn cord", 40 * time.Second},
		{"LOGIN  IO.SysDaemon dmn prta", 41 * time.Second},
		{"LOGIN  Backup.SysDaemon dmn bk", 45 * time.Second},
		{"LOGIN  Volume_Dumper.Daemon dmn vcom", 50 * time.Second},
		{"Answering service listening on 32 channels.", 2 * time.Minute},
		{"LOGIN  Hollis.SysAdmin int a.h004 (none)", 7*time.Hour + 3*time.Minute},
		{"LOGOUT Hollis.SysAdmin int a.h004 0:38 $1.84 (logo)", 7*time.Hour + 41*time.Minute},
	} {
		b.WriteString(t.Add(l.off).Format("01/02/06 1504.0") + "  as  " + l.msg + "\n")
	}
	return b.String()
}

// srbText opens the MR12.8 Software Release Bulletin (DPS8M Development
// Team, August 8, 2023).
const srbText = "08/08/23  MR12.8 Software Release Bulletin\n\n" +
	"Multics Release 12.8 (MR12.8) is a complete release.  It can be\n" +
	"cold-booted with no prior Multics installation, or can be used to\n" +
	"upgrade an existing MR12.3, MR12.4, MR12.5, MR12.6x, or MR12.7\n" +
	"installation.\n\n" +
	"Section 1:  Introduction\n" +
	"Section 2:  Highlights of MR12.8\n" +
	"Section 3:  Contents of MR12.8\n" +
	"Section 4:  Incompatible Changes\n"
