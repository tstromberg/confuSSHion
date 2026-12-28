package multics

import (
	"fmt"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// home seeds one Person's home directory.
type home struct {
	now    time.Time
	t      *tree
	e      *Env
	person string
	proj   string
	dir    string
}

func (h *home) file(name string, ago time.Duration, body string) {
	h.t.seg(h.dir+"/"+encodeName(name), h.person, h.proj, 0o644, h.now.Add(-ago), body)
}

func (h *home) private(name string, ago time.Duration, body string) {
	h.t.seg(h.dir+"/"+encodeName(name), h.person, h.proj, 0o600, h.now.Add(-ago), body)
}

func (h *home) subdir(name string, ago time.Duration) *home {
	p := h.dir + "/" + encodeName(name)
	h.t.nodes[p] = &vfs.Node{Mode: h.t.nodes[h.dir].Mode, Owner: h.person, Group: h.proj, MTime: h.now.Add(-ago), Size: 512}
	return &home{t: h.t, e: h.e, person: h.person, proj: h.proj, dir: p, now: h.now}
}

// object adds a compiled program in the home directory.
func (h *home) object(name string, ago time.Duration, size int64) {
	p := h.dir + "/" + encodeName(name)
	h.t.nodes[p] = &vfs.Node{
		Mode: 0o755, Owner: h.person, Group: h.proj, MTime: h.now.Add(-ago),
		Source: &env.PaddedReader{Size: size}, Size: size, Origin: "pl1",
	}
}

// mail fills the Person's mailbox.
func (h *home) mail(msgs ...mailMessage) {
	var b strings.Builder
	for _, m := range msgs {
		fmt.Fprintf(&b, "\x1eFrom: %s\nDate: %s\nSubject: %s\nTo: %s.%s\n\n%s\n", m.from, m.date, m.subject, h.person, h.proj, m.body)
	}
	h.private(h.person+".mbx", 2*time.Hour, b.String())
}

// absout renders the output segment of an absentee job.
func (h *home) absout(start time.Time, commands []string, output []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Absentee user %s.%s logged in: %s\n\n", h.person, h.proj, h.e.dateTime(start))
	t := start
	for i, c := range commands {
		t = t.Add(time.Duration(20+i*13) * time.Second)
		b.WriteString(c + "\n")
		if i < len(output) && output[i] != "" {
			b.WriteString(output[i] + "\n")
		}
		fmt.Fprintf(&b, "r %s %.3f %d\n\n", t.In(h.e.zone).Format("15:04"), 0.08+float64(i)*0.137, 7+i*5)
	}
	fmt.Fprintf(&b, "Absentee user %s.%s logged out %s\nCPU usage %d sec, memory usage %.1f units\n",
		h.person, h.proj, h.e.dateTime(t.Add(9*time.Second)), 1+len(commands), 0.6+float64(len(commands))*0.3)
	return b.String()
}

const (
	day  = 24 * time.Hour
	week = 7 * day
)

// seedHomes builds the user directory hierarchy with the projects, home
// directories and years of accumulated files.
func (e *Env) seedHomes(nodes map[string]*vfs.Node) {
	now := time.Now().UTC().Truncate(time.Minute)
	t := &tree{nodes: nodes, when: e.BootTime.AddDate(-2, -1, 0)}
	for _, p := range []string{"SysAdmin", "SysDaemon", "CompSci", "Multics", "History", "Guest"} {
		t.dir("/user_dir_dir/"+p, "Initializer", p, 0o755)
	}
	for _, d := range []string{"Utility", "IO", "Backup"} {
		t.dir("/user_dir_dir/SysDaemon/"+d, d, "SysDaemon", 0o700)
	}
	homes := map[string]*home{}
	for _, a := range accounts {
		dir := homeOf(a.person, a.project)
		t.dir(dir, a.person, a.project, 0o755)
		homes[a.person] = &home{t: t, e: e, person: a.person, proj: a.project, dir: dir, now: now}
	}
	seedSysAdmin(homes["Repair"], homes["Hollis"])
	seedCompSci(homes["Pellegrini"], homes["Okafor"])
	seedHobbyists(homes["Lindqvist"], homes["Brandt"])
	seedHistory(homes["Varga"])
	g := homes["Guest"]
	g.file("start_up.ec", 40*week, "&version 2\n&- Guest start_up\nprint_motd\naccept_messages -brief\n&quit\n")
	g.mail()
	seedForum(t, now)
}

func seedSysAdmin(r, h *home) {
	r.file("start_up.ec", 61*week, "&version 2\n&-  start_up for the maintenance account\n"+
		"accept_messages -brief\nprint_motd\n&quit\n")
	r.file("weekly_accounting.absin", 58*week, "&version 2\n&trace &command off\n"+
		"&-  Weekly usage report, run Wednesdays at 0300 by Hollis.\n"+
		"cwd >system_control_1\nwho -long -all\nget_quota >udd\n"+
		"get_quota >udd>Guest\nlist -pn >udd>Guest -dr\n&quit\n")
	start := r.now.Add(-week).Truncate(day).Add(11 * time.Hour)
	r.file("weekly_accounting.absout", week-11*time.Hour, r.absout(start,
		[]string{"cwd >system_control_1", "get_quota >udd", "get_quota >udd>Guest"},
		[]string{"", "quota = 0; used = 41733", "quota = 20000; used = 2214"}))
	r.file("salvage.notes", 30*week, "Salvager runs, newest first\n\n"+
		r.e.dateTime(r.now.Add(-13*day))+"\n  Shutdown for host kernel update.  Clean shutdown, no salvage needed.\n"+
		"  Rebooted with \"boot star\" - came up in 4 minutes.\n\n"+
		r.e.dateTime(r.now.Add(-19*week))+"\n  Crash (simulator host OOM).  ESD failed, ran salvage_dirs on >udd\n"+
		"  and >sc1.  Two connection failures in >udd>Guest repaired.\n"+
		"  Lost the last 20 minutes of Okafor's edits, told him.\n\n"+
		r.e.dateTime(r.now.Add(-44*week))+"\n  Disk dska_03 had a damaged VTOCE after the host disk filled up.\n"+
		"  Moved the simulator image to the new SSD, see Hollis>host_migration.notes.\n")
	r.mail(
		mailMessage{
			from: "Utility.SysDaemon", date: r.e.dateTime(r.now.Add(-week + 3*time.Hour)), subject: "Absentee job completed",
			body: "Your absentee request weekly_accounting.absin completed normally.\nOutput is in >udd>SysAdmin>Repair>weekly_accounting.absout.",
		},
	)

	h.file("start_up.ec", 52*week, "&version 2\n&-  Hollis start_up\naccept_messages -brief\nprint_motd\nread_mail -brief -list -quit\n&quit\n")
	h.file("todo.text", 2*day, "To do\n\n"+
		"- review new account requests (registrations.text), 3 pending\n"+
		"- MR12.9 is out.  Read the SRB and plan the upgrade (mr12.9_upgrade.plan)\n"+
		"- Guest quota: raise to 750?  Okafor keeps hitting rqover\n"+
		"- check the backup tape images on the host, last good set is from Sunday\n"+
		"- answer Lindqvist about adding more FNP lines\n"+
		"- remove Brandt's old absentee job from queue 4 if it is still there\n")
	h.private("registrations.text", 3*day, "Pending account requests (copy from the web form mailbox on the host)\n\n"+
		"Person      Project   Reason\n"+
		"Tanaka      Guest     \"wants to try PL/I, saw the Multicians site\"\n"+
		"Moreau      History   \"working with Varga on the Bell Labs chapter\"\n"+
		"Kowalczyk   Guest     \"nostalgia - used Multics at university in 1984\"\n\n"+
		"Done: Okafor.CompSci (Pellegrini's course), Brandt.Multics\n")
	h.file("mr12.9_upgrade.plan", 4*day, "MR12.9 upgrade plan (DRAFT)\n\n"+
		"1. Full backup: shut down, copy the disk images on the host, keep 2 sets.\n"+
		"2. Read MR12.9 SRB/SIB - incompatible changes section first.\n"+
		"3. Test on the spare simulator instance (port 6181) with a copy of the disks.\n"+
		"4. Announce in message_of_the_day one week before.\n"+
		"5. ...\n")
	h.file("host_migration.notes", 44*week, "Simulator host migration\n\n"+
		"Moved the dps8m instance to the new box.  Telnet on port 6180 is\n"+
		"forwarded from the front host.  The disk images live on the SSD now.\n"+
		"Remember: the FNP config in the .ini must match the CMF or the\n"+
		"answering service will not listen on the new lines.\n")
	h.file("backup_tapes.list", 6*day, "Backup tape images (host side), newest first\n\n"+
		"  incr_"+h.now.Add(-6*day).Format("060102")+".tap   incremental   >udd >sc1\n"+
		"  incr_"+h.now.Add(-13*day).Format("060102")+".tap   incremental   >udd >sc1\n"+
		"  full_"+h.now.Add(-27*day).Format("060102")+".tap   complete      all logical volumes\n")
	h.file("fnp_channels.notes", 15*week, "FNP a: HSLA lines a.h000 - a.h031 for telnet.\n"+
		"a.h000 is reserved for the console attach; guests usually land around a.h010.\n"+
		"Lindqvist asked for 16 more lines.  Need a CMF change and a reboot.\n")
	h.mail(
		mailMessage{
			from: "Pellegrini.CompSci", date: h.e.dateTime(h.now.Add(-2*day - 4*time.Hour)), subject: "Student quotas",
			body: "Dana,\n\nThe CS201 students keep hitting their record quota when they compile\n" +
				"with -list.  Could you move another 2000 records to >udd>CompSci?\n\nThanks, Marco",
		},
		mailMessage{
			from: "Lindqvist.Multics", date: h.e.dateTime(h.now.Add(-26 * time.Hour)), subject: "More FNP lines?",
			body: "Hi Dana - on Saturdays all 32 lines are busy.  I can help with the\nCMF and the .ini change if you want.  -- Erik",
		},
		mailMessage{
			from: "Varga.History", date: h.e.dateTime(h.now.Add(-5 * time.Hour)), subject: "Moreau account",
			body: "Could you register Moreau on History?  We are writing the Bell Labs\nchapter together.  Thank you!\n\nIlona",
		},
	)
}

const helloPL1 = `hello: procedure options (main);

/* First program for CS201: prints a greeting. */

     put skip list ("Hello from Multics!");

end hello;
`

const sortPL1 = `sort_example: procedure options (main);

/* Insertion sort of a small fixed array, used in lecture 4. */

dcl  a (8) fixed bin init (31, 4, 15, 9, 26, 5, 35, 8);
dcl  (i, j, t) fixed bin;

     do i = 2 to hbound (a, 1);
          t = a (i);
          do j = i - 1 to 1 by -1 while (a (j) > t);
               a (j + 1) = a (j);
          end;
          a (j + 1) = t;
     end;

     put skip list ((a (i) do i = 1 to hbound (a, 1)));

end sort_example;
`

const hw2PL1 = `hw2: procedure options (main);

/* CS201 homework 2: count the words in a segment.
   Not finished - get_line loop still wrong. */

dcl  iox_$user_input ptr external;
dcl  iox_$get_line entry (ptr, ptr, fixed bin (21), fixed bin (21), fixed bin (35));
dcl  buffer char (256);
dcl  (n_read, words) fixed bin (21);
dcl  code fixed bin (35);

     words = 0;
     do while (code = 0);
          call iox_$get_line (iox_$user_input, addr (buffer), length (buffer), n_read, code);
          words = words + count_words (substr (buffer, 1, n_read));
     end;
     put skip list ("words:", words);

count_words: procedure (line) returns (fixed bin);
dcl  line char (*);
     return (0);   /* TODO */
end count_words;

end hw2;
`

func seedCompSci(p, o *home) {
	p.file("start_up.ec", 70*week, "&version 2\nprint_motd\naccept_messages -brief\n&quit\n")
	c := p.subdir("cs201", 16*week)
	c.file("syllabus.text", 16*week, "CS201  Systems Programming in PL/I (on Multics)\n\n"+
		"Week 1   Logging in, the hierarchy, list/print/cwd\n"+
		"Week 2   qedx and emacs; pl1 and the -list option\n"+
		"Week 3   Segments, linking, the dynamic linker\n"+
		"Week 4   Arrays and sorting (sort.pl1)\n"+
		"Week 5   iox_ and the I/O system\n"+
		"Week 6   Absentee jobs and exec_com\n")
	c.file("sort.pl1", 12*week, sortPL1)
	c.file("assign2.info", 9*week, "Assignment 2: write hw2.pl1, a program that counts the words\n"+
		"read from user_input.  Submit by linking it into >udd>CompSci>Pellegrini>cs201>submit.\n")
	c.subdir("submit", 9*week)
	c.private("grades.text", 3*week, "CS201 grades\n\nOkafor     A1 92   A2 --\nTanaka     (not registered yet)\n")
	p.mail()

	o.file("start_up.ec", 15*week, "&version 2\nprint_motd\naccept_messages -brief\n&quit\n")
	o.file("hello.pl1", 14*week, helloPL1)
	o.object("hello", 14*week, 2304)
	o.file("hw2.pl1", 3*day, hw2PL1)
	o.file("hw2.list", 3*day, "COMPILATION LISTING OF SEGMENT hw2\n"+
		"Compiled by: Multics PL/I Compiler, Release 33f, of February 11, 2017\n"+
		"Compiled at: "+o.e.Config.Installation+"\n"+
		"Compiled on: "+o.e.dateTime(o.now.Add(-3*day))+"\n"+
		"    Options: list\n\n"+
		"WARNING 307, SEVERITY 1 ON LINE 13\n"+
		"     The variable \"code\" may be used before it has been set.\n")
	o.file("notes.text", 10*week, "pl1 hello  -> makes segment hello, then just type hello\n"+
		"ls -dr to see directories\npr hw2.list to see compiler messages\n"+
		"ear foo   runs foo.absin in the background, output in foo.absout\n")
	o.mail(mailMessage{
		from: "Pellegrini.CompSci", date: o.e.dateTime(o.now.Add(-6 * day)), subject: "A1 grade",
		body: "Nice work on assignment 1.  For A2, remember to initialize code\nbefore the loop.",
	})
}

func seedHobbyists(l, b *home) {
	l.file("start_up.ec", 90*week, "&version 2\nprint_motd\naccept_messages -brief\nwho\n&quit\n")
	l.file("dps8m_notes.text", 5*week, "DPS8M notes\n\n"+
		"- simulator R3.0.1 or later recommended for MR12.8\n"+
		"- \"set cpu n=2\" works but the site runs one CPU; load units are 90\n"+
		"- console: attach with telnet to the console port, then \"x\" to get the\n"+
		"  operator prompt\n- bce: \"boot star\" for an automatic boot\n")
	l.file("tape_inventory.text", 33*week, "Tapes in my collection (host side)\n\n"+
		"  12.8MULTICS.tap      MR12.8 installation tape\n"+
		"  12.8LDD_STANDARD.tap library_dir_dir sources\n"+
		"  12.8UNBUNDLED.tap    unbundled libraries\n"+
		"  12.8MISC.tap         documentation\n")
	l.file("build_tools.ec", 8*week, "&version 2\n&-  Recompile my tools after an update\n"+
		"cwd >udd>Multics>Lindqvist>tools\npl1 line_count -table\npl1 hex_dump\n&quit\n")
	tl := l.subdir("tools", 40*week)
	tl.file("line_count.pl1", 40*week, "line_count: procedure options (main);\n\n/* Counts lines in a segment.  */\n\nend line_count;\n")
	tl.object("line_count", 8*week, 1536)
	l.mail(mailMessage{
		from: "Hollis.SysAdmin", date: l.e.dateTime(l.now.Add(-20 * time.Hour)), subject: "Re: More FNP lines?",
		body: "Erik, yes please.  Let's do it the weekend after the MR12.9 test.\n-- Dana",
	})

	b.file("start_up.emacs", 50*week, "(setq fill-column 72)\n(set-permanent-key \"ESC-g\" 'goto-line)\n")
	b.file("rot13.pl1", 50*week, "rot13: procedure (text) returns (char (*));\n\ndcl  text char (*);\n\n"+
		"     return (translate (text, \"NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm\",\n"+
		"          \"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz\"));\n\nend rot13;\n")
	b.file("todo.text", 6*week, "- finish reading the Organick book, chapter 4\n- try forum on this system\n"+
		"- my old absentee job in queue 4 never ran?\n")
	b.mail()
}

func seedHistory(v *home) {
	v.file("start_up.ec", 80*week, "&version 2\nprint_motd\naccept_messages -brief\n&quit\n")
	r := v.subdir("research", 70*week)
	r.file("timeline.text", 6*week, "Multics timeline (working notes)\n\n"+
		"1964  Project MAC, GE and Bell Labs begin the design\n"+
		"1965  Fall Joint Computer Conference papers\n"+
		"1969  Bell Labs withdraws\n"+
		"1973  Honeywell 6180 with hardware rings\n"+
		"1985  B2 security rating\n"+
		"2000  Last commercial site shut down\n"+
		"2014  Multics running again on the DPS8M simulator\n")
	r.file("thesis_ch3.compin", 9*day, ".ifi init_plm \"Chapter 3\"\n.srv draft_date "+
		v.now.Add(-9*day).In(v.e.zone).Format("01/02/06")+"\n.ifi l0h \"Time-sharing and its discontents\"\n\n"+
		"The decision at Bell Labs in 1969 is usually told as a story about\n"+
		"cost and schedule.  The interviews suggest a more complicated\n"+
		"picture, in which ...\n")
	r.file("interview_notes.text", 15*week, "Interview notes (paraphrased, not for publication)\n\n"+
		"- operator A: remembers the 6180 console, \"the lights were the best part\"\n"+
		"- programmer B: PL/I was slow to compile but the debugger (probe) was great\n"+
		"- follow up: ask about the answering service rewrite\n")
	r.file("sources.text", 20*week, "Sources\n\nOrganick, The Multics System (1972)\nCorbato & Vyssotsky, FJCC 1965\n"+
		"multicians.org\nMIT Multics history source archive\n")
	v.mail(mailMessage{
		from: "Hollis.SysAdmin", date: v.e.dateTime(v.now.Add(-3 * time.Hour)), subject: "Re: Moreau account",
		body: "Will do this week.  I need a short reason for the registration file.\n-- Dana",
	})
}

func seedForum(t *tree, now time.Time) {
	t.dir("/site/forum_dir", "Hollis", "SysAdmin", 0o755)
	for _, m := range []struct {
		name  string
		count int
	}{{"sysadmin.forum", 214}, {"newusers.forum", 57}, {"history.forum", 88}} {
		dir := "/site/forum_dir/" + m.name
		t.dir(dir, "Hollis", "SysAdmin", 0o755)
		for i := m.count - 2; i <= m.count; i++ {
			t.seg(fmt.Sprintf("%s/trans.%04d", dir, i), "Hollis", "SysAdmin", 0o644, now.Add(-time.Duration(m.count-i+1)*day), "")
		}
	}
}
