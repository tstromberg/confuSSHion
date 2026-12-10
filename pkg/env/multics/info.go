package multics

// infoSegments are the info segments in >documentation>info_segments that
// help prints, keyed by entryname, in the standard info segment layout:
// a date and title line, then paragraphs separated by two blank lines.
var infoSegments = map[string]string{
	"help_system.gi.info": `08/08/23  Getting help on Multics

To get information about a command, type "help" followed by the
name of the command, for example:

   help list

To find info segments about a topic, use list_help (lh):

   list_help mail


New users should read the new_user info segment:

   help new_user


Commands you will use often:
   list (ls), print (pr), print_wdir (pwd), change_wdir (cwd),
   create_dir (cd), delete (dl), copy (cp), who, mail, read_mail,
   send_message (sm), logout`,

	"new_user.gi.info": `11/14/24  Notes for new users of this system

Your home directory is >user_dir_dir>Project>Person.  Pathnames
use ">" to separate directory names and "<" to go up one level;
there is no "/" directory.  Entrynames have components separated by
periods, for example program.pl1.

Type "who" to see who is on, "mail" or "read_mail" to read your mail,
and "logout" when you are done.  Absentee (batch) jobs are submitted
with enter_abs_request.


Disk quota for Guest project directories is 500 records.  Ask
Hollis.SysAdmin if you need more.`,

	"list.info": `02/18/85  list, ls

Syntax as a command:  ls {entrynames} {-control_args}


Function: prints information about entries in a directory.  By
default list prints the mode, length and names of segments in the
working directory.


Control arguments:
-all, -a
   lists all entry types.
-directory, -dr
   lists directories.
-link, -lk
   lists links and their target pathnames.
-pathname path, -pn path
   lists entries in the directory path rather than the working
   directory.
-primary, -pri
   lists only primary names.
-total, -tt
   prints only the heading lines.`,

	"print_wdir.info": `02/20/85  print_wdir, pwd

Syntax as a command:  pwd


Syntax as an active function:  [pwd]


Function:  prints the pathname of the current working directory.`,

	"change_wdir.info": `09/19/86  change_wdir, cwd

Syntax as a command:  cwd {path} {-control_args}


Function: changes the working directory to the directory specified
by path.  If path is omitted, your home directory becomes the working
directory.`,

	"create_dir.info": `02/12/85  create_dir, cd

Syntax as a command:  cd paths {-control_args}


Function: creates a directory in the specified directory or in the
working directory.`,

	"delete.info": `02/12/85  delete, dl

Syntax as a command:  dl {paths} {-control_args}


Function: deletes segments and multisegment files.  Use delete_dir to
delete directories.  The star convention is allowed.`,

	"print.info": `05/20/86  print, pr

Syntax as a command:  pr path {-control_args}


Function: prints an ASCII segment or multisegment file on your
terminal.`,

	"who.info": `02/21/85  who

Syntax as a command:  who {-control_args} {User_ids}


Function:  lists the users who are logged in.


Control arguments:
-all, -a
   lists interactive, absentee and daemon users.
-long, -lg
   prints the time of login, terminal ID and load units of each user,
   and a longer heading.
-name, -nm
   sorts the users by name.
-project, -pj
   sorts the users by project.`,

	"how_many_users.info": `05/09/84  how_many_users, hmu

Syntax as a command:  hmu {-control_args} {optional_args}


Function:  tells you how many users are currently logged in on the
system.`,

	"logout.info": `02/15/85  logout

Syntax as a command:  logout {-control_args}


Function: terminates your session and ends communication with the
Multics system.


Control arguments:
-brief, -bf
   prints neither the logout message nor, if you give -hold, the login
   message.
-hold, -hd
   terminates your session but not communication with the system: you
   can immediately log in without redialing.`,

	"status.info": `02/18/85  status, st

Syntax as a command:  st paths {-control_args}


Function: prints selected detailed status information about storage
system entries.`,

	"copy.info": `02/12/85  copy, cp

Syntax as a command:  cp path1 {equal_name1 ... pathN {equal_nameN}}
   {-control_args}


Function: copies segments and multisegment files.  The equal
convention is allowed in equal_names.`,

	"rename.info": `02/12/85  rename, rn

Syntax as a command:  rn path1 name1 {...pathN nameN}


Function: replaces a specified name on an entry with a new name.`,

	"link.info": `02/12/85  link, lk

Syntax as a command:  lk path1 {link_path1 ... pathN {link_pathN}}


Function: creates links to segments, directories or other links.`,

	"add_name.info": `02/12/85  add_name, an

Syntax as a command:  an path names


Function: adds alternate names to an entry.`,

	"list_acl.info": `02/12/85  list_acl, la

Syntax as a command:  la {path} {User_ids} {-control_args}


Function: lists the access control list (ACL) of segments,
multisegment files and directories.`,

	"set_acl.info": `02/12/85  set_acl, sa

Syntax as a command:  sa path mode1 {User_id1 ... modeN {User_idN}}
   {-control_args}


Function: manipulates the access control lists of segments,
multisegment files and directories.  Segment modes are made from
r, e and w; directory modes from s, m and a; "null" removes access.`,

	"mail.info": `03/27/86  mail, ml

Syntax as a command:  ml {destinations} {-control_args}


Function: with no arguments, prints the messages in your mailbox.
With destinations, sends mail to them.`,

	"read_mail.info": `03/27/86  read_mail, rdm

Syntax as a command:  rdm {mbx_specification} {-control_args}


Function: enters the read_mail subsystem to read, reply to, and delete
messages in a mailbox.  Type "?" at the read_mail request level for a
list of requests.`,

	"send_message.info": `03/27/86  send_message, sm

Syntax as a command:  sm {-control_args} {destination} {message}


Function: sends an interactive message to a user.  If no message is
given on the command line, you are asked for input, terminated by a
line containing only a period.`,

	"exec_com.info": `11/25/86  exec_com, ec

Syntax as a command:  ec path {optional_args}


Function: executes a series of command lines contained in a segment
with the suffix ec.  Your start_up.ec is executed when you log in.`,

	"enter_abs_request.info": `03/12/86  enter_abs_request, ear

Syntax as a command:  ear path {-control_args}


Function: requests that an absentee process be created to execute the
commands in path.absin.  Output goes to path.absout.


Control arguments:
-queue N, -q N
   puts the request in priority queue N.  The default is queue 3.`,

	"date_time.info": `07/15/86  date_time

Syntax as a command:  date_time {date_string} {-control_args}


Syntax as an active function:  [date_time {date_string}]


Function: returns a date and time in the date_time format.`,

	"user.info": `02/22/85  user

Syntax as a command:  user key


Syntax as an active function:  [user key]


Function: returns information about the user's process, such as the
Person (name), the project (project), and the login time (login_time).`,

	"qedx.info": `02/18/85  qedx, qx

Syntax as a command:  qx {path}


Function: invokes the qedx text editor.  Enter text with the append
(a) request, terminating input with \f.  Write with w path and quit
with q.`,

	"pl1.info": `07/10/86  pl1, v2pl1

Syntax as a command:  pl1 path {-control_args}


Function: invokes the PL/I compiler to translate a segment containing
the text of a PL/I source program.  The source segment must have the
suffix pl1.`,

	"emacs.info": `09/02/86  emacs

Syntax as a command:  emacs {paths} {-control_args}


Function: invokes Multics Emacs, a display-oriented editor.  Your
terminal type must be set (set_tty -ttp) to a supported video
terminal.`,

	"forum.info": `04/16/86  forum

Syntax as a command:  forum {meeting_name} {-control_args}


Function: enters the forum subsystem to participate in online
meetings.  Meetings on this system are in >site>forum_dir.`,
}

// infoNames are additional names of info segments.
var infoNames = map[string][]string{
	"list.info":              {"ls.info"},
	"print_wdir.info":        {"pwd.info"},
	"change_wdir.info":       {"cwd.info"},
	"create_dir.info":        {"cd.info"},
	"delete.info":            {"dl.info"},
	"print.info":             {"pr.info"},
	"how_many_users.info":    {"hmu.info"},
	"status.info":            {"st.info"},
	"copy.info":              {"cp.info"},
	"rename.info":            {"rn.info"},
	"link.info":              {"lk.info"},
	"add_name.info":          {"an.info"},
	"list_acl.info":          {"la.info"},
	"set_acl.info":           {"sa.info"},
	"mail.info":              {"ml.info"},
	"read_mail.info":         {"rdm.info"},
	"send_message.info":      {"sm.info"},
	"exec_com.info":          {"ec.info"},
	"enter_abs_request.info": {"ear.info"},
	"qedx.info":              {"qx.info"},
	"help_system.gi.info":    {"help.info"},
}
