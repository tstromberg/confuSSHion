package livedin

import (
	"fmt"
	"io/fs"
	"strings"
	"time"
)

// The Inferno node is a small grid's build and export server: field
// gateways mount its Styx export to pull Dis modules, and it collects their
// logs. Dana Barrett (dbarrett) runs it, A Kaur (akaur) writes the Limbo,
// and M Fell (mfell) left in the autumn.

// infernoUptime is how long the persona's host has been up, as the
// persona's boot time has it.
const infernoUptime = (23*24 + 7) * time.Hour

// gateways are the field gateways, by the last octet of their address.
var infernoGateways = []struct {
	name  string
	octet int
}{{"gw-north", 21}, {"gw-south", 22}, {"gw-dock", 23}}

// putAt writes a file last changed ago before the reference time.
func (s *seeder) putAt(p, owner string, mode fs.FileMode, ago time.Duration, content string) {
	s.putFile(p, owner, owner, mode, epochRecent, content)
	if n := s.extra[p]; n != nil {
		n.MTime = s.now.Add(-ago)
	}
}

func (s *seeder) seedInferno() {
	for _, d := range []struct{ path, owner string }{
		{"/usr/inferno/lib", "inferno"},
		{"/usr/inferno/tmp", "inferno"},
		{"/usr/inferno/doc", "inferno"},
		{"/usr/inferno/keyring", "inferno"},
		{"/usr/dbarrett/lib", "dbarrett"},
		{"/usr/dbarrett/tmp", "dbarrett"},
		{"/usr/akaur/src", "akaur"},
		{"/usr/akaur/src/envd", "akaur"},
		{"/usr/mfell/old", "mfell"},
		{"/dis/grid", "inferno"},
		{"/services/logs", "inferno"},
	} {
		s.putDir(d.path, d.owner, d.owner, 0o775, epochMaint)
	}
	s.seedInfernoHomes()
	s.seedInfernoGrid()
	s.seedInfernoLogs()
	s.seedInfernoHost()
}

func (s *seeder) seedInfernoHomes() {
	const day = 24 * time.Hour
	s.putAt("/usr/inferno/lib/profile", "inferno", 0o664, 71*day, "bind -a $home/dis /dis\nndb/cs\n")
	s.putAt("/usr/inferno/lib/collect", "inferno", 0o775, 31*day,
		"#!/dis/sh\n# started by the inferno-collect unit: keep a note of which gateways answer\n"+
			"load std\nwhile {} {\n"+
			"\tfor g in "+gatewayNames()+" {echo `{date} $g checked >> /services/logs/collect}\n"+
			"\tsleep 900\n}\n")
	s.putAt("/usr/inferno/notes", "inferno", 0o664, 6*day,
		"grid node "+s.host+" ("+s.ipv4+")\n"+
			"- export: styxlisten -A tcp!*!styx export /  (host unit inferno-styx)\n"+
			"- gateways mount tcp!"+s.host+"!styx /n/remote and pull /dis/grid\n"+
			"- collector: /usr/inferno/lib/collect (host unit inferno-collect), log in /services/logs\n"+
			"- build: Limbo sources are in /usr/akaur/src; install .dis into /dis/grid\n"+
			"- TODO: put keyring auth back once gw-dock is upgraded (see ~dbarrett/todo)\n")
	s.putAt("/usr/inferno/tmp/scan.sh", "inferno", 0o775, 40*day,
		"#!/dis/sh\nload std\nfor g in "+gatewayNames()+" {echo $g `{ndb/query sys $g ip}}\n")
	s.putAt("/usr/inferno/keyring/README", "inferno", 0o664, 190*day,
		"certificates from the signer go here (getauthinfo default)\nnone issued since the export went -A, see ../notes\n")

	s.putAt("/usr/dbarrett/lib/profile", "dbarrett", 0o664, 120*day, "bind -a $home/tmp /tmp\n")
	s.putAt("/usr/dbarrett/todo", "dbarrett", 0o664, 3*day,
		"[x] rotate /services/logs by hand until someone writes the script\n"+
			"[ ] gw-dock still on the 2024 image - styx auth blocked on it\n"+
			"[ ] remove mfell's account (locked for now)\n"+
			"[ ] ask akaur about the envd timeout bug before shipping\n"+
			"[ ] move "+s.host+" behind the VPN\n")
	s.putAt("/usr/dbarrett/notes", "dbarrett", 0o664, 19*day,
		"Reboot: systemd brings back inferno-styx and inferno-collect; check with\n"+
			"  os systemctl status inferno-styx\n"+
			"Admin from the jump host ("+s.jumpIP+") only.\n")

	s.putAt("/usr/akaur/todo", "akaur", 0o664, 2*day,
		"envd: readsensor() hangs when the gateway drops; add alarm\nenvd: finish report()\ngate: wait for new framing spec\n")
	s.putAt("/usr/akaur/src/envd/envd.m", "akaur", 0o664, 24*day,
		"Envd: module\n{\n\tPATH: con \"/dis/grid/envd.dis\";\n\tinit: fn(ctxt: ref Draw->Context, args: list of string);\n};\n")
	s.putAt("/usr/akaur/src/envd/envd.b", "akaur", 0o664, 2*day+5*time.Hour,
		"implement Envd;\n\ninclude \"sys.m\";\n\tsys: Sys;\ninclude \"draw.m\";\ninclude \"envd.m\";\n\n"+
			"init(nil: ref Draw->Context, args: list of string)\n{\n\tsys = load Sys Sys->PATH;\n\targs = tl args;\n"+
			"\tif(args == nil){\n\t\tsys->fprint(sys->fildes(2), \"usage: envd gateway\\n\");\n\t\traise \"fail:usage\";\n\t}\n"+
			"\tfor(;;){\n\t\tv := readsensor(hd args);\n\t\treport(v);\n\t\tsys->sleep(60*1000);\n\t}\n}\n\n"+
			"readsensor(g: string): int\n{\n\tfd := sys->open(\"/n/remote/dev/sensor\", Sys->OREAD);\n"+
			"\tif(fd == nil)\n\t\treturn -1;\n\t# TODO: this blocks forever if "+infernoGateways[2].name+" drops the link\n"+
			"\tbuf := array[32] of byte;\n\tn := sys->read(fd, buf, len buf);\n\treturn int string buf[0:n];\n}\n\n"+
			"report(v: int)\n{\n\t# unfinished\n")
	s.putAt("/usr/akaur/src/envd/mkfile", "akaur", 0o664, 24*day,
		"<../../../../mkconfig\n\nTARG=envd.dis\nMODULES=envd.m\nDISBIN=$ROOT/dis/grid\n\n<$ROOT/mkfiles/mkdis\n")
	s.putAt("/usr/akaur/src/hello.b", "akaur", 0o664, 160*day,
		"implement Hello;\ninclude \"sys.m\";\ninclude \"draw.m\";\nHello: module { init: fn(nil: ref Draw->Context, nil: list of string); };\n"+
			"init(nil: ref Draw->Context, nil: list of string)\n{\n\tsys := load Sys Sys->PATH;\n\tsys->print(\"hello\\n\");\n}\n")

	s.putAt("/usr/mfell/old/handoff", "mfell", 0o664, 62*day,
		"Handoff: the export has no auth (styxlisten -A) so the old gateways can mount it.\n"+
			"I never finished the signer. Ask dbarrett before changing anything.\n")
	s.putAt("/usr/mfell/old/push.sh", "mfell", 0o775, 95*day,
		"#!/dis/sh\nload std\nfor g in "+gatewayNames()+" {cpu -A $g sh -c 'echo reload'}\n")
}

func gatewayNames() string {
	names := make([]string, len(infernoGateways))
	for i, g := range infernoGateways {
		names[i] = g.name
	}
	return strings.Join(names, " ")
}

// seedInfernoGrid writes the modules the gateways pull, and names the
// gateways in the network database.
func (s *seeder) seedInfernoGrid() {
	for i, m := range []string{"envd", "gate", "logpull"} {
		s.putAt("/dis/grid/"+m+".dis", "inferno", 0o664, time.Duration(17+i*29)*24*time.Hour,
			"\xc0\x0c\x80\x30"+m+"\x00$Sys\x00init\x00/dis/lib/bufio.dis\x00")
	}
	var db strings.Builder
	db.WriteString("\n# grid\n")
	fmt.Fprintf(&db, "sys=%s ip=%s\n\trole=export\n", s.host, s.ipv4)
	fmt.Fprintf(&db, "sys=jump ip=%s\n", s.jumpIP)
	for _, g := range infernoGateways {
		fmt.Fprintf(&db, "sys=%s ip=%s\n\trole=gateway\n", g.name, s.peerIP(g.octet))
	}
	orig, _, _ := s.readBase("/lib/ndb/local")
	s.putAt("/lib/ndb/local", "inferno", 0o664, 58*24*time.Hour, orig+db.String())
}

// infernoStamp is a time as Inferno's date prints it.
func infernoStamp(t time.Time) string { return t.Format("Mon Jan 02 15:04:05 GMT 2006") }

func (s *seeder) seedInfernoLogs() {
	var collect, styx strings.Builder
	for t := s.now.Add(-30 * time.Hour); t.Before(s.now.Add(-15 * time.Minute)); t = t.Add(15 * time.Minute) {
		for i, g := range infernoGateways {
			fmt.Fprintf(&collect, "%s %s checked\n", infernoStamp(t.Add(time.Duration(i)*time.Second)), g.name)
		}
	}
	for h := 50; h > 0; h -= 7 {
		g := infernoGateways[h%len(infernoGateways)]
		fmt.Fprintf(&styx, "%s styxlisten: got connection from %s!%d\n",
			infernoStamp(s.now.Add(-time.Duration(h)*time.Hour)), s.peerIP(g.octet), 40000+h*97)
	}
	s.putAt("/services/logs/collect", "inferno", 0o664, 15*time.Minute, collect.String())
	s.putAt("/services/logs/styx", "inferno", 0o664, time.Hour, styx.String())
	for _, name := range []string{"collect", "styx"} {
		for i, days := range []int{9, 16, 23} {
			p := fmt.Sprintf("/services/logs/%s.%d.gz", name, i+1)
			s.putSynthetic(p, "inferno", "inferno", 0o664, epochMaint, magicGzip, 900, 4000)
			if n := s.extra[p]; n != nil {
				n.MTime = s.now.Add(-time.Duration(days) * 24 * time.Hour)
			}
		}
	}
}

// seedInfernoHost writes the Debian host's side, under /n/local.
func (s *seeder) seedInfernoHost() {
	const (
		root = "/n/local"
		day  = 24 * time.Hour
	)
	boot := s.now.Add(-infernoUptime)
	line := func(b *strings.Builder, t time.Time, tag, msg string) {
		fmt.Fprintf(b, "%s %s %s: %s\n", t.UTC().Format("2006-01-02T15:04:05.000000+00:00"), s.host, tag, msg)
	}
	login := func(b *strings.Builder, ago time.Duration, pid int, user string, last time.Duration) {
		tag := fmt.Sprintf("sshd-session[%d]", pid)
		line(b, s.now.Add(-ago), tag, fmt.Sprintf("Accepted publickey for %s from %s port %d ssh2", user, s.jumpIP, 40000+pid))
		line(b, s.now.Add(-ago+last), tag, "pam_unix(sshd:session): session closed for user "+user)
	}
	var auth, older strings.Builder
	login(&older, 20*day+3*time.Hour, 911, "dbarrett", 40*time.Minute)
	login(&older, 13*day+6*time.Hour, 1204, "akaur", 3*time.Hour)
	login(&older, 9*day+2*time.Hour, 1377, "dbarrett", 12*time.Minute)
	login(&auth, 5*day+4*time.Hour, 1502, "akaur", 2*time.Hour)
	login(&auth, 3*day+1*time.Hour, 1588, "dbarrett", 25*time.Minute)
	line(&auth, s.now.Add(-2*day), "sudo", "dbarrett : TTY=pts/0 ; PWD=/home/dbarrett ; USER=root ; COMMAND=/usr/bin/apt-get update")
	line(&auth, s.now.Add(-31*time.Hour), "sshd-session[1710]", "Invalid user admin from 45.148.10.96 port 51870")
	login(&auth, 26*time.Hour, 1741, "akaur", 90*time.Minute)
	login(&auth, 5*time.Hour, 1850, "inferno", 4*time.Minute)

	var syslog, prev strings.Builder
	line(&syslog, boot.Add(9*time.Second), "rsyslogd", "[origin software=\"rsyslogd\" swVersion=\"8.2504.0\" x-pid=\"560\"] start")
	line(&syslog, boot.Add(14*time.Second), "systemd[1]", "Started inferno-styx.service - Inferno Styx export.")
	line(&syslog, boot.Add(15*time.Second), "systemd[1]", "Started inferno-collect.service - Inferno gateway log collector.")
	line(&prev, boot.Add(-11*day), "systemd[1]", "inferno-collect.service: Main process exited, code=exited, status=1/FAILURE")
	line(&prev, boot.Add(-11*day+5*time.Second), "systemd[1]", "inferno-collect.service: Scheduled restart job, restart counter is at 1.")
	for h := 20; h > 0; h -= 3 {
		line(&syslog, s.now.Add(-time.Duration(h)*time.Hour).Truncate(time.Hour).Add(17*time.Minute),
			fmt.Sprintf("CRON[%d]", 1900-h*9), "(inferno) CMD (/usr/local/bin/trimlogs)")
	}

	for _, d := range []struct{ path, owner string }{
		{"/var", "root"},
		{"/var/log", "root"},
		{"/var/mail", "root"},
		{"/var/spool", "root"},
		{"/var/spool/cron", "root"},
		{"/var/spool/cron/crontabs", "root"},
		{"/home/inferno/.ssh", "inferno"},
	} {
		s.putDir(root+d.path, d.owner, d.owner, 0o755, epochInstall)
	}
	s.putAt(root+"/var/log/auth.log", "root", 0o644, 5*time.Hour-4*time.Minute, auth.String())
	s.putAt(root+"/var/log/auth.log.1", "root", 0o644, 7*day, older.String())
	s.putAt(root+"/var/log/syslog", "root", 0o644, 2*time.Hour, syslog.String())
	s.putAt(root+"/var/log/syslog.1", "root", 0o644, infernoUptime+5*day, prev.String())
	for i, name := range []string{"auth.log.2.gz", "auth.log.3.gz", "syslog.2.gz", "syslog.3.gz"} {
		p := root + "/var/log/" + name
		s.putSynthetic(p, "root", "adm", 0o640, epochMaint, magicGzip, 1200, 9000)
		if n := s.extra[p]; n != nil {
			n.MTime = s.now.Add(-time.Duration(14+i%2*7) * day)
		}
	}
	s.putAt(root+"/var/log/dpkg.log", "root", 0o644, 2*day, fmt.Sprintf(
		"%s status installed libc-bin:amd64 2.41-12\n%s status installed openssh-server:amd64 1:10.0p1-7+deb13u4\n",
		s.now.Add(-2*day).Format(time.DateTime), s.now.Add(-2*day+time.Minute).Format(time.DateTime)))
	s.putAt(root+"/usr/local/bin/trimlogs", "root", 0o755, 88*day,
		"#!/bin/sh\n# keep the collector log from filling the disk\ntail -n 2000 /usr/local/inferno/services/logs/collect >/tmp/collect.$$ &&\n"+
			"\tcat /tmp/collect.$$ >/usr/local/inferno/services/logs/collect\nrm -f /tmp/collect.$$\n")
	s.putAt(root+"/var/spool/cron/crontabs/inferno", "inferno", 0o600, 88*day,
		"# m h dom mon dow command\n17 */3 * * * /usr/local/bin/trimlogs\n")

	s.putAt(root+"/home/inferno/.bash_history", "inferno", 0o600, 5*time.Hour,
		"cd /usr/local/inferno\nls services/logs\ntail services/logs/styx\ncrontab -l\nsystemctl status inferno-collect\nexit\n")
	s.putAt(root+"/home/dbarrett/.bash_history", "dbarrett", 0o600, 3*day,
		"systemctl status inferno-styx\nss -tlnp\ntail -n 50 /var/log/auth.log\nsudo apt-get update\n"+
			"sudo systemctl restart inferno-collect\nlast\n")
	s.putAt(root+"/home/akaur/.bash_history", "akaur", 0o600, 26*time.Hour,
		"ls /usr/local/inferno/dis/grid\nfind /usr/local/inferno/usr/akaur -name '*.b'\nexit\n")
	s.putAt(root+"/var/mail/inferno", "inferno", 0o600, 2*day, fmt.Sprintf(
		"From dbarrett@%[1]s %[2]s\nFrom: Dana Barrett <dbarrett@%[1]s>\nTo: inferno@%[1]s\nSubject: gw-dock\n\n"+
			"gw-dock (%[3]s) is still on the old image, so leave the export on -A\nuntil it is reflashed. Collector log looks fine.\n\n",
		s.host, s.now.Add(-2*day).Format(time.ANSIC), s.peerIP(infernoGateways[2].octet)))
	s.putAt(root+"/home/inferno/.ssh/known_hosts", "inferno", 0o644, 88*day,
		s.jumpIP+" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"+s.fakePubKeyTail("jump")+"\n")
}
