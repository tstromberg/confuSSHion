package zos

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
)

// racfUser is a RACF user profile with its OMVS segment.
type racfUser struct {
	name     string
	fullName string
	owner    string
	group    string // default group
	attrs    string // ATTRIBUTES= line, such as "SPECIAL OPERATIONS"
	data     string // INSTALLATION-DATA
	home     string
	program  string
	created  string   // YY.DDD
	groups   []string // other connect groups
	uid      int
	gid      int
	passAge  int // days since the password was last changed
	interval int // PASS-INTERVAL in days; 0 means NOINTERVAL (protected)
	revoked  bool
	superusr bool // READ access to FACILITY BPX.SUPERUSER
	special  bool // RACF SPECIAL: may list any profile
}

// racfGroup is a RACF group profile with its OMVS GID.
type racfGroup struct {
	name     string
	superior string
	owner    string
	created  string // YY.DDD
	gid      int
}

var racfGroups = []racfGroup{
	{name: "SYS1", superior: "", owner: "IBMUSER", created: "19.142", gid: 0},
	{name: "OMVSGRP", superior: "SYS1", owner: "SYS1", created: "19.142", gid: 1},
	{name: "TTY", superior: "SYS1", owner: "SYS1", created: "19.142", gid: 2},
	{name: "SYSPROG", superior: "SYS1", owner: "SYS1", created: "19.143", gid: 200},
	{name: "OPER", superior: "SYS1", owner: "SYS1", created: "19.143", gid: 220},
	{name: "CLMDEV", superior: "APPDEV", owner: "APPDEV", created: "21.203", gid: 310},
	{name: "APPDEV", superior: "SYS1", owner: "SYS1", created: "20.050", gid: 300},
	{name: "STCGROUP", superior: "SYS1", owner: "SYS1", created: "19.142", gid: 900},
	{name: "IZUADMIN", superior: "SYS1", owner: "SYS1", created: "21.033", gid: 9003},
	{name: "IZUUSER", superior: "SYS1", owner: "SYS1", created: "21.033", gid: 9004},
	{name: "WEBGRP", superior: "STCGROUP", owner: "SYS1", created: "20.119", gid: 9020},
	{name: "ZWEADMIN", superior: "STCGROUP", owner: "SYS1", created: "23.212", gid: 9030},
}

// racfUsers are the people and started task user IDs of this LPAR.
// KMORGAN is the systems programmer the decoy material belongs to.
var racfUsers = []racfUser{
	{
		name: "IBMUSER", fullName: "IBMUSER", owner: "IBMUSER", group: "SYS1", attrs: "SPECIAL OPERATIONS",
		data: "BREAK GLASS ONLY - SEE SECURITY RUNBOOK SR-07", home: "/u/ibmuser", program: "/bin/sh",
		created: "19.142", uid: 0, gid: 0, passAge: 412, interval: 90, revoked: true, superusr: true, special: true,
	},
	{
		name: "OMVSKERN", fullName: "OMVS KERNEL", owner: "SYS1", group: "OMVSGRP", attrs: "PROTECTED",
		home: "/", program: "/bin/sh", created: "19.142", uid: 0, gid: 1,
	},
	{
		name: "BPXROOT", fullName: "Z/OS UNIX SUPERUSER", owner: "SYS1", group: "SYS1", attrs: "PROTECTED",
		data: "DEFAULT SUPERUSER FOR SU AND BPX.DAEMON SETUID", home: "/", program: "/bin/sh",
		created: "19.142", uid: 0, gid: 0,
	},
	{
		name: "KMORGAN", fullName: "KEVIN MORGAN", owner: "SYSPROG", group: "SYSPROG", groups: []string{"OPER", "IZUADMIN", "ZWEADMIN"},
		attrs: "SPECIAL", data: "MVS SYSTEMS PROGRAMMING - EXT 4471", home: "/u/kmorgan", program: "/bin/sh",
		created: "19.287", uid: 2101, gid: 200, passAge: 86, interval: 90, superusr: true, special: true,
	},
	{
		name: "JBROOKS", fullName: "JANET BROOKS", owner: "OPER", group: "OPER", groups: []string{"IZUUSER"},
		attrs: "OPERATIONS", data: "DATA CENTER OPERATIONS - SHIFT 1", home: "/u/jbrooks", program: "/bin/sh",
		created: "20.051", uid: 2150, gid: 220, passAge: 23, interval: 60,
	},
	{
		name: "RPATEL", fullName: "RAVI PATEL", owner: "APPDEV", group: "CLMDEV", groups: []string{"APPDEV", "IZUUSER"},
		attrs: "NONE", data: "CLAIMS BATCH DEVELOPMENT", home: "/u/rpatel", program: "/bin/sh",
		created: "21.204", uid: 2207, gid: 310, passAge: 51, interval: 90,
	},
	{
		name: "DCHEN", fullName: "DIANA CHEN", owner: "APPDEV", group: "CLMDEV", groups: []string{"APPDEV"},
		attrs: "NONE", data: "CLAIMS BATCH DEVELOPMENT - CONTRACTOR", home: "/u/dchen", program: "/bin/sh",
		created: "25.310", uid: 2215, gid: 310, passAge: 12, interval: 90,
	},
	{
		name: "IZUSVR", fullName: "ZOSMF STC", owner: "IZUADMIN", group: "IZUADMIN", attrs: "PROTECTED",
		home: "/global/zosmf", program: "/bin/false", created: "21.033", uid: 9010, gid: 9003,
	},
	{
		name: "WEBSRV", fullName: "IBM HTTP SERVER", owner: "STCGROUP", group: "WEBGRP", attrs: "PROTECTED",
		home: "/etc/websrv1", program: "/bin/false", created: "20.119", uid: 9020, gid: 9020,
	},
	{
		name: "ZWESVUSR", fullName: "ZOWE SERVER", owner: "ZWEADMIN", group: "ZWEADMIN", attrs: "PROTECTED",
		home: "/global/zowe", program: "/bin/false", created: "23.212", uid: 9030, gid: 9030,
	},
	{
		name: "TCPIP", fullName: "TCPIP STC", owner: "STCGROUP", group: "OMVSGRP", attrs: "PROTECTED",
		home: "/", program: "/bin/false", created: "19.142", uid: 0, gid: 1,
	},
}

// baseUsers converts the RACF users to the framework's account form.
func baseUsers() []env.User {
	out := make([]env.User, 0, len(racfUsers))
	for i := range racfUsers {
		u := &racfUsers[i]
		out = append(out, env.User{
			Name: u.name, Group: u.group, GECOS: u.fullName, Home: u.home, Shell: u.program,
			UID: u.uid, GID: u.gid, Locked: u.revoked || u.attrs == "PROTECTED",
		})
	}
	return out
}

// racfLookup returns the RACF profile of user, synthesizing one for a user
// the persona does not define.
func (e *Env) racfLookup(user string) racfUser {
	upper := strings.ToUpper(user)
	if i := slices.IndexFunc(racfUsers, func(u racfUser) bool { return u.name == upper }); i >= 0 {
		return racfUsers[i]
	}
	u, _ := e.LookupPersonaUser(upper)
	return racfUser{
		name: upper, fullName: upper, owner: "SYS1", group: u.Group, attrs: "NONE", home: u.Home,
		program: "/bin/sh", created: yyddd(e.BootTime.AddDate(0, 0, -200)), uid: u.UID, gid: u.GID,
		passAge: 30, interval: 90,
	}
}

// groupGID returns the OMVS GID of a RACF group.
func groupGID(name string) int {
	for _, g := range racfGroups {
		if g.name == name {
			return g.gid
		}
	}
	return 1
}

// yyddd formats t as RACF's Julian YY.DDD date.
func yyddd(t time.Time) string {
	return fmt.Sprintf("%s.%03d", t.UTC().Format("06"), t.UTC().YearDay())
}
