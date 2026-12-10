package os400

import (
	"fmt"
	"strings"
	"time"
)

// historyEntry is a message in the history log, QHST.
type historyEntry struct {
	at       time.Time
	id, text string
}

// history returns QHST since the night before last: the nightly backup
// and jobs starting and ending, oldest first.
func (j *clJob) history() []historyEntry {
	day := func(n, hh, mm int) time.Time { return localDay(j.now, n, hh, mm) }
	job := func(n int, user, name string) string { return fmt.Sprintf("%06d/%s/%s", n, user, name) }
	started := func(at time.Time, id, sbs string) historyEntry {
		d, t := at.In(shopZone).Format("01/02/06"), at.In(shopZone).Format("15:04:05")
		return historyEntry{at, "CPF1124", fmt.Sprintf(
			"Job %s started on %s at %s in subsystem %s in QSYS. Job entered system on %s at %s.", id, d, t, sbs, d, t)}
	}
	ended := func(at time.Time, id string, secs int) historyEntry {
		d, t := at.In(shopZone).Format("01/02/06"), at.In(shopZone).Format("15:04:05")
		return historyEntry{at, "CPF1164", fmt.Sprintf("Job %s ended on %s at %s; %d seconds used; end code 0 .", id, d, t, secs)}
	}
	h := []historyEntry{
		started(day(2, 23, 30), job(408115, "ERPBATCH", "NIGHTBKUP"), "QBATCH"),
		{day(1, 0, 52), "CPF3773", "312 objects saved from library ERPDTA."},
		ended(day(1, 0, 53), job(408115, "ERPBATCH", "NIGHTBKUP"), 1144),
		started(day(1, 8, 2), job(409640, "DMUELLER", "QPADEV0004"), "QINTER"),
		ended(day(1, 17, 31), job(409640, "DMUELLER", "QPADEV0004"), 96),
		{day(0, 6, 0), "CPF0907", "Serious storage condition may exist. Press HELP."},
	}
	h = append(h, started(j.p.Sh.Login, job(jobNumber(j.p.Sh.PID), j.user, "QP0ZSPWP"), "QUSRWRK"))
	var out []historyEntry
	for _, e := range h {
		if !e.at.After(j.now) {
			out = append(out, e)
		}
	}
	return out
}

// dsplog prints the history log, as DSPLOG OUTPUT(*PRINT) spools it.
func (j *clJob) dsplog(c *clCommand) clResult {
	if l := c.get("LOG"); l != "" && l != "QHST" {
		return analyzerError("CPD0084", "Value '%s' for parameter LOG not a valid value.", l)
	}
	var b strings.Builder
	b.WriteString(j.header("History Log"))
	b.WriteString(" MSGID    TEXT\n")
	for _, e := range j.history() {
		fmt.Fprintf(&b, " %-8s %s\n", e.id, e.text)
	}
	b.WriteString(endOfListing)
	return clResult{Spool: b.String()}
}

// hardware are the resources DSPHDWRSC lists, by TYPE: name, depth in
// the tree, type-model, status, and text.
var hardware = map[string][]struct {
	name, typeModel, status, text string
	depth                         int
}{
	"*CMN": {
		{"CMB01", "6B03-001", "Operational", "Comm Processor", 0},
		{"LIN01", "6B03-001", "Operational", "LAN Adapter", 1},
		{"CMN01", "6B03-001", "Operational", "Ethernet Port", 2},
		{"CMB02", "268C-001", "Operational", "Comm Processor", 0},
		{"LIN02", "268C-001", "Operational", "LAN Adapter", 1},
		{"CMN02", "268C-001", "Operational", "Ethernet Port", 2},
	},
	"*PRC": {
		{"SYS01", machineType + "-" + machineModel, "Operational", "System", 0},
		{"BCC01", "4D11-001", "Operational", "System Bus", 1},
		{"MP01", "2CF6-001", "Operational", "Processor", 1},
		{"MS01", "2C1A-001", "Operational", "Main Storage", 1},
		{"SP01", "6B0A-001", "Operational", "Service Processor", 1},
	},
	"*STG": {
		{"CMB03", "6B00-001", "Operational", "Storage IOP", 0},
		{"DC01", "6B02-001", "Operational", "Storage Controller", 1},
		{"DD001", "6B22-050", "Operational", "Disk Unit", 2},
		{"DD002", "6B22-050", "Operational", "Disk Unit", 2},
		{"DD003", "6B22-050", "Operational", "Disk Unit", 2},
		{"DD004", "6B22-050", "Operational", "Disk Unit", 2},
		{"DC02", "6B25-001", "Operational", "Storage Controller", 1},
		{"TAP01", "3580-007", "Operational", "Tape Device", 2},
	},
}

// dsphdwrsc prints the hardware resources of one TYPE.
func (j *clJob) dsphdwrsc(c *clCommand) clResult {
	typ := c.get("TYPE")
	if typ == "" {
		return analyzerError("CPD0071", "Parameter TYPE required.")
	}
	titles := map[string]string{
		"*CMN": "Display Communication Resources", "*PRC": "Display Processor Resources", "*STG": "Display Storage Resources",
	}
	title, ok := titles[typ]
	if !ok {
		return analyzerError("CPD0084", "Value '%s' for parameter TYPE not a valid value.", typ)
	}
	var b strings.Builder
	b.WriteString(j.header(title))
	b.WriteString(" Resource            Type-model  Status               Text\n")
	for _, r := range hardware[typ] {
		fmt.Fprintf(&b, " %-19s %-11s %-20s %s\n", strings.Repeat("  ", r.depth)+r.name, r.typeModel, r.status, r.text)
	}
	b.WriteString(endOfListing)
	return clResult{Spool: b.String()}
}
