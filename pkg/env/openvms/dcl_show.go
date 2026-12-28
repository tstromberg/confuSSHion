package openvms

import (
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

func matchVerb(got, full string) bool {
	if len(got) < 3 || len(got) > len(full) {
		return false
	}
	return strings.HasPrefix(full, got)
}

func (s *dclSession) totalProcessCount() int {
	// 8 base system processes + web processes + workload procs + current interactive user process.
	return 8 + len(s.env.webProcesses()) + len(shell.ListProcs(s.fsys)) + 1
}

func (s *dclSession) cmdMonitor(args []string, stdout io.Writer) int {
	topic := "SYSTEM"
	if len(args) > 0 {
		topic = strings.ToUpper(args[0])
		if qIdx := strings.IndexByte(topic, '/'); qIdx > 0 {
			topic = topic[:qIdx]
		}
	}
	node := strings.ToUpper(s.env.Config.Hostname)
	now := formatVMSTime(time.Now())
	wprintf(stdout, "\r\n                                OpenVMS Monitor Utility\r\n")
	switch {
	case matchVerb(topic, "PROCESSES"):
		wprintf(stdout, "                                 TOP CPU TIME PROCESSES\r\n")
		wprintf(stdout, "                                 on node %s  %s\r\n\r\n", node, now)
		wprintf(stdout, "  PID       Process Name    State  Pri      I/O       CPU       Page flts  Pages\r\n")
		wprintf(stdout, "  20200101  SWAPPER         HIB     16        0   0 00:00:04.12        0       4\r\n")
		wprintf(stdout, "  2020011A  TCPIP$INETACP   HIB     10    14280   0 00:01:12.04     1240    1420\r\n")
		wprintf(stdout, "  20200122  VSI$SSH_SSHD    LEF      8     4120   0 00:00:18.42     1840    2120\r\n")
		wprintf(stdout, "  20200410  %-14.14s  CUR      4      184   0 00:00:00.42      312     640\r\n\r\n",
			strings.ToUpper(s.fsys.User))
		return 0
	case matchVerb(topic, "DISK"):
		wprintf(stdout, "                                   DISK I/O STATISTICS\r\n")
		wprintf(stdout, "                                 on node %s  %s\r\n\r\n", node, now)
		wprintf(stdout, "I/O Operation Rate                     CUR        AVE        MIN        MAX\r\n\r\n")
		wprintf(stdout, "DSA0:              %-12s       4.20       3.80       0.00      18.40\r\n", vmsDiskVolLabel)
		wprintf(stdout, "$1$DKA0:           %-12s       4.20       3.80       0.00      18.40\r\n\r\n", vmsDiskVolLabel)
		return 0
	case topic == "IO":
		wprintf(stdout, "                                  I/O SYSTEM STATISTICS\r\n")
		wprintf(stdout, "                                 on node %s  %s\r\n\r\n", node, now)
		wprintf(stdout, "                                       CUR        AVE        MIN        MAX\r\n\r\n")
		wprintf(stdout, "  Direct I/O Rate                     4.20       3.80       0.00      18.40\r\n")
		wprintf(stdout, "  Buffered I/O Rate                  12.60      10.40       1.20      42.00\r\n")
		wprintf(stdout, "  Mailbox Write Rate                  0.40       0.35       0.00       2.10\r\n")
		wprintf(stdout, "  Split Transfer Rate                 0.00       0.00       0.00       0.00\r\n")
		wprintf(stdout, "  Log Name Translation Rate          18.40      15.20       4.00      62.00\r\n")
		wprintf(stdout, "  File Open Rate                      1.20       0.95       0.00       8.40\r\n")
		wprintf(stdout, "  Page Fault Rate                     2.10       1.80       0.00      14.20\r\n\r\n")
		return 0
	default:
		pc := s.totalProcessCount()
		wprintf(stdout, "                                   SYSTEM STATISTICS\r\n")
		wprintf(stdout, "                                 on node %s  %s\r\n\r\n", node, now)
		wprintf(stdout, "                                       CUR        AVE        MIN        MAX\r\n")
		wprintf(stdout, "  CPU Busy (%%)                        2.40       1.80       0.20       6.10\r\n")
		wprintf(stdout, "  Free Memory (Pages)              1642180    1642010    1639840    1644120\r\n")
		wprintf(stdout, "  Direct I/O Rate                     4.20       3.80       0.00      18.40\r\n")
		wprintf(stdout, "  Buffered I/O Rate                  12.60      10.40       1.20      42.00\r\n")
		wprintf(stdout, "  Process Count                         %2d         %2d         %2d         %2d\r\n\r\n", pc, pc, pc, pc+1)
		return 0
	}
}

func matchKeyword(got, full string) bool {
	return got != "" && strings.HasPrefix(full, got)
}

func (s *dclSession) cmdShow(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "%DCL-W-ABKEYW, ambiguous keyword\r\n")
		return 1
	}
	rawItem := strings.ToUpper(args[0])
	item := rawItem
	var itemQuals string
	if qIdx := strings.IndexByte(rawItem, '/'); qIdx > 0 {
		item = rawItem[:qIdx]
		itemQuals = rawItem[qIdx:]
	}
	if item == "S" || item == "C" || item == "L" {
		wprintf(stderr, "%%DCL-W-ABKEYW, ambiguous keyword - supply more characters\r\n \\%s\\\r\n", item)
		return 1
	}
	node := strings.ToUpper(s.env.Config.Hostname)
	nowStr := formatVMSTime(time.Now())
	dur := max(time.Since(s.env.BootTime), time.Minute)
	upDays := int(dur / (24 * time.Hour))
	upHours := int((dur % (24 * time.Hour)) / time.Hour)
	upMins := int((dur % time.Hour) / time.Minute)
	upSecs := int((dur % time.Minute) / time.Second)

	switch {
	case matchKeyword(item, "SYSTEM") && len(item) >= 3:
		wprintf(stdout, "OpenVMS %s  on node %s   %s   Uptime  %d %02d:%02d:%02d\r\n"+
			"  Pid    Process Name    State  Pri      I/O       CPU       Page flts  Pages\r\n"+
			"20200101 SWAPPER         HIB     16        0   0 00:00:04.12         0      4\r\n"+
			"20200109 CONFIGURE       HIB     10       42   0 00:00:00.18       140    212\r\n"+
			"2020010C SHADOW_SERVER   HIB      6      318   0 00:00:01.05       240    380\r\n"+
			"20200110 AUDIT_SERVER    HIB     10      512   0 00:00:01.48       310    492\r\n"+
			"20200112 JOB_CONTROL     HIB     10      842   0 00:00:02.41       420    618\r\n"+
			"20200115 SECURITY_SERVER HIB     10      624   0 00:00:01.92       390    540\r\n"+
			"2020011A TCPIP$INETACP   HIB     10    14280   0 00:01:12.04      1240   1420\r\n"+
			"20200122 VSI$SSH_SSHD    LEF      8     4120   0 00:00:18.42      1840   2120\r\n",
			vmsVersion, node, nowStr, upDays, upHours, upMins, upSecs)
		procs := s.env.webProcesses()
		for i := range procs {
			p := &procs[i]
			cpu := p.d.CPU
			wprintf(stdout, "%08X %-15.15s LEF      6 %8d %3d %02d:%02d:%02d.%02d %9d %6d\r\n",
				p.d.PID, p.name, int(cpu/time.Millisecond)/37, int(cpu/(24*time.Hour)), int(cpu/time.Hour)%24,
				int(cpu/time.Minute)%60, int(cpu/time.Second)%60, int(cpu/(10*time.Millisecond))%100, p.d.RSSKB*3/4, min(p.d.RSSKB/4, 262144))
		}
		for _, vp := range shell.ListProcs(s.fsys) {
			if vp.State != "" {
				state := "HIB"
				if vp.State == "R" {
					state = "COM"
				}
				wprintf(stdout, "2020%04X %-15.15s %-3s      4       12   %d %02d:%02d:%02d.00       120 %6d\r\n",
					vp.PID, strings.ToUpper(vp.Cmd), state, int(vp.CPU/(24*time.Hour)), int(vp.CPU.Hours())%24,
					int(vp.CPU.Minutes())%60, int(vp.CPU.Seconds())%60, vp.RSSKB/8)
				continue
			}
			wprintf(stdout, "2020%04X %-15.15s LEF      4       12   0 00:00:00.10       120    512\r\n", vp.PID, strings.ToUpper(vp.Cmd))
		}
		wprintf(stdout, "20200410 %-15.15s CUR      4      184   0 00:00:00.42       312    640\r\n", strings.ToUpper(s.fsys.User))
		return 0
	case matchKeyword(item, "STATUS") && len(item) >= 2:
		wprintf(stdout, "Status: %s   CPU: 00:00:00.42   PF: 312   IO: 184   MEM: 640\r\n", nowStr)
		return 0
	case matchKeyword(item, "SYMBOL") && len(item) >= 3:
		return s.cmdShowSymbol(args[1:], stdout, stderr)
	case matchKeyword(item, "USERS"):
		wprintf(stdout, "      OpenVMS User Processes at %s\r\n    Total number of users = 1,  number of processes = 1\r\n\r\n"+
			" Username     Node     Interactive  Subprocess   Batch\r\n %-12s %-8s           1\r\n",
			nowStr, strings.ToUpper(s.fsys.User), node)
		return 0
	case matchKeyword(item, "CPU") && len(item) >= 2:
		wprintf(stdout, "\r\nSystem: %s, HPE ProLiant DL380 Gen10\r\n\r\n"+
			"CPU 00  State: RUN    CPUDB: FFFF8300.00000000  Handle: 00000000\r\n"+
			"CPU 01  State: RUN    CPUDB: FFFF8300.00010000  Handle: 00000001\r\n", node)
		return 0
	case matchKeyword(item, "CLUSTER") && len(item) >= 2:
		nodeW := max(len(node), 6)
		nodeRule := strings.Repeat("-", nodeW+2)
		sysW := nodeW + 2 + 1 + 11
		sysPadL := (sysW - len("SYSTEMS")) / 2
		sysPadR := sysW - len("SYSTEMS") - sysPadL
		wprintf(stdout, "View of Cluster from system ID 1025  node: %s             %s\r\n"+
			"+%s+---------+\r\n|%sSYSTEMS%s| MEMBERS |\r\n"+
			"+%s+-----------+---------+\r\n| %-*s | SOFTWARE  |  STATUS |\r\n"+
			"+%s+-----------+---------+\r\n| %-*s | VMS %-5s | MEMBER  |\r\n+%s+-----------+---------+\r\n",
			node, nowStr,
			strings.Repeat("-", sysW),
			strings.Repeat(" ", sysPadL), strings.Repeat(" ", sysPadR),
			nodeRule, nodeW, "NODE",
			nodeRule, nodeW, node, vmsVersion,
			nodeRule)
		return 0
	case matchKeyword(item, "LICENSE") && len(item) >= 2:
		wprintf(stdout, "Active licenses on node %s:\r\n\r\n"+
			"------- Product ID --------    ---- Rating ----- -- Version --\r\n"+
			"Product            Producer    Units  Avails Activ Version Release    Termination\r\n"+
			"OPENVMS-X86-BOE    VSI            0  0     100   9.2  (none)       31-DEC-2027\r\n"+
			"TCPIP              VSI            0  0     100   6.0  (none)       31-DEC-2027\r\n"+
			"VSI-OPENSSH        VSI            0  0     100   8.9  (none)       31-DEC-2027\r\n", node)
		return 0
	case matchKeyword(item, "QUEUE") && len(item) >= 2:
		wprintf(stdout, "Batch queue SYS$BATCH, idle, on %s::\r\n", node)
		return 0
	case matchKeyword(item, "QUOTA") && len(item) >= 3:
		wprintf(stdout, "  User %s has 28416 blocks used, 1048576 available,\r\n"+
			"  of 1076992 authorized and permitted overdraft of 16384 blocks on DSA0:\r\n",
			s.userUIC(s.fsys.User))
		return 0
	case matchKeyword(item, "MEMORY"):
		wprintf(stdout, "              System Memory Resources on %s\r\n\r\n"+
			"Physical Memory Usage (pages):     Total        Free      In Use    Modified\r\n"+
			"  Main Memory (16.00GB)          2097152     1642180      441200       13772\r\n\r\n"+
			"Paging File Usage (blocks):                     Free  Reservable       Total\r\n"+
			"  DSA0:[SYS0.SYSEXE]SWAPFILE.SYS              131072      131072      131072\r\n"+
			"  DSA0:[SYS0.SYSEXE]PAGEFILE.SYS             1048576     1014208     1048576\r\n", nowStr)
		return 0
	case matchKeyword(item, "DEVICE") && len(item) >= 3:
		return s.cmdShowDevice(itemQuals, args[1:], stdout, stderr)
	case matchKeyword(item, "DEFAULT") && len(item) >= 3:
		wprintf(stdout, "  %s\r\n", vfsToVMS(s.cwd))
		return 0
	case matchKeyword(item, "TIME") && len(item) >= 2:
		wprintf(stdout, "  %s\r\n", nowStr)
		return 0
	case matchKeyword(item, "TERMINAL") && len(item) >= 2:
		wprintf(stdout, "Terminal: _FTA1:      Device_Type: VT200_Series  Owner: %s\r\n\r\n"+
			"   Input:    9600      LFfill:  0      Width:  80      Parity: None\r\n"+
			"   Output:   9600      CRfill:  0      Page:   24\r\n\r\n"+
			"Terminal Characteristics:\r\n"+
			"   Interactive        Echo               Type_ahead         No Escape\r\n"+
			"   Hostsync           TTsync             Lowercase          Tab\r\n"+
			"   Wrap               Scope              No Remote          Eightbit\r\n"+
			"   ANSI_CRT           DEC_CRT            DEC_CRT2           Edit_mode\r\n",
			strings.ToUpper(s.fsys.User))
		return 0
	case matchKeyword(item, "TRANSLATION") && len(item) >= 2:
		if len(args) < 2 {
			wprint(stderr, "%DCL-W-MISSING, missing logical name\r\n")
			return 1
		}
		return s.cmdShowLogical(args[1:], node, stdout, stderr)
	case matchKeyword(item, "NETWORK"):
		wprintf(stdout, "Product:  TCP/IP        Node:  %s.%s       Address(es):  %s\r\n",
			node, s.env.Config.Domain, s.env.Config.IPv4)
		return 0
	case matchKeyword(item, "PROCESS") && len(item) >= 4:
		user := strings.ToUpper(s.fsys.User)
		wprintf(stdout, "%s   User: %-16s Process ID:   20200410\r\n"+
			"                      Node: %-16s Process name: %q\r\n\r\n"+
			"Terminal:           FTA1:\r\n"+
			"User Identifier:    %s\r\n"+
			"Base priority:      4\r\n"+
			"Default file spec:  %s\r\n",
			nowStr, user, node, user, s.userUIC(user), vfsToVMS(s.cwd))
		return 0
	case matchKeyword(item, "PRIVILEGES") && len(item) >= 4:
		if s.isPrivileged() {
			wprint(stdout, "  CMKRNL      CMEXEC      SYSNAM      GRPNAM      ALLSPOOL    DETACH\r\n"+
				"  DIAGNOSE    LOG_IO      GROUP       ACNT        PRMCEB      PRMMBX\r\n"+
				"  PSWAPM      ALTPRI      SETPRV      TMPMBX      WORLD       MOUNT\r\n"+
				"  OPER        EXQUOTA     NETMBX      VOLPRO      PHY_IO      BUGCHK\r\n"+
				"  PRMGBL      SYSGBL      PFNMAP      SHMEM       SYSPRV      BYPASS\r\n"+
				"  SYSLCK      SHARE       UPGRADE     DOWNGRADE   GRPPRV      READALL\r\n"+
				"  SECURITY\r\n")
		} else {
			wprint(stdout, "  NETMBX      TMPMBX\r\n")
		}
		return 0
	case matchKeyword(item, "PROTECTION") && len(item) >= 4:
		wprint(stdout, "  SYSTEM=RWED, OWNER=RWED, GROUP=RE, WORLD\r\n")
		return 0
	case matchKeyword(item, "INTRUSION") && len(item) >= 3:
		wprint(stderr, "%SHOW-F-NOINTRUDERS, no intrusion records match specification\r\n")
		return 1
	case matchKeyword(item, "ENTRY") && len(item) >= 2:
		wprint(stderr, "%JBC-E-NOENTRIES, no entries found\r\n")
		return 1
	case matchKeyword(item, "ERROR") && len(item) >= 2:
		wprint(stdout, "%SHOW-S-NOERRORS, no device errors found\r\n")
		return 0
	case matchKeyword(item, "LOGICAL") && len(item) >= 2:
		return s.cmdShowLogical(args[1:], node, stdout, stderr)
	default:
		wprintf(stderr, "%%DCL-W-IVKEYW, unrecognized keyword - check validity and spelling\r\n \\%s\\\r\n", item)
		return 1
	}
}

func (s *dclSession) cmdShowDevice(itemQuals string, args []string, stdout, stderr io.Writer) int {
	full := false
	mountedOnly := false
	filter := ""

	applyQuals := func(q string) {
		for part := range strings.SplitSeq(strings.ToUpper(q), "/") {
			switch {
			case part == "":
			case matchKeyword(part, "FULL"):
				full = true
			case matchKeyword(part, "MOUNTED"):
				mountedOnly = true
			default:
			}
		}
	}
	applyQuals(itemQuals)

	for _, tok := range args {
		upper := strings.ToUpper(tok)
		if strings.HasPrefix(upper, "/") {
			applyQuals(upper)
			continue
		}
		if qIdx := strings.IndexByte(upper, '/'); qIdx > 0 {
			applyQuals(upper[qIdx:])
			upper = upper[:qIdx]
		}
		if filter == "" {
			filter = strings.TrimPrefix(upper, "_")
		}
	}

	var matched []vmsDevice
	if filter != "" {
		if d, ok := s.lookupVMSDevice(filter); ok {
			filter = d.name
		}
	}
	for _, dev := range vmsDevices() {
		if mountedOnly && !dev.mounted {
			continue
		}
		if filter != "" {
			if !strings.HasPrefix(dev.name, filter) && !strings.HasPrefix(dev.shortName, filter) {
				continue
			}
		}
		matched = append(matched, dev)
	}
	if len(matched) == 0 {
		wprint(stderr, "%SYSTEM-W-NOSUCHDEV, no such device available\r\n")
		return 1
	}

	node := strings.ToUpper(s.env.Config.Hostname)
	if full {
		for _, dev := range matched {
			s.printShowDeviceFull(dev, node, stdout)
		}
		return 0
	}

	wprint(stdout, "\r\nDevice                  Device           Error    Volume         Free  Trans Mnt\r\n"+
		" Name                   Status           Count     Label        Blocks Count Cnt\r\n")
	for _, dev := range matched {
		switch {
		case dev.name == "DSA0:":
			wprintf(stdout, "%-23s %-16s %5d  %-12s %9d %5d %3d\r\n",
				dev.name, dev.status, 0, dev.volLabel, dev.freeBlks, dev.transCnt, dev.mntCnt)
		case dev.isDisk:
			wprintf(stdout, "%-23s %-16s %5d  %s\r\n", dev.name, dev.status, 0, dev.volLabel)
		default:
			wprintf(stdout, "%-23s %-16s %5d\r\n", dev.name, dev.status, 0)
		}
	}
	return 0
}

func (*dclSession) printShowDeviceFull(dev vmsDevice, node string, stdout io.Writer) {
	switch dev.name {
	case "DSA0:":
		wprintf(stdout, "\r\nDisk DSA0:, device type Generic SCSI disk, is online, mounted, file-oriented\r\n"+
			"    device, shareable, available to cluster, error logging is enabled, device\r\n"+
			"    supports bitmaps (no bitmaps active).\r\n\r\n"+
			"    Error count                    0    Operations completed            412890\r\n"+
			"    Owner process                 \"\"    Owner UIC               [SYSTEM]\r\n"+
			"    Owner process ID        00000000    Dev Prot    S:RWPL,O:RWPL,G:R,W\r\n"+
			"    Reference count              412    Default buffer size                512\r\n"+
			"    Current preferred CPU Id       0    Fastpath                             1\r\n"+
			"    Total blocks            %8d    Sectors per track                   64\r\n"+
			"    Total cylinders            17366    Tracks per cylinder                 64\r\n"+
			"    Logical Volume Size     %8d    Expansion Size Limit          %8d\r\n\r\n"+
			"    Volume label         %-11q    Relative volume number               0\r\n"+
			"    Cluster size                  %2d    Transaction count                  %3d\r\n"+
			"    Free blocks             %8d    Maximum files allowed          4445810\r\n"+
			"    Extend quantity                5    Mount count                          %d\r\n"+
			"    Mount status              System    Cache name          \"_DSA0:XQPCACHE\"\r\n"+
			"    Volume owner UIC        [SYSTEM]    Vol Prot    S:RWCD,O:RWCD,G:RWCD,W:RWCD\r\n\r\n"+
			"  Volume Status:  ODS-5, subject to mount verification, file high-water marking,\r\n"+
			"      write-through caching enabled, access dates enabled.\r\n\r\n"+
			"  Members of this shadow set are:\r\n"+
			"    $1$DKA0:      (%s)   Master Member\r\n",
			dev.maxBlks, dev.maxBlks, dev.maxBlks, dev.volLabel,
			dev.cluster, dev.transCnt, dev.freeBlks, dev.mntCnt, node)
	case "$1$DKA0:":
		wprintf(stdout, "\r\nDisk $1$DKA0: (%s), device type HPE LOGICAL VOLUME, is online, member of\r\n"+
			"    shadow set DSA0:, file-oriented device, shareable, available to cluster,\r\n"+
			"    error logging is enabled.\r\n\r\n"+
			"    Error count                    0    Operations completed            412890\r\n"+
			"    Owner process                 \"\"    Owner UIC               [SYSTEM]\r\n"+
			"    Total blocks            %8d    Sectors per track                   64\r\n"+
			"    Total cylinders            17366    Tracks per cylinder                 64\r\n"+
			"    Volume label         %-11q    Cluster size                        %2d\r\n"+
			"    Free blocks             %8d    Volume Status                    ODS-5\r\n",
			node, dev.maxBlks, dev.volLabel, dev.cluster, dev.freeBlks)
	case "EWA0:":
		wprintf(stdout, "\r\nDevice EWA0:, device type Intel 82540EM Gigabit Ethernet, is online,\r\n"+
			"    network device, error logging is enabled.\r\n\r\n"+
			"    Error count                    0    Operations completed            794598\r\n"+
			"    Owner process                 \"\"    Owner UIC               [SYSTEM]\r\n")
	case "OPA0:":
		wprintf(stdout, "\r\nTerminal OPA0:, device type VT100, is online, interactive, record-oriented\r\n"+
			"    device, carriage control, device is system console.\r\n\r\n"+
			"    Error count                    0    Operations completed              1420\r\n")
	default:
		wprintf(stdout, "\r\nTerminal %s, device type unknown, is online, record-oriented device.\r\n\r\n"+
			"    Error count                    0    Operations completed               184\r\n", dev.name)
	}
}

func (s *dclSession) cmdShowLogical(args []string, node string, stdout, stderr io.Writer) int {
	filter := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "/") {
			filter = strings.ToUpper(strings.TrimSuffix(a, ":"))
			break
		}
	}
	sysLogicals := []struct {
		name, val, table string
	}{
		{"SYS$DISK", s.currentSysDisk(), "LNM$PROCESS_TABLE"},
		{"SYS$NODE", node + "::", "LNM$SYSTEM_TABLE"},
		{"SYS$SYSDEVICE", "DSA0:", "LNM$SYSTEM_TABLE"},
		{"SYS$SYSROOT", "DSA0:[SYS0.]", "LNM$SYSTEM_TABLE"},
	}
	found := false
	for _, sl := range sysLogicals {
		if filter == "" || filter == sl.name || filter == "*" {
			wprintf(stdout, "  %q = %q (%s)\r\n", sl.name, sl.val, sl.table)
			found = true
		}
	}
	keys := make([]string, 0, len(s.logicals))
	for k := range s.logicals {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if filter == "" || filter == k || filter == "*" {
			val := s.logicals[k]
			if strings.HasPrefix(val, "/") {
				val = vfsToVMS(val)
			}
			wprintf(stdout, "  %q = %q (LNM$PROCESS_TABLE)\r\n", k, val)
			found = true
		}
	}
	if !found && filter != "" && filter != "*" {
		wprintf(stderr, "%%SHOW-S-NOTRAN, no translation for logical name %s\r\n", filter)
		return 0
	}
	return 0
}

func (s *dclSession) cmdShowSymbol(args []string, stdout, stderr io.Writer) int {
	want := "*"
	for _, a := range args {
		if !strings.HasPrefix(a, "/") {
			want = strings.ToUpper(a)
			break
		}
	}
	keys := make([]string, 0, len(s.symbols))
	for k := range s.symbols {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	found := false
	for _, k := range keys {
		if want == "*" || want == k {
			val := s.symbols[k]
			if n, err := strconv.Atoi(val); err == nil {
				wprintf(stdout, "  %s = %d   Hex = %08X  Octal = %011o\r\n", k, n, uint32(n), uint32(n))
			} else {
				wprintf(stdout, "  %s = %q\r\n", k, val)
			}
			found = true
		}
	}
	if !found && want != "*" {
		wprint(stderr, "%DCL-W-UNDSYM, undefined symbol - check validity and spelling\r\n")
		return 1
	}
	return 0
}

func (s *dclSession) cmdDefine(args []string, stderr io.Writer) int {
	_, pos := splitQualArgs("", args)
	if len(pos) < 2 {
		wprint(stderr, "%DCL-W-MISSING, missing logical name or equivalence string\r\n")
		return 1
	}
	name := strings.ToUpper(strings.TrimSuffix(pos[0], ":"))
	rawVal := strings.Trim(pos[1], `"`)
	// Preserve non-path logical equivalence strings (e.g. "@SYS$MANAGER:WELCOME.TXT").
	if strings.HasPrefix(rawVal, "@") || (!strings.Contains(rawVal, ":") && !strings.Contains(rawVal, "[")) {
		s.logicals[name] = rawVal
		return 0
	}
	s.logicals[name] = vmsToVFS(s.cwd, rawVal, s.logicals)
	return 0
}

func (s *dclSession) cmdSet(args []string, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "%DCL-W-ABKEYW, ambiguous keyword\r\n")
		return 1
	}
	sub := strings.ToUpper(args[0])
	if idx := strings.IndexAny(sub, "/="); idx > 0 {
		sub = sub[:idx]
	}
	switch {
	case matchKeyword(sub, "DEFAULT") && len(sub) >= 3:
		if len(args) < 2 {
			wprint(stderr, "%DCL-W-MISSING, missing directory specification\r\n")
			return 1
		}
		target := vmsToVFS(s.cwd, args[1], s.logicals)
		info, err := s.fsys.Stat(target)
		if err != nil || !info.Mode.IsDir() {
			wprint(stderr, "%RMS-E-DNF, directory not found\r\n")
			return 1
		}
		s.cwd = target
		return 0
	case matchKeyword(sub, "NOON") || sub == "ON" || matchKeyword(sub, "VERIFY") ||
		matchKeyword(sub, "NOVERIFY") || matchKeyword(sub, "PROMPT") || matchKeyword(sub, "TERMINAL") ||
		matchKeyword(sub, "PROCESS") || matchKeyword(sub, "PROTECTION") || matchKeyword(sub, "MESSAGE") ||
		matchKeyword(sub, "CONTROL") || matchKeyword(sub, "SYMBOL"):
		return 0
	default:
		wprintf(stderr, "%%DCL-W-IVKEYW, unrecognized keyword - check validity and spelling\r\n \\%s\\\r\n", sub)
		return 1
	}
}
