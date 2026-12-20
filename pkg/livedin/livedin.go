// Package livedin seeds realistic, mundane signs of prior system use into
// honeypot persona base filesystems without modifying underlying OS images,
// consuming per-IP overlay quotas, or triggering sample-capture hooks.
//
// Seeding is deterministic for a given (persona, hostname, ipv4) identity and
// reference clock so deployments feel distinct across instances and rotations
// while remaining reproducible in tests.
package livedin

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"k8s.io/klog/v2"
)

// ageEpoch buckets synthesized file modification times into realistic strata
// rather than stamping every file at boot time.
type ageEpoch int

const (
	epochInstall ageEpoch = iota // 90..310 days ago (OS setup / provisioning)
	epochMaint                   // 18..75 days ago (backups, old scripts, downloads)
	epochRecent                  // 2..14 days ago (notes, working files, sibling docs)
	epochToday                   // 15m..14h ago (active logs, history, cron mail, /tmp)
)

// Magic headers for zero-RAM synthetic binary artifacts (rotated logs,
// installers, archives, checkpoints, core dumps).
var (
	magicGzip = []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03}
	magicZip  = []byte{'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00}
	magicPE   = []byte{'M', 'Z', 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xff, 0xff}
	magicMSI  = []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0x00, 0x00, 0x00, 0x00}
	magicHPKG = []byte{'h', 'p', 'k', 'g', 0x00, 0x02, 0x00, 0x00}
	magicPDF  = []byte{'%', 'P', 'D', 'F', '-', '1', '.', '4', '\n', '%', 0xe2, 0xe3, 0xcf, 0xd3, '\n'}
	magicPNG  = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R'}
	magicBMP  = []byte{'B', 'M', 0x36, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x36, 0x00, 0x00, 0x00}
	magicLNK  = []byte{0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00}
	magicPF   = []byte{0x11, 0x00, 0x00, 0x00, 'S', 'C', 'C', 'A', 0x00, 0x00, 0x00, 0x00}
	magicREGF = []byte{'r', 'e', 'g', 'f', 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00}
	magicEVT  = []byte{0x30, 0x00, 0x00, 0x00, 'L', 'f', 'L', 'e', 0x01, 0x00, 0x00, 0x00}
	magicEVTX = []byte{'E', 'l', 'f', 'F', 'i', 'l', 'e', 0x00, 0x00, 0x00, 0x00, 0x00}
	magicWP   = []byte{0xff, 'W', 'P', 'C', 0x10, 0x00, 0x00, 0x00, 0x01, 0x0a, 0x02, 0x01}
	magicWK1  = []byte{0x00, 0x00, 0x02, 0x00, 0x06, 0x04, 0x06, 0x00}
)

// SeedBase returns a derived vfs.Base for info populated with realistic,
// OS-appropriate clutter, logs, dotfiles, backups, and shell histories.
func SeedBase(info env.Info) *vfs.Base {
	return SeedBaseAt(info, time.Now().UTC())
}

// SeedBaseAt is like SeedBase using refNow as the reference UTC clock for
// relative timestamps and log dates.
func SeedBaseAt(info env.Info, refNow time.Time) *vfs.Base {
	if info.Base == nil {
		return nil
	}
	if refNow.IsZero() {
		refNow = time.Now().UTC()
	}
	refNow = refNow.UTC().Truncate(time.Second)

	s := newSeeder(info, refNow)
	switch info.Name {
	case "ubuntu-amd64":
		s.seedUbuntu()
	case "fedora":
		s.seedFedora()
	case "endeavouros":
		s.seedEndeavourOS()
	case "nixos":
		s.seedNixOS()
	case "openeuler-loongarch":
		s.seedOpenEuler()
	case "opensuse-leap":
		s.seedOpenSUSE()
	case "almalinux-ua":
		s.seedAlmaLinuxUA()
	case "astra-linux":
		s.seedAstraLinux()
	case "redstar":
		s.seedRedStar()
	case "debian-amd64":
		s.seedDebianAmd64()
	case "debian-riscv":
		s.seedDebianRISCV()
	case "freebsd-amd64", "freebsd-arm64":
		s.seedFreeBSD()
	case "openbsd-arm64":
		s.seedOpenBSD()
	case "solaris11":
		s.seedSolaris()
	case "aix":
		s.seedAIX()
	case "windows11":
		s.seedWindows11()
	case "windows-xp":
		s.seedWindowsXP()
	case "windows-server-2022", "windows-server-2025":
		s.seedWindowsServer(info.Name == "windows-server-2025")
	case "windows-311":
		s.seedWindows311()
	case "windows-95":
		s.seedWindows95()
	case "windows-nt-351":
		s.seedWindowsNT351()
	case "windows-nt-40":
		s.seedWindowsNT40()
	case "haiku":
		s.seedHaiku()
	case "openwrt":
		s.seedOpenWrt()
	case "netlink-gpon":
		s.seedNetlinkGPON()
	case "hisilicon-dvr":
		s.seedHiSiliconDVR()
	case "plan9":
		s.seedPlan9()
	case "inferno":
		s.seedInferno()
	case "openvms":
		s.seedOpenVMS()
	case "netbsd-vax":
		s.seedNetBSDVax()
	case "ultrix":
		s.seedUltrix()
	case "unixware":
		s.seedUnixWare()
	case "raspios":
		s.seedRaspios()
	case "dragonflybsd":
		s.seedDragonFlyBSD()
	case "hurd":
		s.seedHurd()
	case "arcaos":
		s.seedArcaOS()
	case "wolfi":
		s.seedWolfi()
	case "macos":
		s.seedMacOS()
	case "rhapsody":
		s.seedRhapsody()
	case "nextstep":
		s.seedNeXTStep()
	case "irix":
		s.seedIRIX()
	default:
		return info.Base
	}

	if len(s.extra) == 0 {
		return info.Base
	}
	s.reconcileDirMTimes()
	seeded, err := info.Base.WithNodes(s.extra)
	if err != nil {
		klog.Errorf("livedin seed base for %q: %v", info.Name, err)
		return info.Base
	}
	return seeded
}

type seeder struct {
	baseFS    *vfs.FS
	rng       *rand.Rand
	extra     map[string]*vfs.Node
	host      string
	ipv4      string
	subnetPfx string
	jumpIP    string
	now       time.Time
	info      env.Info
	seedHash  uint64
}

func newSeeder(info env.Info, now time.Time) *seeder {
	host := info.Hostname
	if host == "" {
		host = "internal-host"
	}
	ipv4 := info.IPv4
	if ipv4 == "" {
		ipv4 = "10.24.8.14"
	}
	sum := sha256.Sum256([]byte(info.Name + "|" + host + "|" + ipv4))
	s1 := binary.LittleEndian.Uint64(sum[0:8])
	s2 := binary.LittleEndian.Uint64(sum[8:16])

	pfx := "10.24.8."
	if addr, err := netip.ParseAddr(ipv4); err == nil && addr.Is4() {
		b := addr.As4()
		pfx = fmt.Sprintf("%d.%d.%d.", b[0], b[1], b[2])
	}

	return &seeder{
		info:      info,
		baseFS:    &vfs.FS{Base: info.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"},
		now:       now,
		rng:       rand.New(rand.NewPCG(s1, s2)), //nolint:gosec // deterministic non-crypto PRNG for filesystem clutter
		extra:     make(map[string]*vfs.Node),
		host:      host,
		ipv4:      ipv4,
		subnetPfx: pfx,
		jumpIP:    pfx + "2",
		seedHash:  s1,
	}
}

func (s *seeder) peerIP(octet int) string {
	return fmt.Sprintf("%s%d", s.subnetPfx, octet)
}

func (s *seeder) mtime(ep ageEpoch) time.Time {
	var minSec, maxSec int64
	switch ep {
	case epochInstall:
		minSec = 90 * 86400
		maxSec = 310 * 86400
	case epochMaint:
		minSec = 18 * 86400
		maxSec = 75 * 86400
	case epochToday:
		minSec = 15 * 60
		maxSec = 14 * 3600
	default: // epochRecent
		minSec = 2 * 86400
		maxSec = 14 * 86400
	}
	delta := minSec + s.rng.Int64N(maxSec-minSec)
	return s.now.Add(-time.Duration(delta) * time.Second).Truncate(time.Second)
}

// hasSymlinkAncestor reports whether any strict ancestor of p is a symlink in
// the underlying base tree, preventing WithNodes from failing when a persona
// symlinks top-level directories (e.g. OpenWrt /var -> tmp, Haiku /etc -> ...).
func (s *seeder) hasSymlinkAncestor(p string) bool {
	cleaned := path.Clean(p)
	for cur := path.Dir(cleaned); cur != "/" && cur != "."; cur = path.Dir(cur) {
		st, err := s.baseFS.Lstat(cur)
		if err == nil && st.Mode&fs.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

func (s *seeder) putFile(p, owner, group string, mode fs.FileMode, ep ageEpoch, content string) {
	s.putFileAt(p, owner, group, mode, s.mtime(ep), content)
}

func (s *seeder) putFileAt(p, owner, group string, mode fs.FileMode, mtime time.Time, content string) {
	cleaned := path.Clean(p)
	if !path.IsAbs(cleaned) || cleaned == "/" || s.hasSymlinkAncestor(cleaned) {
		return
	}
	data := []byte(content)
	s.extra[cleaned] = &vfs.Node{
		Mode:  mode,
		Owner: owner,
		Group: group,
		MTime: mtime.UTC().Truncate(time.Second),
		Data:  data,
		Size:  int64(len(data)),
	}
}

func (s *seeder) putSynthetic(p, owner, group string, mode fs.FileMode, ep ageEpoch, header []byte, minSz, maxSz int64) {
	s.putSyntheticAt(p, owner, group, mode, s.mtime(ep), header, minSz, maxSz)
}

func (s *seeder) putSyntheticAt(p, owner, group string, mode fs.FileMode, mtime time.Time, header []byte, minSz, maxSz int64) {
	cleaned := path.Clean(p)
	if !path.IsAbs(cleaned) || cleaned == "/" || s.hasSymlinkAncestor(cleaned) {
		return
	}
	sz := minSz
	if maxSz > minSz {
		sz += s.rng.Int64N(maxSz - minSz)
	}
	s.extra[cleaned] = &vfs.Node{
		Mode:   mode,
		Owner:  owner,
		Group:  group,
		MTime:  mtime.UTC().Truncate(time.Second),
		Source: syntheticReader{header: header, size: sz, seed: s.seedHash ^ hashString64(cleaned)},
		Size:   sz,
	}
}

// eraTime returns a deterministic timestamp around the given historical date
// (with ±12 hours of deterministic jitter) for vintage OS artifacts.
func (s *seeder) eraTime(year int, month time.Month, day int) time.Time {
	base := time.Date(year, month, day, 14, 0, 0, 0, time.UTC)
	jitter := time.Duration(s.rng.IntN(12*3600)-6*3600) * time.Second
	return base.Add(jitter).Truncate(time.Second)
}

func (s *seeder) putDir(p, owner, group string, mode fs.FileMode, ep ageEpoch) {
	cleaned := path.Clean(p)
	if !path.IsAbs(cleaned) || cleaned == "/" || s.hasSymlinkAncestor(cleaned) {
		return
	}
	if st, err := s.baseFS.Lstat(cleaned); err == nil {
		if st.Mode&fs.ModeSymlink != 0 || !st.Mode.IsDir() {
			return
		}
	}
	s.extra[cleaned] = &vfs.Node{
		Mode:  fs.ModeDir | mode,
		Owner: owner,
		Group: group,
		MTime: s.mtime(ep),
		Size:  s.baseFS.Base.DirSize(),
	}
}

func (s *seeder) readBase(p string) (string, *vfs.Node, bool) {
	cleaned := path.Clean(p)
	st, err := s.baseFS.Lstat(cleaned)
	if err != nil || !st.Mode.IsRegular() {
		return "", nil, false
	}
	raw, err := s.baseFS.ReadFile(cleaned)
	if err != nil {
		return "", nil, false
	}
	return string(raw), &st, true
}

// prependOrPut merges prefix ahead of an existing base file (preserving owner,
// group, and mode) or creates the file if it does not yet exist.
func (s *seeder) prependOrPut(p, owner, group string, mode fs.FileMode, ep ageEpoch, prefix string) {
	cleaned := path.Clean(p)
	if s.hasSymlinkAncestor(cleaned) {
		return
	}
	orig, st, ok := s.readBase(cleaned)
	if !ok {
		s.putFile(cleaned, owner, group, mode, ep, prefix)
		return
	}
	var sb strings.Builder
	sb.WriteString(prefix)
	if prefix != "" && prefix[len(prefix)-1] != '\n' {
		sb.WriteByte('\n')
	}
	sb.WriteString(orig)
	data := []byte(sb.String())
	s.extra[cleaned] = &vfs.Node{
		Mode:  st.Mode,
		Owner: st.Owner,
		Group: st.Group,
		MTime: s.mtime(ep),
		Data:  data,
		Size:  int64(len(data)),
	}
}

// backupConfig copies an existing config file from base to backupPath with a
// realistic admin comment header and older maintenance-era timestamp.
func (s *seeder) backupConfig(srcPath, backupPath, commentPrefix, note string) {
	orig, st, ok := s.readBase(srcPath)
	if !ok || orig == "" {
		return
	}
	body := fmt.Sprintf("%s %s\n%s", commentPrefix, note, orig)
	s.putFile(backupPath, st.Owner, st.Group, st.Mode.Perm(), epochMaint, body)
}

// pickCount returns a deterministic subset of items with length in [minN, maxN].
func pickSubset[T any](rng *rand.Rand, items []T, minN, maxN int) []T {
	if len(items) == 0 {
		return nil
	}
	if maxN > len(items) {
		maxN = len(items)
	}
	if minN > maxN {
		minN = maxN
	}
	n := minN
	if maxN > minN {
		n += rng.IntN(maxN - minN + 1)
	}
	perm := rng.Perm(len(items))
	out := make([]T, n)
	for i := range n {
		out[i] = items[perm[i]]
	}
	return out
}

// reconcileDirMTimes updates existing base directories that receive new files
// so their modification times match the newest file added inside them.
func (s *seeder) reconcileDirMTimes() {
	newest := make(map[string]time.Time)
	for p, node := range s.extra {
		dir := path.Dir(p)
		if dir == "/" || dir == "." {
			continue
		}
		if cur, ok := newest[dir]; !ok || node.MTime.After(cur) {
			newest[dir] = node.MTime
		}
	}
	dirs := make([]string, 0, len(newest))
	for d := range newest {
		dirs = append(dirs, d)
	}
	slices.Sort(dirs)
	for _, d := range dirs {
		if _, exists := s.extra[d]; exists {
			continue
		}
		st, err := s.baseFS.Lstat(d)
		if err != nil || !st.Mode.IsDir() || st.Mode&fs.ModeSymlink != 0 {
			continue
		}
		if newest[d].After(st.MTime) {
			cloned := st
			cloned.MTime = newest[d]
			s.extra[d] = &cloned
		}
	}
}

// syntheticReader serves a realistic binary magic header followed by
// deterministic pseudo-random bytes at zero heap cost.
type syntheticReader struct {
	header []byte
	size   int64
	seed   uint64
}

func (r syntheticReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, vfs.ErrInvalid
	}
	if off >= r.size {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), r.size-off))
	for i := range n {
		pos := off + int64(i)
		if pos < int64(len(r.header)) {
			p[i] = r.header[pos]
			continue
		}
		// Fast deterministic byte mixer (splitmix64 step) so compressed
		// archives look high-entropy if inspected with head/hexdump.
		x := r.seed ^ uint64(pos)
		x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
		x = (x ^ (x >> 27)) * 0x94d049bb133111eb
		p[i] = byte(x >> 56)
	}
	if off+int64(n) >= r.size {
		return n, io.EOF
	}
	return n, nil
}

func hashString64(s string) uint64 {
	sum := sha256.Sum256([]byte(s))
	return binary.LittleEndian.Uint64(sum[:8])
}

// Shared mundane Unix/POSIX clutter builders reused across personas.

func (s *seeder) seedSSHKnownHosts(sshDir, owner, group string, peers []string) {
	var sb strings.Builder
	for _, peer := range peers {
		keySuffix := s.fakePubKeyTail(peer)
		fmt.Fprintf(&sb, "%s ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI%s\n", peer, keySuffix)
	}
	s.putFile(sshDir+"/known_hosts", owner, group, 0o644, epochMaint, sb.String())
}

func (s *seeder) fakePubKeyTail(tag string) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d:%s", s.seedHash, tag)))
	var b strings.Builder
	for i := range 32 {
		b.WriteByte(alpha[int(sum[i])%len(alpha)])
	}
	return b.String()
}

func (s *seeder) seedUnixDotfiles(home, owner, group string, shellName string) {
	s.putFile(home+"/.lesshst", owner, group, 0o600, epochRecent,
		".less-history-file:\n.search\n\"error\n\"timeout\n\"failed\n\"warning\n")
	s.putFile(home+"/.viminfo", owner, group, 0o600, epochRecent, fmt.Sprintf(
		"# This viminfo file was generated by Vim 9.1.\n"+
			"# You may edit it if you're careful!\n\n"+
			":q!\n:wq\n:set paste\n"+
			"/timeout\n/error\n"+
			"> %s/notes.txt\n\t\"\t12\t0\n",
		home))
	if shellName == "bash" {
		s.putFile(home+"/.wget-hsts", owner, group, 0o644, epochMaint,
			"# HSTS 1.0 Known Hosts database for GNU Wget.\n"+
				"# Edit at your own risk.\n"+
				"github.com\t0\t1\t1761004800\t31536000\n")
	}
}

func (s *seeder) seedBoringDocs(docsDir, owner, group string, crlf bool) {
	nl := "\n"
	if crlf {
		nl = "\r\n"
	}
	type docItem struct {
		name string
		body string
		ep   ageEpoch
	}
	pool := []docItem{
		{
			name: "maintenance-notes.txt",
			ep:   epochRecent,
			body: strings.Join([]string{
				"Maintenance window notes (" + s.host + ")",
				"- Keep reboot window to Sundays 03:00-05:00 UTC",
				"- Notify ops channel before restarting sshd or firewall rules",
				"- TODO: check disk alert thresholds before end of quarter",
			}, nl) + nl,
		},
		{
			name: "rack-inventory-old.csv",
			ep:   epochInstall,
			body: strings.Join([]string{
				"hostname,ip,rack,u_pos,notes",
				fmt.Sprintf("%s,%s,R04,U12,primary", s.host, s.ipv4),
				fmt.Sprintf("gw-01,%s,R04,U01,top-of-rack gateway", s.peerIP(1)),
				fmt.Sprintf("bastion-01,%s,R04,U04,ops jump host", s.jumpIP),
				fmt.Sprintf("nas-01,%s,R05,U22,nightly archive target", s.peerIP(50)),
			}, nl) + nl,
		},
		{
			name: "todo.txt",
			ep:   epochRecent,
			body: strings.Join([]string{
				"- clean up old tarballs in /var/tmp",
				"- verify NTP drift after last switch firmware upgrade",
				"- ask IT to remove former intern pubkey from jump box",
				"- test restore from last month's backup snapshot",
			}, nl) + nl,
		},
		{
			name: "ticket-4821.txt",
			ep:   epochMaint,
			body: strings.Join([]string{
				"Ticket #4821: Intermittent DNS lookup lag from " + s.host,
				"Status: Resolved",
				"Cause: stale upstream resolver entry in DHCP scope",
				"Fix: pinned internal resolver " + s.peerIP(1) + "; verified with dig/nslookup.",
			}, nl) + nl,
		},
		{
			name: "cert-renewal-checklist.md",
			ep:   epochMaint,
			body: strings.Join([]string{
				"# Internal TLS Renewal Checklist",
				"",
				"1. Verify chain expiry with `openssl s_client`",
				"2. Back up previous `.crt` and `.key` with date suffix",
				"3. Reload daemon and check journal/syslog for errors",
				"4. Confirm monitoring check goes green",
			}, nl) + nl,
		},
	}
	for _, item := range pickSubset(s.rng, pool, 3, 4) {
		s.putFile(docsDir+"/"+item.name, owner, group, 0o644, item.ep, item.body)
	}
}

func (s *seeder) seedMySQLBackupSiblings(group string) {
	const dir = "/var/backups/mysql"
	for _, daysAgo := range []int{10, 17, 24} {
		stamp := s.now.AddDate(0, 0, -daysAgo).Format("2006-01-02")
		s.putSynthetic(
			fmt.Sprintf("%s/billing_prod_%s.sql.gz", dir, stamp),
			"root", group, 0o640, epochMaint, magicGzip, 140<<10, 420<<10,
		)
	}
	logLines := fmt.Sprintf(
		"%s INFO starting mysqldump billing_prod on %s\n"+
			"%s INFO dump completed (0 warnings), gzipped to %s\n"+
			"%s INFO pruned backups older than 30 days\n",
		s.now.AddDate(0, 0, -3).Format(time.RFC3339), s.host,
		s.now.AddDate(0, 0, -3).Add(19*time.Second).Format(time.RFC3339), dir,
		s.now.AddDate(0, 0, -3).Add(21*time.Second).Format(time.RFC3339),
	)
	s.putFile(dir+"/backup.log", "root", group, 0o640, epochRecent, logLines)
}

func (s *seeder) buildSSHNoiseLines(isoTime bool, daemonPrefix string, validUser string) string {
	probes := []struct {
		user string
		ip   string
		port int
	}{
		{"admin", "185.220.101.42", 49112},
		{"test", "45.155.205.93", 53844},
		{"postgres", "193.32.162.157", 41208},
		{"ubuntu", "92.118.39.84", 58210},
		{"oracle", "167.94.138.44", 39412},
	}
	chosen := pickSubset(s.rng, probes, 3, 4)
	var sb strings.Builder
	for i, pr := range chosen {
		t := s.now.Add(-time.Duration(26-i*5)*time.Hour - time.Duration(s.rng.IntN(45))*time.Minute)
		ts := formatLogTime(t, isoTime)
		pid := s.pidAt(t, 2100+i*137+s.rng.IntN(80))
		fmt.Fprintf(&sb, "%s %s %s[%d]: Invalid user %s from %s port %d\n",
			ts, s.host, daemonPrefix, pid, pr.user, pr.ip, pr.port)
		fmt.Fprintf(&sb, "%s %s %s[%d]: Connection closed by invalid user %s %s port %d [preauth]\n",
			ts, s.host, daemonPrefix, pid, pr.user, pr.ip, pr.port)
	}
	okTime := s.now.Add(-time.Duration(3+s.rng.IntN(6))*time.Hour - time.Duration(s.rng.IntN(50))*time.Minute)
	endTime, port := okTime.Add(14*time.Minute), 48000+s.rng.IntN(12000)
	if s.info.PriorLogins != nil {
		for _, r := range s.info.PriorLogins(s.now) {
			if r.User == validUser {
				okTime, endTime = r.Start, r.End
			}
		}
	}
	okPID := s.pidAt(okTime, 4200+s.rng.IntN(600))
	fmt.Fprintf(&sb, "%s %s %s[%d]: Accepted publickey for %s from %s port %d ssh2\n",
		formatLogTime(okTime, isoTime), s.host, daemonPrefix, okPID, validUser, s.jumpIP, port)
	fmt.Fprintf(&sb, "%s %s %s[%d]: Disconnected from user %s %s port %d\n",
		formatLogTime(endTime, isoTime), s.host, daemonPrefix, okPID, validUser, s.jumpIP, port)
	return sb.String()
}

// pidAt returns the process ID a process begun at t had, or fallback if the
// persona does not say.
func (s *seeder) pidAt(t time.Time, fallback int) int {
	if s.info.PIDAt == nil {
		return fallback
	}
	return s.info.PIDAt(t)
}

func formatLogTime(t time.Time, iso bool) string {
	if iso {
		return t.Format("2006-01-02T15:04:05.000000+00:00")
	}
	return t.Format(time.Stamp)
}

// pingLog returns the gateway check's output from the system's own ping.
func (s *seeder) pingLog(group string) string {
	gw := s.peerIP(1)
	if group != "root" {
		return fmt.Sprintf("PING %[1]s (%[1]s): 56 data bytes\n"+
			"64 bytes from %[1]s: icmp_seq=0 ttl=64 time=0.412 ms\n"+
			"64 bytes from %[1]s: icmp_seq=1 ttl=64 time=0.388 ms\n\n"+
			"--- %[1]s ping statistics ---\n"+
			"2 packets transmitted, 2 packets received, 0.0%% packet loss\n"+
			"round-trip min/avg/max/stddev = 0.388/0.400/0.412/0.012 ms\n", gw)
	}
	return fmt.Sprintf("PING %[1]s (%[1]s) 56(84) bytes of data.\n"+
		"64 bytes from %[1]s: icmp_seq=1 ttl=64 time=0.412 ms\n"+
		"64 bytes from %[1]s: icmp_seq=2 ttl=64 time=0.388 ms\n\n"+
		"--- %[1]s ping statistics ---\n"+
		"2 packets transmitted, 2 received, 0%% packet loss, time 1021ms\n"+
		"rtt min/avg/max/mdev = 0.388/0.400/0.412/0.012 ms\n", gw)
}

func (s *seeder) seedTmpDebris(group string) {
	const tmpDir = "/tmp"
	type tmpItem struct {
		name string
		body string
		ep   ageEpoch
	}
	pool := []tmpItem{
		{
			name: "df_check.out",
			ep:   epochRecent,
			body: fmt.Sprintf("Filesystem check on %s at %s: all mounts under 60%% usage.\n",
				s.host, s.now.AddDate(0, 0, -5).Format(time.RFC3339)),
		},
		{
			name: "ping-gw.log",
			ep:   epochRecent,
			body: s.pingLog(group),
		},
		{
			name: "old_ports.txt",
			ep:   epochMaint,
			body: "tcp 0.0.0.0:22 LISTEN\ntcp 127.0.0.1:53 LISTEN\n",
		},
		{
			name: "cleanup.sh.bak",
			ep:   epochMaint,
			body: "#!/bin/sh\n# quick one-off to find big logs\nfind /var/log -type f -size +50M -ls\n",
		},
	}
	for _, item := range pickSubset(s.rng, pool, 2, 3) {
		s.putFile(tmpDir+"/"+item.name, "root", group, 0o644, item.ep, item.body)
	}
}
