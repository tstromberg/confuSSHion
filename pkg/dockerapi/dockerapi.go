// Package dockerapi simulates a Docker Engine whose API listens unencrypted
// on TCP port 2375, as an admin who adds -H tcp://0.0.0.0:2375 leaves it.
// Bots that find such a daemon create containers, or exec into running
// ones, to start their droppers. Each container command runs in the
// persona's shell, as root on the host, so whatever it fetches is captured
// as an SSH session's downloads are.
//
// Containers and execs a client creates are kept in memory per client
// address, bounded, so follow-up requests find them. The persona's own
// containers are shared by every client, though stopping or removing one
// only affects the client that did it.
package dockerapi

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Port is the Docker daemon's conventional unencrypted TCP port.
const Port = 2375

// Engine is a Docker Engine release and the components it ships with.
type Engine struct {
	BuildTime        time.Time
	Platform         string // "Docker Engine - Community" for Docker's own builds; empty for a distribution's
	Version          string // as dockerd --version prints it
	APIVersion       string // the newest API version served
	MinAPIVersion    string
	GitCommit        string // the engine's
	ClientCommit     string // the docker CLI's
	GoVersion        string
	Containerd       string
	ContainerdCommit string
	Runc             string
	RuncCommit       string
	Init             string // docker-init (tini)
	InitCommit       string
	Buildx           string // the CLI plugins' versions; empty when not installed
	Compose          string
}

// Image is an image the daemon holds.
type Image struct {
	Created time.Time
	Ref     string   // repository:tag, such as alpine:latest
	Cmd     []string // the image's default command
	Size    int64    // bytes
}

// PortMap is a published container port.
type PortMap struct {
	HostIP   string
	HostPort int
	Port     int
}

// Container is a container the persona runs. Its docker-proxy processes,
// for published ports, are the persona's to show.
type Container struct {
	Created time.Time
	Started time.Time
	Name    string
	Image   string // an Images Ref
	User    string // container process user on host ps/top (defaults to DaemonUser)
	IP      string // address on the default bridge, such as 172.17.0.2
	Comm    string // the main process's name, as ps shows it
	Args    string // its command line, as ps shows it; defaults to Cmd
	Cmd     []string
	Ports   []PortMap
	// Helpers, if set, returns the processes the main one has started.
	Helpers func(now time.Time) []webapp.Daemon
	ShimPID int
	PID     int
	RSSKB   int
	VSZKB   int
}

// Install describes the Docker daemon a persona runs.
type Install struct {
	Started        time.Time // when dockerd started
	Engine         Engine
	Hostname       string
	OS             string // PRETTY_NAME from os-release (or Windows edition string)
	OSVersion      string // VERSION_ID from os-release (or Windows build string)
	OSType         string // "linux" (default) or "windows"
	Kernel         string // uname -r (or Windows kernel version string)
	Arch           string // uname -m (or "x86_64" on 64-bit Windows)
	Dockerd        string // dockerd's path
	CLIPath        string // docker CLI's path (defaults to /usr/bin/docker or C:\Program Files\Docker\docker.exe)
	ContainerdBin  string // containerd's path (defaults to /usr/bin/containerd)
	ShimBin        string // containerd-shim-runc-v2's path (defaults to /usr/bin/containerd-shim-runc-v2)
	RuncBin        string // runc's path (defaults to /usr/bin/runc)
	DaemonComm     string // dockerd's process name (defaults to "dockerd" or "dockerd.exe")
	DaemonUser     string // daemon account (defaults to "root" or "SYSTEM")
	Args           string // dockerd's command line, as ps shows it, opening the TCP port
	ExecStart      string // the packaged docker.service's ExecStart command
	StorageDriver  string // defaults to "overlay2" on Linux, "windowsfilter" on Windows
	LogDriver      string // defaults to "json-file"
	CgroupDriver   string // defaults to "systemd" on Linux, "" on Windows
	CgroupVersion  string // defaults to "2" on Linux, "" on Windows
	Isolation      string // "" on Linux, "process" or "hyperv" on Windows
	RootDir        string // defaults to /var/lib/docker on Linux, C:\ProgramData\docker on Windows
	DefaultNetwork string // defaults to "bridge" on Linux, "nat" on Windows
	RunDir         string // defaults to /run on Linux
	Files          map[string]string
	Security       []string // SecurityOptions, such as name=apparmor
	Runtimes       []string // runtimes besides runc, such as nvidia
	Images         []Image
	Containers     []Container
	MemTotal       int64 // bytes
	NCPU           int
	GID            int // the docker group's
	PID            int // dockerd's
	ContainerdPID  int
	NoSystemd      bool // omit systemd unit seeding (SysV, procd, DinD, Windows)
	NoContainerd   bool // omit containerd/runc binaries and shim processes (Docker <1.11, Windows)
}

// App is one simulated Docker daemon.
type App struct { //nolint:govet // Install leads, as embedded fields should
	Install

	clients map[string]*client
	mu      sync.Mutex
}

// New returns the daemon described by in.
func New(in *Install) *App {
	return &App{Install: *in, clients: map[string]*client{}}
}

// osType returns the daemon's OS type: "linux" or "windows".
func (a *App) osType() string { return cmp.Or(a.OSType, "linux") }

func (a *App) isWindows() bool { return a.osType() == "windows" }

func (a *App) storageDriver() string {
	if a.StorageDriver != "" {
		return a.StorageDriver
	}
	if a.isWindows() {
		return "windowsfilter"
	}
	return "overlay2"
}

func (a *App) logDriver() string { return cmp.Or(a.LogDriver, "json-file") }

func (a *App) cgroupDriver() string {
	if a.isWindows() {
		return ""
	}
	return cmp.Or(a.CgroupDriver, "systemd")
}

func (a *App) cgroupVersion() string {
	if a.isWindows() {
		return ""
	}
	return cmp.Or(a.CgroupVersion, "2")
}

func (a *App) rootDir() string {
	if a.RootDir != "" {
		return a.RootDir
	}
	if a.isWindows() {
		return `C:\ProgramData\docker`
	}
	return "/var/lib/docker"
}

func (a *App) defaultNetwork() string {
	if a.DefaultNetwork != "" {
		return a.DefaultNetwork
	}
	if a.isWindows() {
		return "nat"
	}
	return "bridge"
}

func (a *App) daemonComm() string {
	if a.DaemonComm != "" {
		return a.DaemonComm
	}
	if a.isWindows() {
		return "dockerd.exe"
	}
	return "dockerd"
}

func (a *App) daemonUser() string {
	if a.DaemonUser != "" {
		return a.DaemonUser
	}
	if a.isWindows() {
		return "SYSTEM"
	}
	return "root"
}

func (a *App) cliPath() string {
	if a.CLIPath != "" {
		return a.CLIPath
	}
	if a.isWindows() {
		return `C:\Program Files\Docker\docker.exe`
	}
	return "/usr/bin/docker"
}

func (a *App) containerdBin() string { return cmp.Or(a.ContainerdBin, "/usr/bin/containerd") }
func (a *App) shimBin() string       { return cmp.Or(a.ShimBin, "/usr/bin/containerd-shim-runc-v2") }
func (a *App) runcBin() string       { return cmp.Or(a.RuncBin, "/usr/bin/runc") }
func (a *App) runDir() string        { return cmp.Or(a.RunDir, "/run") }

// Sites returns the API's listener.
func (a *App) Sites() []webapp.Site { return []webapp.Site{{App: a, Port: Port}} }

// isIdleContainerCmd reports whether a container's main process spends almost
// all of its life blocked in the kernel with ~0 CPU time.
func isIdleContainerCmd(comm string, cmd []string) bool {
	base := strings.ToLower(comm)
	if base == "" && len(cmd) > 0 {
		base = strings.ToLower(path.Base(cmd[0]))
	}
	switch base {
	case "sleep", "pause", "tail", "cat", "sh", "bash", "ash", "dash":
		return true
	default:
		return false
	}
}

// Daemons returns containerd (when used), dockerd, and each container's shim
// and main process. dockerd holds the API port.
func (a *App) Daemons() []webapp.Daemon {
	up := max(time.Since(a.Started), 0)
	user := a.daemonUser()
	var ds []webapp.Daemon
	if !a.NoContainerd {
		ds = append(ds, webapp.Daemon{
			Started: a.Started.Add(-time.Second), App: "docker", User: user, Comm: "containerd", Args: a.containerdBin(),
			CPU: up / 2630, PID: a.ContainerdPID, PPID: 1, RSSKB: 58_240, VSZKB: 1_421_680,
		})
	}
	ds = append(ds, webapp.Daemon{
		Started: a.Started, App: "docker", User: user, Comm: a.daemonComm(), Args: a.Args, Ports: []int{Port},
		CPU: up / 1540, PID: a.PID, PPID: 1, RSSKB: 98_420, VSZKB: 1_842_200,
	})
	for i := range a.Containers {
		c := &a.Containers[i]
		cUp := max(time.Since(c.Started), 0)
		args := cmp.Or(c.Args, strings.Join(c.Cmd, " "))
		ppid := a.PID
		if !a.NoContainerd {
			ppid = c.ShimPID
			shimDiv := time.Duration(8720 + (i*1173+c.PID*17)%2900)
			ds = append(ds, webapp.Daemon{
				Started: c.Started, App: "docker", User: user, Comm: "containerd-shim",
				Args: a.shimBin() + " -namespace moby -id " + a.containerID(c.Name) + " -address " + a.runDir() + "/containerd/containerd.sock",
				CPU:  cUp / shimDiv, PID: c.ShimPID, PPID: 1, RSSKB: 13_120, VSZKB: 1_238_480,
			})
		}
		var procCPU time.Duration
		if !isIdleContainerCmd(c.Comm, c.Cmd) {
			procDiv := time.Duration(340 + (i*83+c.PID*13)%190)
			procCPU = cUp / procDiv
		}
		ds = append(ds, webapp.Daemon{
			Started: c.Started, App: "docker", User: cmp.Or(c.User, user), Comm: c.Comm, Args: args,
			CPU: procCPU, PID: c.PID, PPID: ppid, RSSKB: c.RSSKB, VSZKB: c.VSZKB,
		})
	}
	return ds
}

// Seed installs the daemon's binaries, unit, configuration, group, state
// directory, and sockets into a persona's base tree, dated installed.
// Files the persona already has are left alone.
func (a *App) Seed(nodes map[string]*vfs.Node, installed time.Time) {
	if a.isWindows() {
		a.seedWindows(nodes, installed)
		return
	}
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: installed}
	bins := []string{a.cliPath(), a.Dockerd}
	if !a.NoContainerd {
		bins = append(bins, a.containerdBin(), a.shimBin(), a.runcBin())
	}
	for _, bin := range bins {
		if bin != "" && !f.Exists(bin) {
			f.Synthetic(bin, "root", "root", 0o755, webapp.MagicELF, 38_416_840)
		}
	}
	if !a.NoSystemd {
		const unit = "/usr/lib/systemd/system/docker.service"
		envFile := ""
		if _, ok := a.Files["/etc/default/docker"]; ok {
			envFile = "EnvironmentFile=-/etc/default/docker\n" // Debian's packaging reads DOCKER_OPTS there
		}
		if !f.Exists(unit) {
			f.File(unit, "root", "root", 0o644, "[Unit]\nDescription=Docker Application Container Engine\n"+
				"Documentation=https://docs.docker.com\n"+
				"After=network-online.target nss-lookup.target docker.socket firewalld.service containerd.service time-set.target\n"+
				"Wants=network-online.target containerd.service\nRequires=docker.socket\n\n"+
				"[Service]\nType=notify\n"+envFile+"ExecStart="+a.ExecStart+"\nExecReload=/bin/kill -s HUP $MAINPID\n"+
				"TimeoutStartSec=0\nRestartSec=2\nRestart=always\nStartLimitBurst=3\nStartLimitInterval=60s\n"+
				"LimitNPROC=infinity\nLimitCORE=infinity\nTasksMax=infinity\nDelegate=yes\nKillMode=process\nOOMScoreAdjust=-500\n\n"+
				"[Install]\nWantedBy=multi-user.target\n")
		}
		f.Link("/etc/systemd/system/multi-user.target.wants/docker.service", unit)
	}
	for p, content := range a.Files {
		mode := fs.FileMode(0o644)
		if strings.HasPrefix(p, "/etc/init.d/") || strings.HasPrefix(p, "/etc/rc.d/init.d/") {
			mode = 0o755
		}
		f.File(p, "root", "root", mode, content)
	}
	if a.GID > 0 {
		if g, ok := nodes["/etc/group"]; ok {
			if text := env.ReadNodeText(g); !strings.HasPrefix(text, "docker:") && !strings.Contains(text, "\ndocker:") {
				webapp.Replace(nodes, "/etc/group", env.MergeColonEntries(text, "", []string{"docker:x:" + strconv.Itoa(a.GID) + ":"}), installed)
			}
		}
	}

	root := a.rootDir()
	f.Dir("/etc/docker", "root", "root", 0o755)
	f.Dir(root, "root", "root", 0o710)
	for _, d := range []string{"buildkit", "containers", "image", "network", a.storageDriver(), "plugins", "runtimes", "swarm", "tmp", "volumes"} {
		f.Dir(root+"/"+d, "root", "root", 0o710)
	}
	f.File(root+"/engine-id", "root", "root", 0o600, a.engineID()+"\n")
	for i := range a.Containers {
		f.Dir(root+"/containers/"+a.containerID(a.Containers[i].Name), "root", "root", 0o710)
	}

	runDir := a.runDir()
	run := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: a.Started}
	run.File(runDir+"/docker.pid", "root", "root", 0o644, strconv.Itoa(a.PID))
	run.Nodes[runDir+"/docker.sock"] = &vfs.Node{Mode: fs.ModeSocket | 0o660, Owner: "root", Group: "docker", MTime: a.Started}
	if !a.NoContainerd {
		run.Dir(runDir+"/containerd", "root", "root", 0o711)
		run.Nodes[runDir+"/containerd/containerd.sock"] = &vfs.Node{Mode: fs.ModeSocket | 0o660, Owner: "root", Group: "root", MTime: a.Started}
	}
}

func (a *App) seedWindows(nodes map[string]*vfs.Node, installed time.Time) {
	f := webapp.Files{Nodes: nodes, Owner: "SYSTEM", Group: "Administrators", MTime: installed}
	for _, bin := range []string{a.cliPath(), a.Dockerd} {
		if bin != "" {
			vp := webapp.VFSPath(bin)
			if !f.Exists(vp) {
				f.Synthetic(vp, "SYSTEM", "Administrators", 0o755, webapp.MagicPE, 48_240_640)
			}
		}
	}
	root := webapp.VFSPath(a.rootDir())
	f.Dir(root, "SYSTEM", "Administrators", 0o755)
	for _, d := range []string{"config", "containers", "image", "network", "plugins", "swarm", "tmp", "volumes", a.storageDriver()} {
		f.Dir(root+"/"+d, "SYSTEM", "Administrators", 0o755)
	}
	f.File(root+"/engine-id", "SYSTEM", "Administrators", 0o600, a.engineID()+"\r\n")
	for i := range a.Containers {
		f.Dir(root+"/containers/"+a.containerID(a.Containers[i].Name), "SYSTEM", "Administrators", 0o755)
	}
	for p, content := range a.Files {
		f.File(webapp.VFSPath(p), "SYSTEM", "Administrators", 0o644, content)
	}
}

// hash returns a hex digest stable for this host and label.
func (a *App) hash(label string) string {
	h := sha256.Sum256([]byte("docker|" + label + "|" + a.Hostname))
	return hex.EncodeToString(h[:])
}

// containerID returns the ID of the persona's container name.
func (a *App) containerID(name string) string { return a.hash("container|" + name) }

// imageID returns the digest-form ID of an image reference.
func (a *App) imageID(ref string) string { return "sha256:" + a.hash("image|"+ref) }

// engineID returns the daemon's ID, a UUID written to engine-id.
func (a *App) engineID() string {
	h := a.hash("engine")
	return h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-a" + h[17:20] + "-" + h[20:32]
}

// image returns the daemon's own image with reference ref.
func (a *App) image(ref string) (Image, bool) {
	ref = NormalizeRef(ref)
	for _, im := range a.Images {
		if NormalizeRef(im.Ref) == ref {
			return im, true
		}
	}
	return Image{}, false
}

// The distribution reference grammar dockerd enforces, in parts.
var (
	refDomain = regexp.MustCompile(`^(?:(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9])` +
		`(?:\.(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9]))*|\[[0-9a-fA-F:]+\])(?::[0-9]+)?$`)
	refPath   = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$`)
	refTag    = regexp.MustCompile(`^\w[\w.-]{0,127}$`)
	refDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ValidRef reports whether ref, a normalized image reference, keeps the
// distribution reference grammar.
func ValidRef(ref string) bool {
	name, digest, ok := strings.Cut(ref, "@")
	if ok && !refDigest.MatchString(digest) {
		return false
	}
	if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') {
		if !refTag.MatchString(name[i+1:]) {
			return false
		}
		name = name[:i]
	}
	if len(name) > 255 {
		return false
	}
	// As in dockerd, a first component is a registry only if it looks like a host.
	if host, rest, ok := strings.Cut(name, "/"); ok && (strings.ContainsAny(host, ".:") || host == "localhost") {
		if !refDomain.MatchString(host) {
			return false
		}
		name = rest
	}
	return refPath.MatchString(name)
}

// ImagePURL returns the package URL of ref, a valid normalized image
// reference, as Atomdrift looks it up: pkg:docker/redis@7.4.5-alpine, or
// pkg:docker/ghcr.io/owner/img@sha256:… with a registry. A digest wins
// over a tag. It returns "" for a registry on localhost or a loopback,
// private or link-local address, which from Atomdrift, which fetches the
// image, would name Atomdrift's own network, and for a private one of
// Amazon's, which answers only its account.
func ImagePURL(ref string) string {
	if host, _, ok := strings.Cut(ref, "/"); ok && (strings.ContainsAny(host, ".:") || host == "localhost") {
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.ToLower(strings.Trim(host, "[]"))
		ip, err := netip.ParseAddr(host)
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || err == nil && (!ip.IsGlobalUnicast() || ip.IsPrivate()) ||
			strings.Contains(host, ".dkr.ecr") && strings.Contains(host, ".amazonaws.com") {
			return ""
		}
	}
	repo, version, ok := strings.Cut(ref, "@")
	i := strings.LastIndexByte(repo, ':')
	if i < strings.LastIndexByte(repo, '/') {
		i = -1 // the colon is the registry's port
	}
	if !ok {
		version = repo[i+1:]
	}
	if i >= 0 {
		repo = repo[:i]
	}
	return "pkg:docker/" + repo + "@" + version
}

// NormalizeRef returns ref as docker images shows it, tagged latest when
// untagged: docker.io/library/alpine becomes alpine:latest.
func NormalizeRef(ref string) string {
	ref = strings.TrimPrefix(strings.TrimPrefix(ref, "docker.io/"), "index.docker.io/")
	ref = strings.TrimPrefix(ref, "library/")
	if strings.Contains(ref, "@") || strings.Contains(path.Base(ref), ":") {
		return ref
	}
	return ref + ":latest"
}

// humanDuration formats d as Docker's ps and images columns do.
func humanDuration(d time.Duration) string {
	seconds := int(d.Seconds())
	minutes := int(d.Minutes())
	hours := int(d.Hours() + 0.5)
	switch {
	case seconds < 1:
		return "Less than a second"
	case seconds == 1:
		return "1 second"
	case seconds < 60:
		return fmt.Sprintf("%d seconds", seconds)
	case minutes == 1:
		return "About a minute"
	case minutes < 60:
		return fmt.Sprintf("%d minutes", minutes)
	case hours == 1:
		return "About an hour"
	case hours < 48:
		return fmt.Sprintf("%d hours", hours)
	case hours < 24*7*2:
		return fmt.Sprintf("%d days", hours/24)
	case hours < 24*30*2:
		return fmt.Sprintf("%d weeks", hours/24/7)
	case hours < 24*365*2:
		return fmt.Sprintf("%d months", hours/24/30)
	default:
		return fmt.Sprintf("%d years", int(d.Hours())/24/365)
	}
}

// humanSize formats bytes in decimal units with three significant digits,
// as docker images does.
func humanSize(n int64) string {
	units := []string{"B", "kB", "MB", "GB", "TB"}
	v := float64(n)
	i := 0
	for v >= 1000 && i < len(units)-1 {
		v /= 1000
		i++
	}
	return fmt.Sprintf("%.3g%s", v, units[i])
}

// binarySize formats bytes in binary units with four significant digits,
// as docker info's Total Memory does.
func binarySize(n int64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	v := float64(n)
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	return fmt.Sprintf("%.4g%s", v, units[i])
}
