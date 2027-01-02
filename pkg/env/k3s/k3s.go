// Package k3s makes a Linux persona a single-node Kubernetes cluster: it adds
// k3s's files, processes, service, sockets and network interfaces to those the
// persona has, and runs the containers of its pods.
package k3s

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/container"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxfs"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/kubeapi"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Host is what a cluster needs to know of the persona it runs on.
type Host struct {
	// Shell is the persona, for who enters the host from a container.
	Shell interface {
		Bash() shell.BashInfo
		Prompt(user, dir string) string
	}
	Boot time.Time
	// Docker describes the machine too, and is not otherwise used.
	Docker *dockerapi.App
	// Outside returns how to reach the internet, and what to tell of
	// attempts to.
	Outside  func() (*fetch.Client, func(tool string, args []string))
	Commands func() map[string]shell.Command
	Sites    func() []webapp.Site
	IPv4     string
	// Bin is k3s's path, if not /usr/local/bin/k3s.
	Bin       string
	Workloads string // YAML manifests of what the admin has deployed
	// Mounts are the file systems the persona has.
	Mounts   []linuxcmd.MountInfo
	PID      int  // k3s's
	NoScript bool // installed from a package, without k3s's own install script
}

// Node is a persona's cluster.
type Node struct {
	*kubeapi.App

	host    Host
	machine container.Machine
	users   map[string]string // names, by user ID
}

// New installs k3s in nodes, the persona's files, which must be otherwise
// complete.
func New(nodes map[string]*vfs.Node, host *Host) (*Node, error) {
	text := func(p string) string {
		if n := nodes[p]; n != nil {
			return strings.TrimSpace(env.ReadNodeText(n))
		}
		return ""
	}
	n := &Node{host: *host, users: map[string]string{}}
	for line := range strings.Lines(text("/etc/passwd")) {
		if f := strings.Split(line, ":"); len(f) > 2 && n.users[f[2]] == "" {
			n.users[f[2]] = f[0]
		}
	}
	d := host.Docker
	n.machine = container.Machine{
		Boot: host.Boot, Commands: host.Commands, Host: host.Shell, Kernel: d.Kernel, KernelVersion: text("/proc/sys/kernel/version"), CPUs: d.NCPU,
		Arch: container.GoArch(d.Arch),
	}
	for i, f := range strings.Fields(text("/proc/loadavg")) {
		if load, err := strconv.ParseFloat(f, 64); err == nil && i < len(n.machine.Load) {
			n.machine.Load[i] = load
		}
	}
	for _, m := range host.Mounts {
		// Containers are kept on the file system that has /var/lib.
		if m.Mountpoint == "/" || strings.HasPrefix("/var/lib/", m.Mountpoint+"/") && len(m.Mountpoint) > len(n.machine.Disk.Mountpoint) {
			n.machine.Disk = m
		}
	}

	var err error
	n.App, err = kubeapi.New(&kubeapi.Install{
		Installed: host.Boot.AddDate(0, 0, -37).Add(-5*time.Hour - 11*time.Minute), Started: host.Boot.Add(34 * time.Second),
		Hostname: d.Hostname, IP: host.IPv4, OS: d.OS, Kernel: d.Kernel, Arch: n.machine.Arch, MachineID: text("/etc/machine-id"),
		Bin: host.Bin, Workloads: host.Workloads, MemTotal: d.MemTotal, NCPU: d.NCPU, PID: host.PID, NoScript: host.NoScript,
		DiskKB: int64(n.machine.Disk.SizeKB), //nolint:gosec // disks are smaller
		View:   n.ContainerView, Fetch: n.fetch,
	})
	if err != nil {
		return nil, fmt.Errorf("k3s: %w", err)
	}
	n.Seed(nodes)

	var procs []linuxfs.ProcEntry
	for _, d := range n.Daemons() {
		p := linuxfs.ProcEntry{
			PID: d.PID, PPID: d.PPID, Comm: d.Comm, Cmdline: strings.ReplaceAll(d.Args, " ", "\x00") + "\x00", VMSize: d.VSZKB, VMRSS: d.RSSKB,
			Cgroup: "0::/system.slice/" + kubeapi.Unit,
		}
		if uid, err := strconv.Atoi(d.User); err == nil {
			p.UID, p.GID = uid, uid
		}
		// Programs in containers are not files of the host's.
		if p.Foreign = d.PPID != 1 && d.Comm != "containerd"; p.Foreign {
			p.Cgroup = "0::/kubepods.slice/kubepods-besteffort.slice"
		}
		procs = append(procs, p)
	}
	linuxfs.AddProcs(nodes, procs, host.Boot)
	return n, nil
}

// Unit is k3s's service.
func (n *Node) Unit() linuxcmd.Unit {
	return linuxcmd.Unit{
		Name: kubeapi.Unit, Load: "loaded", Active: "active", Sub: "running",
		Description: "Lightweight Kubernetes", MainPID: n.PID, Since: n.Started,
	}
}

// Daemons returns the cluster's processes. The ports they listen on are left
// to Listeners and to the commands Wrap changes.
func (n *Node) Daemons() []webapp.Daemon {
	if n == nil {
		return nil // the persona is still being made
	}
	ds := n.App.Daemons()
	for i := range ds {
		ds[i].Ports = nil
		if name := n.users[ds[i].User]; name != "" {
			ds[i].User = name
		}
	}
	return ds
}

// Sites returns the cluster's listeners.
func (n *Node) Sites() []webapp.Site {
	if n == nil {
		return nil
	}
	return n.App.Sites()
}

// Listeners returns the cluster's sockets as lsof and fuser list them.
func (n *Node) Listeners() []posixcmd.PortListener {
	var out []posixcmd.PortListener
	for _, s := range n.sockets() {
		out = append(out, s.PortListener())
	}
	return out
}

// ContainerView returns what a container of Docker's or the cluster's sees.
func (n *Node) ContainerView(host *vfs.FS, cfg *env.ContainerConfig) *env.ContainerView {
	m := n.machine
	m.Fetcher, m.OnOutbound = n.host.Outside()
	sites := n.SitesWithin(host, n.host.Sites())
	m.Peers = map[string][]webapp.Site{n.IP: sites}
	if !cfg.Pod {
		m.Peers["172.17.0.1"] = sites
		return container.View(host, cfg, &m)
	}
	m.Peers["10.42.0.1"] = sites
	peer, _ := host.Meta(env.MetaPeer)
	m.Names = n.ServiceNames(peer)
	maps.Copy(m.Peers, n.PodSites(peer))
	m.Peers[kubeapi.ServiceIP] = n.SitesWithin(host, []webapp.Site{{App: n.App, Port: 443, TLS: true}})
	for name, ip := range m.Names {
		if at := m.Peers[ip]; at != nil {
			m.Peers[name] = at
		}
	}
	return container.View(host, cfg, &m)
}

// fetch downloads what the host's kubectl is given the URL of.
func (n *Node) fetch(ctx context.Context, _ *vfs.FS, u *url.URL) (code int, body []byte, err error) {
	client, report := n.host.Outside()
	if report != nil {
		report("kubectl", []string{u.String()})
	}
	if client == nil {
		return 0, nil, fmt.Errorf("fetch %s: no client", u.Redacted())
	}
	res, err := client.Get(ctx, u.String(), "Go-http-client/1.1")
	if err != nil {
		return 0, nil, fmt.Errorf("fetch %s: %w", u.Redacted(), err)
	}
	return res.Code, res.Body, nil
}

// Wrap adds the cluster's programs to cmds, a persona's by path, and its
// sockets and interfaces to what the persona's own programs show.
func (n *Node) Wrap(cmds map[string]shell.Command) {
	for p, run := range cmds {
		switch path.Base(p) {
		case "ss":
			cmds[p] = n.ss(run)
		case "netstat":
			cmds[p] = n.netstat(run)
		case "ip":
			cmds[p] = n.ip(run)
		case "ifconfig":
			cmds[p] = n.ifconfig(run)
		default:
		}
	}
	cmds[n.Bin] = n.Command()
}

// sockets returns the cluster's listening TCP sockets, in ss's order.
func (n *Node) sockets() []linuxcmd.WebSocket {
	var out []linuxcmd.WebSocket
	add := func(addr, comm string, port, pid, fd int) {
		out = append(out, linuxcmd.WebSocket{
			Addr: addr, Backlog: 4096, FD: fd,
			Listener: webapp.Listener{Port: port, Daemon: webapp.Daemon{Comm: comm, PID: pid, User: "root"}},
		})
	}
	for _, p := range n.LoopbackPorts() {
		add("127.0.0.1", p.Comm, p.Port, p.PID, p.FD)
	}
	add("::", "k3s-server", kubeapi.Port, n.PID, 12)
	add("::", "k3s-server", kubeapi.KubeletPort, n.PID, 191)
	return out
}

// Workload is a deployment the persona's admin has made, with a secret.
type Workload struct {
	Namespace, Name, Image string
	Port                   int
	Key, Value             string // the secret's
}

// Manifest returns w as the admin would have written it.
func (w *Workload) Manifest() string {
	return fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: %[1]s
---
apiVersion: v1
kind: Secret
metadata:
  name: %[2]s-env
  namespace: %[1]s
type: Opaque
stringData:
  %[5]s: %[6]q
---
apiVersion: v1
kind: Service
metadata:
  name: %[2]s
  namespace: %[1]s
spec:
  selector:
    app: %[2]s
  ports:
  - port: %[4]d
    targetPort: %[4]d
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: %[2]s
  namespace: %[1]s
  labels:
    app: %[2]s
spec:
  replicas: 1
  selector:
    matchLabels:
      app: %[2]s
  template:
    metadata:
      labels:
        app: %[2]s
    spec:
      containers:
      - name: %[2]s
        image: %[3]s
        ports:
        - containerPort: %[4]d
        envFrom:
        - secretRef:
            name: %[2]s-env
`, w.Namespace, w.Name, w.Image, w.Port, w.Key, w.Value)
}
